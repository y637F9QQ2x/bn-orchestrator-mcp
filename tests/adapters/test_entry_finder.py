"""entry-finder adapter tests (need an entry-finder checkout: see the plugin_registry fixture).

Every binary is built in this file (synthetic PE/ELF images, Go pclntabs, Rust panic strings); the
Binary Ninja data of the bn_analysis tool mirrors the C-runtime sources the plugin's own tests follow.
Tests that read real system binaries are gated behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import json
import os
import struct
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import entry_finder
from bn_orchestrator.adapters.base import TOOL_NAME_PATTERN, StrictValidator
from bn_orchestrator.manifest import load_fragments
from fixtures.builders import build_elf_header, build_fat_header, build_macho_header, build_tiny_pe
from realbin import NATIVE_FORMATS, requires_real_binaries, system_binaries

PLUGIN = "entry-finder"
TOOL_NAMES = ["entry-finder.parse_header", "entry-finder.find_go_functions", "entry-finder.identify_runtimes",
              "entry-finder.find_entry_points"]
GO_MAGICS = {"1.2": 0xFFFFFFFB, "1.16": 0xFFFFFFFA, "1.18": 0xFFFFFFF0, "1.20": 0xFFFFFFF1}
FUNCTIONS = [("runtime.rt0_go", 0x401000), ("runtime.main", 0x436000), ("main.init", 0x4A1000),
             ("main.main", 0x4A1B20), ("main.mainly", 0x4A1C00)]
RUST_PANIC = b"/rustc/90b35a6239c3d8bdabc530a6a0816f7ff89a0aaf/library/core/src/panicking.rs\x00"


# ---------------------------------------------------------------------------
# binary builders
# ---------------------------------------------------------------------------

def build_pclntab(functions: Sequence[Tuple[str, int]], *, version: str = "1.20", ptrsize: int = 8,
                  text_start: int = 0x401000, header_text: Optional[int] = None) -> bytes:
    """A little-endian pclntab as the Go linker of ``version`` writes it (src/debug/gosym/pclntab.go)."""
    word = "Q" if ptrsize == 8 else "I"
    names = b""
    name_offsets = []
    for name, _entry in functions:
        name_offsets.append(len(names))
        names += name.encode() + b"\x00"
    count = len(functions)
    head = struct.pack("<I", GO_MAGICS[version]) + bytes([0, 0, 1, ptrsize])
    if version == "1.2":
        records = 8 + ptrsize + (2 * count + 1) * ptrsize
        record_size = ptrsize + 4
        names_at = records + record_size * count
        body = struct.pack("<" + word, count)
        for index, (_name, entry) in enumerate(functions):
            body += struct.pack("<" + word * 2, entry, records + record_size * index)
        body += struct.pack("<" + word, 0)
        for index, (_name, entry) in enumerate(functions):
            body += struct.pack("<" + word + "I", entry, names_at + name_offsets[index])
        return head + body + names
    words = 7 if version == "1.16" else 8
    names_at = 8 + words * ptrsize
    field = ptrsize if version == "1.16" else 4
    table = names_at + len(names)
    records = (2 * count + 1) * field
    values = [count, 0]
    if version != "1.16":
        values.append(text_start if header_text is None else header_text)
    values += [names_at, table, table, table, table]
    body = b"".join(struct.pack("<" + word, value) for value in values)
    fmt = "<" + (word if field == ptrsize else "I")
    functab = b""
    for index, (_name, entry) in enumerate(functions):
        pc = entry if version == "1.16" else entry - text_start
        functab += struct.pack(fmt, pc) + struct.pack(fmt, records + (field + 4) * index)
    end_pc = max(entry for _name, entry in functions) + 0x40
    functab += struct.pack(fmt, end_pc if version == "1.16" else end_pc - text_start)
    func_records = b""
    for index, (_name, entry) in enumerate(functions):
        pc = entry if version == "1.16" else entry - text_start
        func_records += struct.pack(fmt, pc) + struct.pack("<I", name_offsets[index])
    return head + body + names + functab + func_records


def build_moduledata(table_address: int, table: bytes, text: int, ptrsize: int = 8) -> bytes:
    """The start of runtime.moduledata (Go 1.18+) for ``table`` placed at ``table_address``."""
    word = "Q" if ptrsize == 8 else "I"
    names = struct.unpack_from("<" + word, table, 8 + 3 * ptrsize)[0]
    functab = struct.unpack_from("<" + word, table, 8 + 7 * ptrsize)[0]
    count = struct.unpack_from("<" + word, table, 8)[0]
    first = struct.unpack_from("<I", table, functab)[0]
    last = struct.unpack_from("<I", table, functab + 8 * count)[0]
    words = [table_address, table_address + names, 1, 1] + [0] * 16 + [text + first, text + last, text, text + last]
    return b"".join(struct.pack("<" + word, value) for value in words)


def build_elf(segments: Sequence[Tuple[int, int, int, bytes]], *, bits: int = 64, entry: int = 0x401040,
              interp: Optional[bytes] = None, machine: int = 62, phoff: Optional[int] = None) -> bytes:
    """An ELF executable whose PT_LOAD segments are ``(flags, vaddr, memsz, data)``, data at 0x1000 steps."""
    header_size, entry_size = (64, 56) if bits == 64 else (52, 32)
    count = len(segments) + (1 if interp is not None else 0)
    table = header_size if phoff is None else phoff
    ident = b"\x7fELF" + bytes([2 if bits == 64 else 1, 1, 1]) + bytes(9)
    if bits == 64:
        header = ident + struct.pack("<HHIQQQIHHHHHH", 2, machine, 1, entry, table, 0, 0, 64, 56, count, 0, 0, 0)
    else:
        header = ident + struct.pack("<HHIIIIIHHHHHH", 2, machine, 1, entry, table, 0, 0, 52, 32, count, 0, 0, 0)

    def phdr(kind: int, flags: int, offset: int, vaddr: int, filesz: int, memsz: int) -> bytes:
        if bits == 64:
            return struct.pack("<IIQQQQQQ", kind, flags, offset, vaddr, vaddr, filesz, memsz, 0x1000)
        return struct.pack("<IIIIIIII", kind, offset, vaddr, vaddr, filesz, memsz, flags, 0x1000)

    image = bytearray(0x1000 * (len(segments) + 1))
    headers = b""
    if interp is not None:
        at = header_size + entry_size * count
        image[at:at + len(interp)] = interp
        headers += phdr(3, 4, at, 0x400000 + at, len(interp), len(interp))
    for index, (flags, vaddr, memsz, data) in enumerate(segments):
        offset = 0x1000 * (index + 1)
        if len(image) < offset + len(data):
            image.extend(bytes(offset + len(data) - len(image)))
        image[offset:offset + len(data)] = data
        headers += phdr(1, flags, offset, vaddr, len(data), max(memsz, len(data)))
    image[0:len(header)] = header
    if phoff is None:
        image[header_size:header_size + len(headers)] = headers
    return bytes(image)


def build_pe(sections: Sequence[Tuple[str, int, int, bytes, int]], *, image_base: int = 0x400000,
             entry_rva: int = 0x1000) -> bytes:
    """A PE32+ x86-64 console executable with ``(name, rva, virtual size, data, characteristics)`` sections."""
    raw = 0x400
    table = b""
    body = b""
    for name, rva, virtual_size, data, characteristics in sections:
        size = (len(data) + 0x1FF) & ~0x1FF
        table += struct.pack("<8sIIIIIIHHI", name.encode(), virtual_size, rva, size, raw, 0, 0, 0, 0, characteristics)
        body += data + bytes(size - len(data))
        raw += size
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, len(sections), 0, 0, 0, 0xF0, 0x22)
    optional = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, 0x200, 0, 0, entry_rva, 0x1000,
                           image_base, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x400000, 0x400, 0, 3, 0x8160,
                           0x100000, 0x1000, 0x100000, 0x1000, 0, 16) + bytes(16 * 8)
    headers = bytes(dos) + b"PE\0\0" + coff + optional + table
    return headers + bytes(0x400 - len(headers)) + body


TEXT = (5, 0x401000, 0x100000, b"\xcc" * 0x100)  # R-X, room for every function of FUNCTIONS


def go_elf(*, header_text: Optional[int] = 0, moduledata: bool = True, version: str = "1.20", bits: int = 64,
           functions: Sequence[Tuple[str, int]] = FUNCTIONS) -> bytes:
    """A Go ELF executable: text, the pclntab in a read-only segment at 0x600000, moduledata at 0x700040."""
    ptrsize = 8 if bits == 64 else 4
    table = build_pclntab(functions, version=version, ptrsize=ptrsize, header_text=header_text)
    segments = [TEXT, (4, 0x600000, 0, table)]
    if moduledata:
        segments.append((6, 0x700000, 0, bytes(0x40) + build_moduledata(0x600000, table, 0x401000, ptrsize)))
    return build_elf(segments, bits=bits, machine=62 if bits == 64 else 3)


def go_pe() -> bytes:
    """A Go PE executable: the header's textStart is 0 (as in every Windows Go binary), no moduledata."""
    table = build_pclntab(FUNCTIONS, header_text=0)
    return build_pe([(".text", 0x1000, 0x100000, b"\xcc" * 0x200, 0x60000020),
                     (".rdata", 0x200000, len(table), table, 0x40000040)])


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def call(plugin_registry, tool: str, **arguments) -> Dict[str, Any]:
    result = plugin_registry(PLUGIN).dispatch(tool, arguments)
    json.dumps(result)  # always plain JSON
    return result


def ok(result: Dict[str, Any]) -> Dict[str, Any]:
    assert result["ok"] is True, result["error"]
    return result["data"]


# ---------------------------------------------------------------------------
# tool specifications
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid_and_match_the_manifest():
    assert [spec.name for spec in entry_finder.TOOLS] == TOOL_NAMES
    fragment = next(item for item in load_fragments() if item["plugin_id"] == PLUGIN)
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in entry_finder.TOOLS}
    assert fragment["package"] == entry_finder.PACKAGE and fragment["source"]["ref"] == "1.0.3"
    for spec in entry_finder.TOOLS:
        assert TOOL_NAME_PATTERN.match(spec.name) and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        assert spec.input_schema["additionalProperties"] is False
        if spec.requirement == "raw_bytes":
            assert "path" in spec.input_schema["required"] and spec.bn_sources == ()
        else:
            assert spec.requirement == "bn_analysis" and spec.bn_sources
            assert spec.input_schema["properties"]["analysis"]["additionalProperties"] is False


def test_manifest_is_lf_json():
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(root, "bn_orchestrator", "manifest", "entry-finder.json"), "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw and raw.endswith(b"\n")
    assert json.loads(raw.decode("utf-8"))["plugin_id"] == PLUGIN


def test_missing_plugin_still_lists_the_tools(registry, tiny_pe):
    for name in TOOL_NAMES:
        assert registry.get(name) is not None
    for name in TOOL_NAMES[:3]:
        assert registry.dispatch(name, {"path": tiny_pe})["error"]["code"] == "plugin_unavailable"
    analysis = {"entry": {"address": "0x401000"}, "functions": []}
    result = registry.dispatch("entry-finder.find_entry_points", {"analysis": analysis})
    assert result["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# entry-finder.parse_header
# ---------------------------------------------------------------------------

def test_parse_header_of_the_bundled_pe(plugin_registry, tiny_pe):
    result = call(plugin_registry, "entry-finder.parse_header", path=tiny_pe)
    data = ok(result)
    header = data["header"]
    assert data["file"] == {"name": "tiny_pe.bin", "size": 1024, "format": "pe"} and data["layout"] == "file"
    assert header["format"] == "pe" and header["bits"] == 64 and header["machine"] == "x86_64"
    assert header["image_type"] == "exe" and header["subsystem"] == "console" and header["endian"] == "little"
    assert header["image_base"] == "0x140000000" and header["entry"] == "0x140001000"
    assert header["libraries"] == [] and header["dotnet"] is False and header["managed_entry_token"] is None
    assert header["lc_main"] is None and header["interpreter"] is None
    assert header["description"].startswith("PE 64-bit x86_64 exe (subsystem console")
    assert result["meta"]["bytes_read"] == 1024 and result["meta"]["truncated"] is False


def test_parse_header_of_a_memory_image(plugin_registry, tiny_pe):
    data = ok(call(plugin_registry, "entry-finder.parse_header", path=tiny_pe, layout="image"))
    assert data["layout"] == "image" and data["header"]["entry"] == "0x140001000"


def test_parse_header_of_an_elf_executable(plugin_registry, tmp_path):
    path = write(tmp_path, "a.out", build_elf([TEXT], interp=b"/lib64/ld-linux-x86-64.so.2\x00"))
    header = ok(call(plugin_registry, "entry-finder.parse_header", path=path))["header"]
    assert header["format"] == "elf" and header["machine"] == "x86_64" and header["image_type"] == "exe"
    assert header["interpreter"] == "/lib64/ld-linux-x86-64.so.2" and header["entry"] == "0x401040"
    assert header["subsystem"] is None and header["bits"] == 64


def test_parse_header_of_a_mach_o_header(plugin_registry, tmp_path):
    path = write(tmp_path, "macho", build_macho_header())
    header = ok(call(plugin_registry, "entry-finder.parse_header", path=path))["header"]
    assert header["format"] == "macho" and header["machine"] == "x86_64" and header["entry"] is None


@pytest.mark.parametrize("name, content, fragment", [
    ("empty.bin", b"", "is empty"),
    ("noise.bin", bytes(range(7, 251)) * 3, "'raw' data"),
    ("dos.exe", b"MZ" + bytes(126), "'mz' data"),
    ("fat", build_fat_header([0x01000007, 0x0100000C]) + bytes(64), "universal (fat) Mach-O"),
])
def test_parse_header_refuses_other_formats(plugin_registry, tmp_path, name, content, fragment):
    result = call(plugin_registry, "entry-finder.parse_header", path=write(tmp_path, name, content))
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == "unsupported_binary" and fragment in result["error"]["message"]


@pytest.mark.parametrize("name, content, fragment", [
    ("cut.exe", build_tiny_pe()[:0x5C], "is a PE image but its header cannot be parsed"),
    ("cut.elf", build_elf_header()[:24], "is an ELF file but its header cannot be parsed"),
])
def test_parse_header_reports_truncated_headers(plugin_registry, tmp_path, name, content, fragment):
    result = call(plugin_registry, "entry-finder.parse_header", path=write(tmp_path, name, content))
    assert result["error"]["code"] == "analysis_failed" and fragment in result["error"]["message"]


def test_parse_header_rejects_bad_arguments(plugin_registry, tiny_pe):
    result = call(plugin_registry, "entry-finder.parse_header", path=tiny_pe, layout="disk")
    assert result["error"]["code"] == "invalid_input" and "$.layout" in result["error"]["message"]


# ---------------------------------------------------------------------------
# entry-finder.find_go_functions
# ---------------------------------------------------------------------------

def addresses(data: Dict[str, Any]) -> Dict[str, Optional[str]]:
    return {item["name"]: item["address"] for item in data["functions"]}


def test_a_pe_without_go_is_not_go(plugin_registry, tiny_pe):
    result = call(plugin_registry, "entry-finder.find_go_functions", path=tiny_pe)
    data = ok(result)
    assert data["go"] is False and data["headers_seen"] == 0 and data["pclntab"] is None
    assert data["functions"] == [] and data["text_base"] is None and result["warnings"] == []


def test_go_elf_decoded_with_the_runtimes_moduledata(plugin_registry, tmp_path):
    result = call(plugin_registry, "entry-finder.find_go_functions", path=write(tmp_path, "go", go_elf()))
    data = ok(result)
    assert data["go"] is True and data["headers_seen"] == 1
    assert data["pclntab"] == {"file_offset": 0x2000, "address": "0x600000", "version": "1.20", "pointer_size": 8,
                               "function_count": 5, "header_text_start": None}
    assert data["text_base"] == {"source": "moduledata_text", "address": "0x401000"}
    assert data["functions"] == [{"name": "main.main", "address": "0x4a1b20", "text_offset": 0xA0B20},
                                 {"name": "runtime.main", "address": "0x436000", "text_offset": 0x35000}]
    assert result["warnings"] == []


def test_go_elf_decoded_with_the_header_text_start(plugin_registry, tmp_path):
    path = write(tmp_path, "go", go_elf(header_text=None, moduledata=False))
    data = ok(call(plugin_registry, "entry-finder.find_go_functions", path=path, names=["main.mainly"]))
    assert data["text_base"] == {"source": "header_text_start", "address": "0x401000"}
    assert data["pclntab"]["header_text_start"] == "0x401000"
    assert addresses(data) == {"main.main": "0x4a1b20", "runtime.main": "0x436000", "main.mainly": "0x4a1c00"}


def test_go_elf32_pointer_size_four(plugin_registry, tmp_path):
    path = write(tmp_path, "go32", go_elf(header_text=None, moduledata=False, bits=32))
    data = ok(call(plugin_registry, "entry-finder.find_go_functions", path=path))
    assert data["pclntab"]["pointer_size"] == 4 and addresses(data)["main.main"] == "0x4a1b20"


def test_go_pe_decoded_with_the_text_section(plugin_registry, tmp_path):
    result = call(plugin_registry, "entry-finder.find_go_functions", path=write(tmp_path, "go.exe", go_pe()))
    data = ok(result)
    assert data["pclntab"]["address"] == "0x600000" and data["pclntab"]["header_text_start"] is None
    assert data["text_base"] == {"source": "text_section", "address": "0x401000"}
    assert addresses(data) == {"main.main": "0x4a1b20", "runtime.main": "0x436000"}


def test_go_unplaceable_text_base_is_reported_not_guessed(plugin_registry, tmp_path):
    path = write(tmp_path, "go", go_elf(header_text=0x900000, moduledata=False))  # textStart is not code
    result = call(plugin_registry, "entry-finder.find_go_functions", path=path)
    data = ok(result)
    assert data["go"] is True and data["text_base"] is None
    assert addresses(data) == {"main.main": None, "runtime.main": None}
    assert data["functions"][0]["text_offset"] == 0xA0B20
    assert any("no text base gives addresses inside the executable code" in item for item in result["warnings"])


def test_go_caller_text_start_on_raw_data(plugin_registry, tmp_path):
    path = write(tmp_path, "pclntab.bin", bytes(16) + build_pclntab(FUNCTIONS, header_text=0))
    unresolved = call(plugin_registry, "entry-finder.find_go_functions", path=path)
    assert ok(unresolved)["go"] is True and addresses(unresolved["data"])["main.main"] is None
    result = call(plugin_registry, "entry-finder.find_go_functions", path=path, text_start="0x401000")
    data = ok(result)
    assert data["file"]["format"] == "raw" and data["pclntab"]["file_offset"] == 16
    assert data["pclntab"]["address"] is None
    assert data["text_base"] == {"source": "caller", "address": "0x401000"}
    assert addresses(data)["main.main"] == "0x4a1b20"
    assert any("could not be checked" in item for item in result["warnings"])


def test_go_absolute_entries(plugin_registry, tmp_path):
    path = write(tmp_path, "pclntab.bin", build_pclntab(FUNCTIONS, version="1.16"))
    result = call(plugin_registry, "entry-finder.find_go_functions", path=path)
    data = ok(result)
    assert data["text_base"] == {"source": "absolute_entries", "address": None}
    assert data["functions"][0] == {"name": "main.main", "address": "0x4a1b20", "text_offset": None}
    assert any("could not be checked" in item for item in result["warnings"])


def test_go_absolute_entries_outside_the_code_are_dropped(plugin_registry, tmp_path):
    outside = [("runtime.main", 0x936000), ("main.main", 0x9A1B20)]
    path = write(tmp_path, "go", go_elf(version="1.2", moduledata=False, functions=outside))
    result = call(plugin_registry, "entry-finder.find_go_functions", path=path)
    data = ok(result)
    assert data["go"] is True and data["text_base"] is None and addresses(data)["main.main"] is None
    assert any("outside the executable parts" in item for item in result["warnings"])


def test_go_unreadable_segment_table_is_a_warning(plugin_registry, tmp_path):
    table = build_pclntab(FUNCTIONS, header_text=None)
    image = build_elf([TEXT, (4, 0x600000, 0, table)], phoff=0x7FFFFF00)  # program headers outside the file
    result = call(plugin_registry, "entry-finder.find_go_functions", path=write(tmp_path, "go", image))
    data = ok(result)
    assert data["text_base"]["source"] == "header_text_start" and data["pclntab"]["address"] is None
    assert any("segment table could not be read" in item for item in result["warnings"])


def test_go_missing_names_and_damaged_tables(plugin_registry, tmp_path):
    path = write(tmp_path, "go", go_elf())
    result = call(plugin_registry, "entry-finder.find_go_functions", path=path, names=["main.main", "absent.fn"])
    assert [item["name"] for item in ok(result)["functions"]] == ["main.main", "runtime.main"]
    assert "not in the pclntab: absent.fn" in result["warnings"]
    damaged = bytearray(build_pclntab(FUNCTIONS))
    damaged[8:16] = (5_000_000).to_bytes(8, "little")  # an absurd function count
    result = call(plugin_registry, "entry-finder.find_go_functions", path=write(tmp_path, "bad", bytes(damaged)))
    data = ok(result)
    assert data["go"] is False and data["headers_seen"] == 1
    assert any("could not be decoded" in item for item in result["warnings"])


def test_go_rejects_empty_files_and_bad_arguments(plugin_registry, tmp_path, tiny_pe):
    result = call(plugin_registry, "entry-finder.find_go_functions", path=write(tmp_path, "empty", b""))
    assert result["error"]["code"] == "unsupported_binary"
    result = call(plugin_registry, "entry-finder.find_go_functions", path=tiny_pe, names=["x"] * 17)
    assert result["error"]["code"] == "invalid_input"
    result = call(plugin_registry, "entry-finder.find_go_functions", path=tiny_pe, text_start="0xZZ")
    assert result["error"]["code"] == "invalid_input"
    result = call(plugin_registry, "entry-finder.find_go_functions", path=tiny_pe, names=["main.ok", "bad\ud800"])
    assert result["error"]["code"] == "invalid_input" and "$.names[1]" in result["error"]["message"]


def test_go_pe_sections_sharing_file_bytes_are_searched_once(plugin_registry, tmp_path):
    table = build_pclntab(FUNCTIONS, header_text=0)
    image = bytearray(build_pe([(".text", 0x1000, 0x100000, b"\xcc" * 0x200, 0x60000020),
                                (".rdata", 0x200000, len(table), table, 0x40000040),
                                (".alias", 0x300000, len(table), table, 0x40000040)]))
    first = 0x40 + 4 + 20 + 0xF0  # the section table
    raw = struct.unpack_from("<I", image, first + 40 + 20)[0]
    struct.pack_into("<I", image, first + 80 + 20, raw)  # .alias maps the same file bytes as .rdata
    data = ok(call(plugin_registry, "entry-finder.find_go_functions", path=write(tmp_path, "alias.exe", bytes(image))))
    assert data["text_base"] == {"source": "text_section", "address": "0x401000"}
    assert addresses(data)["main.main"] == "0x4a1b20"


# ---------------------------------------------------------------------------
# entry-finder.identify_runtimes
# ---------------------------------------------------------------------------

def test_identify_runtimes_of_a_plain_pe(plugin_registry, tiny_pe):
    data = ok(call(plugin_registry, "entry-finder.identify_runtimes", path=tiny_pe))
    assert data["runtimes"] == []
    assert data["go"] == {"detected": False, "pclntab_file_offset": None, "pclntab_version": None}
    assert data["rust"] == {"detected": False, "panic_locations": False, "symbol_names": []}


def test_identify_rust_and_go(plugin_registry, tmp_path):
    rust = build_elf([TEXT, (4, 0x600000, 0, RUST_PANIC + b"rust_begin_unwind\x00__rust_alloc\x00")])
    data = ok(call(plugin_registry, "entry-finder.identify_runtimes", path=write(tmp_path, "rust", rust)))
    assert data["runtimes"] == ["rust"]
    assert data["rust"] == {"detected": True, "panic_locations": True,
                            "symbol_names": ["rust_begin_unwind", "__rust_alloc"]}
    symbols_only = build_elf([TEXT, (4, 0x600000, 0, b"__rust_dealloc\x00")])
    data = ok(call(plugin_registry, "entry-finder.identify_runtimes", path=write(tmp_path, "sym", symbols_only)))
    assert data["rust"] == {"detected": True, "panic_locations": False, "symbol_names": ["__rust_dealloc"]}
    data = ok(call(plugin_registry, "entry-finder.identify_runtimes", path=write(tmp_path, "go", go_elf())))
    assert data["runtimes"] == ["go"]
    assert data["go"] == {"detected": True, "pclntab_file_offset": 0x2000, "pclntab_version": "1.20"}


def test_hostile_files_always_give_a_clean_envelope(plugin_registry, tmp_path):
    import random

    rnd = random.Random(7)
    pe, elf, gope = build_tiny_pe(), go_elf(), go_pe()
    paths = [str(tmp_path / "absent.bin"), str(tmp_path)]
    paths += [write(tmp_path, f"cut{index}", base[:size]) for index, (base, size) in enumerate(
        [(pe, 1), (pe, 0x3F), (pe, 0x100), (elf, 4), (elf, 70), (elf, 0x2010), (gope, 0x500)])]
    paths.append(write(tmp_path, "random", bytes(rnd.getrandbits(8) for _ in range(4096))))
    for index in range(12):
        mutated = bytearray(rnd.choice([pe, elf, gope]))
        for _ in range(16):
            mutated[rnd.randrange(len(mutated))] = rnd.getrandbits(8)
        paths.append(write(tmp_path, f"flip{index}", bytes(mutated)))
    analysis = {"entry": {"address": "0x401040"}, "functions": [glibc_start()],
                "binary": {"image_base": "0xffffffffffffffff"}}
    for path in paths:
        for tool in TOOL_NAMES[:3]:
            result = call(plugin_registry, tool, path=path)
            assert result["ok"] or result["error"]["code"] != "internal_error", (path, tool, result["error"])
        result = find(plugin_registry, analysis, path=path)
        assert result["ok"] or result["error"]["code"] != "internal_error", (path, result["error"])


def test_identify_runtimes_refuses_empty_files(plugin_registry, tmp_path):
    result = call(plugin_registry, "entry-finder.identify_runtimes", path=write(tmp_path, "empty", b""))
    assert result["error"]["code"] == "unsupported_binary"


# ---------------------------------------------------------------------------
# entry-finder.find_entry_points: Binary Ninja data shaped as the plugin's CallExtractor reads MLIL
# ---------------------------------------------------------------------------

ELF_EXE = {"format": "elf", "bits": 64, "machine": "x86_64", "endian": "little", "image_type": "exe",
           "image_base": "0x400000", "entry": "0x401040", "interpreter": "/lib64/ld-linux-x86-64.so.2"}
PE_EXE = {"format": "pe", "bits": 64, "machine": "x86_64", "endian": "little", "image_type": "exe",
          "subsystem": "console", "image_base": "0x140000000", "entry": "0x140001400",
          "libraries": ["api-ms-win-crt-runtime-l1-1-0.dll", "KERNEL32.dll"]}


def glibc_start(main: str = "0x401136", *, explicit: bool = True) -> Dict[str, Any]:
    """glibc ``_start``: __libc_start_main(main, argc, argv, init, fini, rtld_fini, stack_end); hlt."""
    target: Dict[str, Any] = {"address": "0x403ff0", "name": "__libc_start_main"}
    main_arg: Dict[str, Any] = {"address": main}
    if explicit:
        target["imported"] = True
        main_arg["code"] = True
    return {"address": "0x401040", "name": "_start", "calls": [{
        "site": "0x401061", "target": target, "noreturn": True,
        "args": [main_arg, {}, {"stack": True}, {"address": 0}, {"address": 0}, {"param": 2}, {"stack": True}]}]}


def find(plugin_registry, analysis: Dict[str, Any], **arguments) -> Dict[str, Any]:
    return call(plugin_registry, "entry-finder.find_entry_points", analysis=analysis, **arguments)


def test_find_main_behind_glibc(plugin_registry):
    analysis = {"entry": {"address": "0x401040", "name": "_start"}, "functions": [glibc_start()], "binary": ELF_EXE}
    result = find(plugin_registry, analysis)
    data = ok(result)
    best = data["best"]
    assert best["address"] == "0x401136" and best["kind"] == "main" and best["name"] == "main"
    assert best["kind_label"] == "console main" and best["meets_threshold"] is True
    assert best["runtime"] and best["recognizer"] and best["evidence"] and best["prototype"].startswith("int main")
    assert 0.5 <= best["confidence"] <= 0.99 and best["parent"] is None and best["name_before"] is None
    assert data["entries"][0] == best and data["threshold"] == 0.5
    assert data["summary"].startswith("main (console main) at 0x401136")
    assert data["header_source"] == "analysis" and data["header"]["interpreter"] == "/lib64/ld-linux-x86-64.so.2"
    # rustc, Go and D mains are found behind the C main: the refinement recognizers ask for main's calls
    assert data["functions"] == {"supplied": 1, "read": 1, "missing": [{"address": "0x401136", "name": None}]}
    assert any("can find, confirm or refine" in item for item in result["warnings"])
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False


def test_imports_and_known_functions_fill_in_the_flags(plugin_registry):
    analysis = {"entry": {"address": "0x401040"}, "functions": [glibc_start(explicit=False)], "binary": ELF_EXE,
                "imports": [{"address": "0x403ff0", "name": "__libc_start_main"}],
                "known_functions": [{"address": "0x401040", "name": "_start"}, {"address": "0x401136", "name": ""}]}
    best = ok(find(plugin_registry, analysis))["best"]
    assert best["address"] == "0x401136" and best["kind"] == "main"
    by_name = dict(analysis, imports=[{"name": "__libc_start_main"}])  # an import thunk named after the import
    assert ok(find(plugin_registry, by_name))["best"]["address"] == "0x401136"


def test_name_probes_report_only_functions_that_exist(plugin_registry):
    known = [{"address": "0x401136", "name": "main"}, {"address": "0x401040", "name": "_start"}]
    analysis = {"entry": {"address": "0x401040"}, "functions": [glibc_start()], "binary": ELF_EXE,
                "known_functions": known}
    data = ok(find(plugin_registry, analysis))
    assert data["best"]["name_before"] == "main"
    assert data["functions"]["missing"] == [{"address": "0x401136", "name": "main"}]
    supplied = dict(analysis, functions=[glibc_start(), {"address": "0x401136", "name": "main", "calls": []}])
    data = ok(find(plugin_registry, supplied))
    assert data["functions"] == {"supplied": 2, "read": 2, "missing": []}


def msvc_functions(*, supply_common_main: bool = True) -> List[Dict[str, Any]]:
    """Stripped Visual C++ (UCRT) start-up: mainCRTStartup -> __scrt_common_main_seh -> main(argc, argv, envp)."""
    def internal(address: str, *args: Dict[str, Any]) -> Dict[str, Any]:
        return {"target": {"address": address}, "args": list(args)}

    def imported(name: str, *args: Dict[str, Any]) -> Dict[str, Any]:
        return {"target": {"name": name}, "args": list(args)}

    seh = [internal("0x140001600", {"address": 1}), internal("0x140001680"),
           imported("_initterm_e", {"address": "0x140002000"}, {"address": "0x140002010"}),
           imported("_initterm", {"address": "0x140002020"}, {"address": "0x140002030"}),
           internal("0x140001700", {}), internal("0x140001740"), internal("0x140001780", {}),
           internal("0x140001740"), internal("0x140001780", {}),
           imported("_register_thread_local_exe_atexit_callback", {}),
           imported("_get_initial_narrow_environment"), imported("__p___argv"), imported("__p___argc"),
           internal("0x140001000", {}, {}, {}),
           internal("0x1400017c0"), imported("exit", {}), imported("_cexit"),
           internal("0x140001800", {"address": 1}, {"address": 0}),
           internal("0x1400017c0"), imported("_exit", {}), imported("_c_exit")]
    functions = [{"address": "0x140001400", "name": "", "calls": [internal("0x140001a00"), internal("0x140001200")]}]
    if supply_common_main:
        functions.append({"address": "0x140001200", "calls": seh})
    return functions


MSVC_IMPORTS = [{"name": name} for name in (
    "_initterm_e", "_initterm", "_register_thread_local_exe_atexit_callback", "_get_initial_narrow_environment",
    "__p___argv", "__p___argc", "exit", "_cexit", "_exit", "_c_exit")]


def test_find_main_behind_a_stripped_visual_cpp_runtime(plugin_registry):
    analysis = {"entry": {"address": "0x140001400"}, "functions": msvc_functions(), "imports": MSVC_IMPORTS,
                "binary": PE_EXE}
    result = find(plugin_registry, analysis)
    data = ok(result)
    assert data["best"]["address"] == "0x140001000" and data["best"]["kind"] == "main"
    assert data["header"]["libraries"] == ["api-ms-win-crt-runtime-l1-1-0.dll", "kernel32.dll"]
    assert data["functions"]["supplied"] == 2 and data["functions"]["read"] >= 2


def test_functions_the_walk_needs_are_listed(plugin_registry):
    analysis = {"entry": {"address": "0x140001400"}, "functions": msvc_functions(supply_common_main=False),
                "imports": MSVC_IMPORTS, "binary": PE_EXE}
    result = find(plugin_registry, analysis)
    data = ok(result)
    assert {"address": "0x140001200", "name": None} in data["functions"]["missing"]
    assert any("whose calls were not supplied" in item and "0x140001200" in item for item in result["warnings"])


def test_more_missing_functions_than_listed_marks_the_result_truncated(plugin_registry):
    calls = [{"target": {"address": hex(0x402000 + 0x10 * index)}} for index in range(40)]
    analysis = {"entry": {"address": "0x401000"}, "functions": [{"address": "0x401000", "calls": calls}],
                "binary": PE_EXE}
    result = find(plugin_registry, analysis)
    data = ok(result)
    assert len(data["functions"]["missing"]) == 32 and result["meta"]["truncated"] is True
    assert any("functions.missing lists the first 32" in item for item in result["warnings"])
    assert any(", ...)" in item for item in result["warnings"])


def rust_functions(*, stripped: bool = False) -> List[Dict[str, Any]]:
    """glibc start -> rustc's C main -> lang_start; stripped release builds call lang_start_internal(&main, vtable, ...)."""
    if stripped:
        vtable = {"address": "0x44b6a8", "fields": [  # rustc's dyn Fn vtable {drop, size, align, call_once, ...}
            {"address": 0}, {"address": 8}, {"address": 8}, {"address": "0x408c00", "code": True},
            {"address": "0x408c40", "code": True}, {"address": "0x408c40", "code": True}]}
        lang_start = {"target": {"address": "0x42d3f0"}, "returned": True,
                      "args": [{"address": "0x408a30", "code": True}, vtable, {"param": 0}, {"param": 1},
                               {"address": 0}]}
        c_main: Dict[str, Any] = {"address": "0x408be0", "calls": [lang_start]}
    else:
        lang_start = {"target": {"address": "0x408b50", "name": "std::rt::lang_start<()>"}, "tail": True,
                      "args": [{"address": "0x408a30", "name": "hello::main", "code": True}, {"param": 0},
                               {"param": 1}, {"address": 0}]}
        c_main = {"address": "0x408be0", "name": "main", "calls": [lang_start]}
    return [glibc_start("0x408be0"), c_main]


def test_rust_main_by_name(plugin_registry):
    analysis = {"entry": {"address": "0x401040"}, "functions": rust_functions(), "binary": ELF_EXE}
    data = ok(find(plugin_registry, analysis))
    assert data["best"]["address"] == "0x408a30" and data["best"]["kind"] == "rust_main"
    assert data["best"]["parent"] == "0x408be0" and data["best"]["name_before"] == "hello::main"
    assert {item["kind"]: item["address"] for item in data["entries"]}["main"] == "0x408be0"


def test_stripped_rust_main_needs_runtime_evidence(plugin_registry):
    analysis = {"entry": {"address": "0x401040"}, "functions": rust_functions(stripped=True), "binary": ELF_EXE,
                "runtimes": ["rust"]}
    data = ok(find(plugin_registry, analysis))
    assert data["best"]["address"] == "0x408a30" and data["best"]["kind"] == "rust_main"
    assert any("dyn Fn vtable" in line for line in data["best"]["evidence"])
    without = ok(find(plugin_registry, dict(analysis, runtimes=[])))
    assert without["best"]["address"] == "0x408be0" and without["best"]["kind"] == "main"
    assert any("no rust evidence" in note for note in without["notes"])


def test_rust_evidence_read_from_the_file(plugin_registry, tmp_path):
    image = build_elf([TEXT, (4, 0x600000, 0, RUST_PANIC)], interp=b"/lib64/ld-linux-x86-64.so.2\x00")
    analysis = {"entry": {"address": "0x401040"}, "functions": rust_functions(stripped=True)}
    data = ok(find(plugin_registry, analysis, path=write(tmp_path, "hello", image)))
    assert data["best"]["kind"] == "rust_main" and data["header_source"] == "file"
    plain = build_elf([TEXT], interp=b"/lib64/ld-linux-x86-64.so.2\x00")
    data = ok(find(plugin_registry, analysis, path=write(tmp_path, "plain", plain)))
    assert data["best"]["kind"] == "main" and data["best"]["address"] == "0x408be0"


def test_header_from_the_file_is_rebased_to_the_view(plugin_registry, tmp_path):
    image = build_elf([TEXT], interp=b"/lib64/ld-linux-x86-64.so.2\x00")
    path = write(tmp_path, "a.out", image)
    analysis = {"entry": {"address": "0x401040"}, "functions": [glibc_start()],
                "binary": {"format": "pe", "image_base": "0x10401000"}}
    result = find(plugin_registry, analysis, path=path)
    data = ok(result)
    assert data["header_source"] == "file" and data["header"]["format"] == "elf"  # the file's header wins
    assert data["header"]["image_base"] == "0x10401000" and data["header"]["entry"] == "0x10401040"
    assert any("rebased by +0x10000000" in note for note in data["notes"])
    by_entry = ok(find(plugin_registry, dict(analysis, binary={"entry": "0x401140"}), path=path))
    assert by_entry["header"]["entry"] == "0x401140" and by_entry["best"]["address"] == "0x401136"
    meta_inputs = result["meta"]["inputs"]
    assert meta_inputs[0]["name"] == "a.out" and result["meta"]["analysis_source"] == "caller_supplied"


def test_unreadable_file_header_falls_back_to_the_supplied_one(plugin_registry, tmp_path):
    path = write(tmp_path, "noise", bytes(range(1, 200)))
    analysis = {"entry": {"address": "0x401040"}, "functions": [glibc_start()], "binary": ELF_EXE}
    result = find(plugin_registry, analysis, path=path)
    data = ok(result)
    assert data["header_source"] == "analysis" and data["best"]["address"] == "0x401136"
    assert any("could not be read" in item for item in result["warnings"])


def test_go_main_from_the_files_pclntab(plugin_registry, tmp_path):
    analysis = {"entry": {"address": "0x463f00", "name": "_rt0_amd64_linux"}, "functions": [
        {"address": "0x463f00", "name": "_rt0_amd64_linux", "calls": [{"target": {"address": "0x464000"}}]}]}
    data = ok(find(plugin_registry, analysis, path=write(tmp_path, "go", go_elf())))
    assert data["go_symbols"] == [{"name": "main.main", "address": "0x4a1b20"},
                                  {"name": "runtime.main", "address": "0x436000"}]
    assert data["best"]["address"] == "0x4a1b20" and data["best"]["kind"] == "go_main"
    assert any("located through the pclntab" in note for note in data["notes"])
    unplaceable = write(tmp_path, "go2", go_elf(header_text=0x900000, moduledata=False))
    assert ok(find(plugin_registry, analysis, path=unplaceable))["go_symbols"] == []
    crowded = dict(analysis, symbols=[{"name": f"pkg.f{index}", "address": 0x500000 + index} for index in range(63)])
    result = find(plugin_registry, crowded, path=write(tmp_path, "go3", go_elf()))
    assert result["error"]["code"] == "invalid_input" and "name 65 functions together" in result["error"]["message"]


def test_go_main_from_supplied_symbols(plugin_registry):
    analysis = {"entry": {"address": "0x463f00"}, "functions": [], "binary": ELF_EXE,
                "symbols": [{"name": "main.main", "address": "0x4a1b20"}]}
    result = find(plugin_registry, analysis)
    data = ok(result)
    assert data["best"]["kind"] == "go_main" and data["best"]["confidence"] == 0.95
    assert any("no call list for the entry function 0x463f00" in item for item in result["warnings"])
    assert data["functions"] == {"supplied": 0, "read": 0, "missing": []}


def test_nothing_found_is_an_honest_answer(plugin_registry):
    analysis = {"entry": {"address": "0x401000"}, "functions": [{"address": "0x401000", "calls": []}]}
    result = find(plugin_registry, analysis, min_confidence=0.9)
    data = ok(result)
    assert data["best"] is None and data["entries"] == [] and data["header"] is None
    assert data["summary"].startswith("No program entry point") and data["threshold"] == 0.9
    assert any("no header facts" in item for item in result["warnings"])
    assert any("no program entry point was recognized in the supplied data" in item for item in result["warnings"])


def test_threshold_is_reported_per_entry(plugin_registry):
    analysis = {"entry": {"address": "0x401040"}, "functions": [glibc_start()], "binary": ELF_EXE}
    data = ok(find(plugin_registry, analysis, min_confidence=1.0))
    assert data["best"]["meets_threshold"] is False and data["entries"][0]["meets_threshold"] is False


@pytest.mark.parametrize("analysis, fragment", [
    ({"entry": {"address": "0x401000"}, "functions": [{"address": "0x401000", "calls": []},
                                                      {"address": 4198400, "calls": []}]},
     "$.analysis.functions[1] repeats the function 0x401000"),
    ({"entry": {"address": "0x401000"}, "functions": [{"address": "0x401000", "calls": [
        {"target": {"address": "0x402000", "name": "bad\x00name"}}]}]},
     "$.analysis.functions[0].calls[0].target is not a valid reference"),
    ({"entry": {"address": "0x401000"}, "functions": [], "binary": {"format": "elf", "libraries": ["a\x00b"]}},
     "$.analysis.binary is not valid header information"),
    ({"entry": {"address": "0x401000"}, "functions": [], "symbols": [{"name": "main.\x00", "address": 1}]},
     "rejected by the matcher"),
    ({"functions": []}, "$.analysis"),
    ({"entry": {"address": "0x401000"}, "functions": [], "extra": 1}, "$.analysis"),
    ({"entry": {"address": "-5"}, "functions": []}, "$.analysis.entry.address"),
])
def test_invalid_analysis_is_rejected(plugin_registry, analysis, fragment):
    result = find(plugin_registry, analysis)
    assert result["error"]["code"] == "invalid_input", result
    assert fragment in result["error"]["message"]


# ---------------------------------------------------------------------------
# defensive branches, through a stand-in matcher
# ---------------------------------------------------------------------------

def with_stand_in_matcher(monkeypatch, analyze):
    real_import = plugins.import_core
    real = real_import(PLUGIN, "entry_finder", "matcher")

    class StandIn:
        MatchReport = real.MatchReport

    StandIn.analyze = staticmethod(analyze)

    def import_core(plugin_id, pkg, module=""):
        return StandIn if module == "matcher" else real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", import_core)
    return real


ANALYSIS = {"entry": {"address": "0x401040"}, "functions": [glibc_start()], "binary": ELF_EXE}


def test_a_walk_cut_short_by_the_deadline_is_a_timeout(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN)
    models = plugins.import_core(PLUGIN, "entry_finder", "models")
    asked = []

    def analyze(entry_calls, patterns, *, resolve, **kwargs):
        time.sleep(0.3)
        asked.append(resolve(models.Ref(addr=0x401040)))  # past the deadline: the resolver stops answering
        return real.MatchReport(entries=())

    real = with_stand_in_matcher(monkeypatch, analyze)
    result = registry.dispatch("entry-finder.find_entry_points", {"analysis": ANALYSIS},
                               deadline=time.monotonic() + 0.2)
    assert result["error"]["code"] == "timeout" and asked == [None]


@pytest.mark.parametrize("module, function, tool, image", [
    ("gopclntab", "find_tables", "entry-finder.find_go_functions", "go"),
    ("gopclntab", "lookup", "entry-finder.find_go_functions", "go"),
    ("gopclntab", "moduledata_text", "entry-finder.find_go_functions", "go"),
    ("runtimes", "find_markers", "entry-finder.identify_runtimes", "plain"),
])
def test_core_scans_get_the_calls_stop_callback(plugin_registry, monkeypatch, tmp_path, module, function, tool,
                                                image):
    # A crafted pclntab can make one lookup walk millions of records: every core scan must poll the deadline.
    registry = plugin_registry(PLUGIN)
    data = go_elf() if image == "go" else build_elf([TEXT], interp=b"/lib64/ld-linux-x86-64.so.2\x00")
    path = write(tmp_path, image, data)
    real_import = plugins.import_core
    real = real_import(PLUGIN, "entry_finder", module)
    for name in ("errors", "reader", "binfmt", "gopclntab", "runtimes"):
        real_import(PLUGIN, "entry_finder", name)  # imported before the deadline starts to run
    seen = []

    class Probe:
        def __getattr__(self, name):
            return getattr(real, name)

    def scan(*args, **kwargs):
        seen.append(kwargs.get("cancelled"))
        time.sleep(0.3)  # past the call's deadline: the real scan must stop at its first poll
        return getattr(real, function)(*args, **kwargs)

    probe = Probe()
    setattr(probe, function, scan)

    def import_core(plugin_id, pkg, name=""):
        return probe if name == module else real_import(plugin_id, pkg, name)

    monkeypatch.setattr(plugins, "import_core", import_core)
    result = registry.dispatch(tool, {"path": path}, deadline=time.monotonic() + 0.2)
    assert result["error"]["code"] == "timeout", result
    assert seen and all(callable(stop) for stop in seen), seen


def test_overlong_notes_are_capped_and_flagged(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN)

    def analyze(*args, **kwargs):
        return real.MatchReport(entries=(), notes=tuple(f"note {index}" for index in range(80)))

    real = with_stand_in_matcher(monkeypatch, analyze)
    result = registry.dispatch("entry-finder.find_entry_points", {"analysis": ANALYSIS})
    data = ok(result)
    assert len(data["notes"]) == entry_finder.MAX_NOTES and result["meta"]["truncated"] is True
    assert any("notes lists the first 64 of 80" in item for item in result["warnings"])


def test_core_model_rejections_of_a_call_become_input_errors(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN)
    real_import = plugins.import_core
    models = real_import(PLUGIN, "entry_finder", "models")
    errors = real_import(PLUGIN, "entry_finder", "errors")

    class StandIn:
        Ref = models.Ref

        @staticmethod
        def Call(**kwargs):
            raise errors.ModelError("Call.site must be an address")

    def import_core(plugin_id, pkg, module=""):
        return StandIn if module == "models" else real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", import_core)
    result = registry.dispatch("entry-finder.find_entry_points", {"analysis": ANALYSIS})
    assert result["error"]["code"] == "invalid_input"
    assert "$.analysis.functions[0].calls[0] is not a valid call" in result["error"]["message"]


def test_matcher_rejections_become_input_errors(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN)
    errors = plugins.import_core(PLUGIN, "entry_finder", "errors")

    def analyze(*args, **kwargs):
        raise errors.ParseError("call #0: a name is longer than 1024 characters")

    with_stand_in_matcher(monkeypatch, analyze)
    result = registry.dispatch("entry-finder.find_entry_points", {"analysis": ANALYSIS})
    assert result["error"] == {"code": "invalid_input", "message": "the supplied analysis was rejected by the "
                               "matcher: call #0: a name is longer than 1024 characters"}


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

def real_registry(plugin_registry):
    binaries = system_binaries()
    if not binaries:
        pytest.skip("no system binaries on this platform")
    roots = tuple(sorted({os.path.dirname(path) for path in binaries}))
    return plugin_registry(PLUGIN, allowed_roots=roots), binaries


@requires_real_binaries
def test_real_system_binaries(plugin_registry):
    import sys

    registry, binaries = real_registry(plugin_registry)
    platform = "linux" if sys.platform.startswith("linux") else sys.platform
    for path in binaries:
        header = registry.dispatch("entry-finder.parse_header", {"path": path})
        assert header["ok"] is True, (path, header["error"])
        assert header["data"]["header"]["format"] in NATIVE_FORMATS.get(platform, ("pe", "elf", "macho"))
        go = registry.dispatch("entry-finder.find_go_functions", {"path": path})
        assert go["ok"] is True and go["data"]["go"] is False, path
        runtimes = registry.dispatch("entry-finder.identify_runtimes", {"path": path})
        assert runtimes["ok"] is True and "go" not in runtimes["data"]["runtimes"], path


@requires_real_binaries
def test_real_notepad(plugin_registry):
    notepad = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")
    if not os.path.isfile(notepad):
        pytest.skip("notepad.exe is not available")
    registry = plugin_registry(PLUGIN, allowed_roots=(os.path.dirname(notepad),))
    header = registry.dispatch("entry-finder.parse_header", {"path": notepad})["data"]["header"]
    assert header["format"] == "pe" and header["machine"] == "x86_64" and header["bits"] == 64
    assert header["image_type"] == "exe" and header["subsystem"] == "gui" and header["dotnet"] is False
    assert header["image_base"] == "0x140000000" and header["entry"] is not None
    assert "kernel32.dll" in header["libraries"] or any(lib.startswith("api-ms-win-") for lib in header["libraries"])
    assert registry.dispatch("entry-finder.find_go_functions", {"path": notepad})["data"]["go"] is False
    runtimes = registry.dispatch("entry-finder.identify_runtimes", {"path": notepad})["data"]
    assert runtimes["runtimes"] == [] and runtimes["rust"]["detected"] is False
    # a Visual C++ wWinMain start-up chain at notepad's real entry point, with the header read from the file
    entry = header["entry"]
    analysis = {
        "entry": {"address": entry, "name": "wWinMainCRTStartup"},
        "functions": [
            {"address": entry, "calls": [{"target": {"address": "0x140001a00"}},
                                         {"target": {"address": "0x140001200"}}]},
            {"address": "0x140001200", "calls": [
                {"target": {"name": "_initterm_e"}, "args": [{"address": 1}, {"address": 2}]},
                {"target": {"name": "_initterm"}, "args": [{"address": 3}, {"address": 4}]},
                {"target": {"name": "GetStartupInfoW"}, "args": [{"stack": True}]},
                {"target": {"name": "_get_wide_winmain_command_line"}},
                {"target": {"address": "0x140003000"},
                 "args": [{"address": "0x140000000"}, {"address": 0}, {}, {}]},
                {"target": {"name": "exit"}, "args": [{}]}]}],
        "imports": [{"name": name} for name in ("_initterm_e", "_initterm", "GetStartupInfoW",
                                                "_get_wide_winmain_command_line", "exit")],
    }
    result = registry.dispatch("entry-finder.find_entry_points", {"analysis": analysis, "path": notepad})
    data = result["data"]
    assert result["ok"] is True, result["error"]
    assert data["header_source"] == "file" and data["best"]["address"] == "0x140003000"
    assert data["best"]["kind"] == "wwinmain"


@requires_real_binaries
def test_real_cmd_matches_the_core(plugin_registry):
    cmd = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
    if not os.path.isfile(cmd):
        pytest.skip("cmd.exe is not available")
    registry = plugin_registry(PLUGIN, allowed_roots=(os.path.dirname(cmd),))
    binfmt = plugins.import_core(PLUGIN, "entry_finder", "binfmt")
    with open(cmd, "rb") as handle:
        raw = handle.read()
    expected = binfmt.sniff(raw)  # what the plugin's binary_info parses from the file behind the view
    pe = struct.unpack_from("<I", raw, 0x3C)[0]
    header = registry.dispatch("entry-finder.parse_header", {"path": cmd})["data"]["header"]
    assert header["format"] == "pe" and header["subsystem"] == "console" and header["image_type"] == "exe"
    assert header["entry"] == hex(expected.entry) and header["libraries"] == list(expected.libraries)
    entry_rva = struct.unpack_from("<I", raw, pe + 24 + 16)[0]  # AddressOfEntryPoint, read independently
    assert int(header["entry"], 16) == int(header["image_base"], 16) + entry_rva
    assert registry.dispatch("entry-finder.find_go_functions", {"path": cmd})["data"]["go"] is False
    assert registry.dispatch("entry-finder.identify_runtimes", {"path": cmd})["data"]["runtimes"] == []
