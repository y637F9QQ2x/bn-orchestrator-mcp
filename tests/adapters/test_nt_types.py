"""nt-types adapter tests (need an nt-types checkout: see the plugin_registry fixture).

Every input is synthetic and built here: small PE32/PE32+ images with an export table of system-call stubs,
an ntdll.dll import, delay-load imports, TLS callbacks, a load configuration, a CodeView debug record and
the smaller directories.  Tests that read real system binaries are gated by BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import os
import struct
import sys
import time

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import nt_types
from bn_orchestrator.adapters.base import TOOL_NAME_PATTERN, StrictValidator
from bn_orchestrator.manifest import load_fragments

TESTS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if TESTS_DIR not in sys.path:  # realbin lives next to conftest.py
    sys.path.insert(0, TESTS_DIR)

import realbin  # noqa: E402

PLUGIN = "nt-types"
TOOL_NAMES = [
    "nt-types.parse_pe", "nt-types.list_exports", "nt-types.list_imports", "nt-types.find_syscall_stubs",
    "nt-types.resolve_prototypes", "nt-types.list_types", "nt-types.list_members", "nt-types.resolve_members",
    "nt-types.classify_segment_accesses",
]

# ---------------------------------------------------------------------------
# synthetic PE images
# ---------------------------------------------------------------------------

SECTION_RVA = 0x1000
SECTION_SIZE = 0x1000
STUB_X64 = {0x0F: bytes.fromhex("4c8bd1b80f0000000f05c3"), 0x18: bytes.fromhex("4c8bd1b8180000000f05c3"),
            0x7FF: bytes.fromhex("4c8bd1b8ff0700000f05c3")}
STUB_X86 = {number: b"\xb8" + struct.pack("<I", number) + bytes.fromhex("ba0003fe7fff12c20400")
            for number in (0x0F, 0x18, 0x7FF)}
NOT_A_STUB = bytes.fromhex("33c0c3")  # xor eax, eax; ret
EXPORTS = [  # (name, rva of the code or forwarder)
    ("NtClose", 0x1000), ("NtAllocateVirtualMemory", 0x1020), ("RtlGetVersion", 0x1040),
    ("NtMadeUpService", 0x1060), ("RtlForwarded", 0x13C0),
]


def _put(buffer: bytearray, rva: int, data: bytes) -> None:
    start = rva - SECTION_RVA
    buffer[start:start + len(data)] = data


def build_pe(bitness: int = 64, *, machine: int = None, subsystem: int = 3, raw_offset: int = 0x400,
             import_dll: str = "ntdll.dll", exports: bool = True, imports: bool = True, delay: bool = False,
             directories: dict = None, certificate: bool = False) -> bytes:
    """A PE32+ (bitness 64) or PE32 image with one RWX section at RVA 0x1000 holding code and every directory.

    ``directories`` overrides data-directory entries ``{index: (rva, size)}`` (for example to point one
    outside the image).  ``raw_offset`` 0x1000 makes the file layout identical to the memory layout.
    """
    word = 8 if bitness == 64 else 4
    machine = machine if machine is not None else (0x8664 if bitness == 64 else 0x14C)
    base = 0x180000000 if bitness == 64 else 0x10000000
    stubs = STUB_X64 if bitness == 64 else STUB_X86
    section = bytearray(SECTION_SIZE)
    _put(section, 0x1000, stubs[0x0F])
    _put(section, 0x1020, stubs[0x18])
    _put(section, 0x1040, NOT_A_STUB)
    _put(section, 0x1060, stubs[0x7FF])
    table = {}
    # export directory at 0x1200 (size 0x200, so the forwarder string at 0x13c0 lies inside it)
    if exports:
        _put(section, 0x1200, struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, 0x1300, 1, len(EXPORTS), len(EXPORTS),
                                          0x1240, 0x1260, 0x1280))
        _put(section, 0x1240, b"".join(struct.pack("<I", rva) for _name, rva in EXPORTS))
        _put(section, 0x1300, b"synth.dll\0")
        name_rva = 0x1310
        for index, (name, _rva) in enumerate(EXPORTS):
            _put(section, 0x1260 + 4 * index, struct.pack("<I", name_rva))
            _put(section, 0x1280 + 2 * index, struct.pack("<H", index))
            _put(section, name_rva, name.encode() + b"\0")
            name_rva += len(name) + 1
        _put(section, 0x13C0, b"NTDLL.RtlGetVersion\0")
        table[0] = (0x1200, 0x200)
    ordinal_flag = 1 << (bitness - 1)
    pack_word = (lambda value: struct.pack("<Q", value)) if word == 8 else (lambda value: struct.pack("<I", value))
    if imports:
        _put(section, 0x1400, struct.pack("<IIIII", 0x1480, 0, 0, 0x1460, 0x14C0))
        _put(section, 0x1460, import_dll.encode() + b"\0")
        thunks = pack_word(0x1500) + pack_word(ordinal_flag | 5) + pack_word(0)
        _put(section, 0x1480, thunks)
        _put(section, 0x14C0, thunks)
        _put(section, 0x1500, struct.pack("<H", 0x10) + b"NtClose\0")
        table[1] = (0x1400, 40)
    if delay:
        _put(section, 0x1540, struct.pack("<8I", 1, 0x15A0, 0x15B0, 0x15C0, 0x15E0, 0, 0, 0))
        _put(section, 0x15A0, b"user32.dll\0")
        delay_thunks = pack_word(0x1620) + pack_word(0)
        _put(section, 0x15C0, delay_thunks)
        _put(section, 0x15E0, delay_thunks)
        _put(section, 0x1620, struct.pack("<H", 7) + b"MessageBoxW\0")
        table[13] = (0x1540, 64)
    # debug directory: CodeView, repro (no data), CodeView again; the first CodeView record names the PDB
    codeview = struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, 0x30, 0x1760, raw_offset + 0x760)
    repro = struct.pack("<IIHHIIII", 0, 0, 0, 0, 16, 0, 0, 0)
    _put(section, 0x1700, codeview + repro + codeview)
    _put(section, 0x1760, b"RSDS" + bytes(range(16)) + struct.pack("<I", 3) + b"synth.pdb\0")
    table[6] = (0x1700, 3 * 28)
    # TLS directory with one callback (at the non-stub function)
    tls = [base + 0x1880, base + 0x1890, base + 0x18A0, base + 0x1840]
    _put(section, 0x1800, b"".join(pack_word(value) for value in tls) + struct.pack("<II", 0, 0))
    _put(section, 0x1840, pack_word(base + 0x1040) + pack_word(0))
    table[9] = (0x1800, 4 * word + 8)
    # load configuration: Size covers the security cookie
    cookie_at, config_size = (0x58, 0x100) if bitness == 64 else (0x3C, 0x48)
    _put(section, 0x1900, struct.pack("<I", config_size))
    _put(section, 0x1900 + cookie_at, pack_word(base + 0x1A80))
    table[10] = (0x1900, config_size)
    # one base relocation block with two entries, an empty resource directory, a CLR header, one .pdata entry
    _put(section, 0x1A00, struct.pack("<IIHH", 0x1000, 12, 0xA000, 0xA008))
    table[5] = (0x1A00, 12)
    table[2] = (0x1B00, 16)
    _put(section, 0x1C00, struct.pack("<IHHII", 0x48, 2, 5, 0x1D00, 0x40) + struct.pack("<I", 1))
    table[14] = (0x1C00, 0x48)
    _put(section, 0x1D80, struct.pack("<III", 0x1000, 0x1003, 0x1E00))
    table[3] = (0x1D80, 12)
    file_size = raw_offset + SECTION_SIZE
    certificate_blob = b""
    if certificate:
        certificate_blob = struct.pack("<IHH", 16, 0x200, 2) + bytes(8)
        table[4] = (file_size, len(certificate_blob))
    table.update(directories or {})

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    optional_size = 0xF0 if bitness == 64 else 0xE0
    coff = struct.pack("<HHIIIHH", machine, 1, 0x5F000000, 0, 0, optional_size, 0x2022)
    if bitness == 64:
        optional = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, SECTION_SIZE, 0, 0, 0x1000, 0x1000,
                               base, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x400, 0, subsystem, 0x160,
                               0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    else:
        optional = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 14, 0, SECTION_SIZE, 0, 0, 0x1000, 0x1000,
                               0x1000, base, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x400, 0, subsystem, 0x140,
                               0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    directory_bytes = b"".join(struct.pack("<II", *table.get(index, (0, 0))) for index in range(16))
    section_header = struct.pack("<8sIIIIIIHHI", b".text", SECTION_SIZE, SECTION_RVA, SECTION_SIZE, raw_offset,
                                 0, 0, 0, 0, 0xE0000020)
    headers = bytes(dos) + b"PE\0\0" + coff + optional + directory_bytes + section_header
    image = bytearray(file_size)
    image[:len(headers)] = headers
    image[raw_offset:raw_offset + SECTION_SIZE] = section
    return bytes(image) + certificate_blob


@pytest.fixture
def write(tmp_path):
    def make(name: str, content: bytes) -> str:
        path = tmp_path / name
        path.write_bytes(content)
        return str(path)

    return make


@pytest.fixture
def nt(plugin_registry):
    registry = plugin_registry(PLUGIN)

    def call(tool: str, **arguments):
        return registry.dispatch(f"nt-types.{tool}", arguments)

    return call


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result):
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


# ---------------------------------------------------------------------------
# tool specifications and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    assert [spec.name for spec in nt_types.TOOLS] == TOOL_NAMES
    for spec in nt_types.TOOLS:
        assert TOOL_NAME_PATTERN.match(spec.name) and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert spec.input_schema["additionalProperties"] is False
        if spec.requirement == "raw_bytes":
            assert "path" in spec.input_schema["required"] and not spec.bn_sources
        elif spec.requirement == "bn_analysis":
            assert "analysis" in spec.input_schema["required"] and spec.bn_sources
        else:
            assert "path" not in spec.input_schema["properties"] and not spec.bn_sources
    requirements = {spec.name: spec.requirement for spec in nt_types.TOOLS}
    assert requirements["nt-types.parse_pe"] == "raw_bytes"
    assert requirements["nt-types.list_members"] == "none"
    assert requirements["nt-types.classify_segment_accesses"] == "bn_analysis"


def test_manifest_lists_exactly_the_tools():
    fragment = next(item for item in load_fragments() if item["plugin_id"] == PLUGIN)
    assert fragment["package"] == "nt_types"
    listed = [(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]]
    assert listed == [(spec.name, spec.requirement, spec.bn_sources) for spec in nt_types.TOOLS]


def test_constants_match_the_core(plugin_registry):
    plugin_registry(PLUGIN)  # configures the plugin roots; skips without a checkout
    builds = plugins.import_core(PLUGIN, "nt_types", "builds")
    assert nt_types.BUILD_KEYS == builds.BUILD_KEYS and nt_types.DEFAULT_BUILD == builds.DEFAULT_BUILD
    syscalls = plugins.import_core(PLUGIN, "nt_types", "syscalls")
    assert set(nt_types.SYSCALL_TABLES) == set(syscalls.TABLES) | {"none"}
    pe = plugins.import_core(PLUGIN, "nt_types", "pe")
    assert (nt_types.MAX_SECTIONS, nt_types.MAX_IMPORT_MODULES, nt_types.MAX_TLS_CALLBACKS) == (
        pe.MAX_SECTIONS, pe.MAX_IMPORT_DESCRIPTORS, pe.MAX_TLS_CALLBACKS)
    assert nt_types.MAX_SECTIONS == 0xFFFF and nt_types.MAX_EXCEPTION_ENTRIES == pe.MAX_EXCEPTION_ENTRIES
    assert pe._UNSORTED_SECTIONS < nt_types.MAX_LISTED_SECTIONS < nt_types.MAX_SECTIONS
    assert (nt_types.MAX_DEBUG_ENTRIES, nt_types.MAX_BOUND_IMPORTS, nt_types.MAX_CERTIFICATES) == (
        pe.MAX_DEBUG_ENTRIES, pe.MAX_BOUND_IMPORTS, pe.MAX_CERTIFICATES)
    assert nt_types.MAX_LOAD_CONFIG_FIELDS == len(pe._LOAD_CONFIG_FIELDS)
    detector = plugins.import_core(PLUGIN, "nt_types", "detector")
    assert nt_types.MAX_INSTRUCTION_BYTES == detector.MAX_INSTRUCTION_LENGTH


@pytest.mark.parametrize("tool, arguments", [
    ("parse_pe", {"path": "IMAGE"}),
    ("list_members", {"type_name": "TEB64"}),
    ("classify_segment_accesses", {"analysis": {"arch": "x64", "instructions": [
        {"address": 0, "code_hex": "65488b042560000000"}]}}),
])
def test_missing_plugin_still_lists_the_tools(registry, write, tool, arguments):
    for name in TOOL_NAMES:
        assert registry.get(name) is not None
    if arguments.get("path") == "IMAGE":
        arguments = {"path": write("image.dll", build_pe())}
    assert code(registry.dispatch(f"nt-types.{tool}", arguments)) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# nt-types.parse_pe
# ---------------------------------------------------------------------------

def test_parse_pe_reads_every_directory(nt, write):
    data = ok(nt("parse_pe", path=write("synth.dll", build_pe(delay=True, certificate=True))))
    headers = data["headers"]
    assert headers["bitness"] == 64 and headers["machine_name"] == "x64" and headers["dll"] is True
    assert headers["image_base"] == "0x180000000" and headers["entry_point_rva"] == "0x1000"
    assert headers["subsystem_name"] == "windows_cui" and headers["time_date_stamp"] == 0x5F000000
    assert data["layout"] == "file" and data["image_kind"] == "user" and data["segment_structure"] == "TEB64"
    assert data["sections"] == [{"name": ".text", "virtual_address": "0x1000", "virtual_size": 0x1000,
                                 "raw_offset": 0x400, "raw_size": 0x1000, "characteristics": "0xe0000020",
                                 "flags": "RWX"}]
    assert {item["name"] for item in data["data_directories"]} >= {"export", "import", "debug", "tls", "clr"}
    assert data["exports"] == {"dll_name": "synth.dll", "ordinal_base": 1, "number_of_functions": 5,
                               "number_of_names": 5, "listed": 5, "forwarded": 1, "with_nt_prototype": 3}
    assert data["imports"] == {"module_count": 1, "function_count": 2, "modules_truncated": False,
                               "modules": [{"name": "ntdll.dll", "functions": 2, "by_ordinal": 1}]}
    assert data["delay_imports"]["modules"] == [{"name": "user32.dll", "functions": 1, "by_ordinal": 0}]
    assert data["tls"]["callbacks"] == ["0x180001040"] and data["tls"]["callbacks_address"] == "0x180001840"
    fields = {item["field"]: item["value"] for item in data["load_config"]["fields"]}
    assert data["load_config"]["size"] == 0x100 and fields["security_cookie"] == "0x180001a80"
    assert fields["guard_cf_function_table"] is None and fields["guard_cf_function_count"] == 0
    assert fields["se_handler_table"] is None and len(fields) == 12  # Size 0x100 ends before guard_eh_*
    assert data["pdb"] == {"guid": "03020100-0504-0706-0809-0A0B0C0D0E0F", "age": 3, "pdb_name": "synth.pdb"}
    assert [entry["type_name"] for entry in data["debug"]] == ["codeview", "repro", "codeview"]
    assert data["debug"][0]["file_pointer"] == 0x400 + 0x760 and data["debug"][0]["rva"] == "0x1760"
    assert data["debug"][1] == {"type": 16, "type_name": "repro", "size": 0, "rva": None, "file_pointer": None,
                                "codeview": None}
    assert data["exception_entries"] == 1
    assert data["relocations"] == {"blocks": 1, "entries": 2}
    assert data["resources"] == {"directories": 1, "named_entries": 0, "data_entries": 0}
    assert data["clr"] == {"size": 0x48, "flags": "0x1", "metadata_rva": "0x1d00", "metadata_size": 0x40}
    assert data["certificates"] == [{"file_offset": 0x1400, "length": 16, "revision": "0x200", "type": 2}]
    assert data["bound_imports"] == [] and data["malformed"] == []


def test_parse_pe_32_bit(nt, write):
    data = ok(nt("parse_pe", path=write("synth32.dll", build_pe(32))))
    assert data["headers"]["bitness"] == 32 and data["headers"]["machine_name"] == "x86"
    assert data["segment_structure"] == "TEB32" and data["exception_entries"] is None
    assert data["load_config"]["fields"] == [{"field": "se_handler_count", "value": 0},
                                             {"field": "se_handler_table", "value": None},
                                             {"field": "security_cookie", "value": "0x10001a80"}]


@pytest.mark.parametrize("subsystem, import_dll, kind, structure", [
    (10, "ntdll.dll", "no_teb", None),
    (1, "ntoskrnl.exe", "kernel", "KPCR64"),
    (1, "ntdll.dll", "user", "TEB64"),
])
def test_parse_pe_image_kind(nt, write, subsystem, import_dll, kind, structure):
    data = ok(nt("parse_pe", path=write("k.sys", build_pe(subsystem=subsystem, import_dll=import_dll))))
    assert data["image_kind"] == kind and data["segment_structure"] == structure


def test_parse_pe_reports_malformed_directories(nt, write):
    broken = {1: (0x9000, 40), 6: (0x9000, 28), 13: (0x9000, 64)}
    result = nt("parse_pe", path=write("broken.dll", build_pe(directories=broken)))
    data = ok(result)
    assert data["malformed"] == ["import directory", "delay-load import directory", "debug directory"]
    assert data["imports"] is None and data["debug"] is None and data["image_kind"] is None
    assert any("import directory is malformed" in warning for warning in result["warnings"])
    assert any("image kind" in warning for warning in result["warnings"])
    native = ok(nt("parse_pe", path=write("native.sys", build_pe(subsystem=1, directories={1: (0x9000, 40)}))))
    assert native["image_kind"] == "kernel"  # a native image without a readable ntdll.dll import


def test_parse_pe_memory_image(nt, write):
    path = write("dump.bin", build_pe(raw_offset=0x1000, directories={4: (0x3000, 16)}))
    result = nt("parse_pe", path=path, mapped=True)
    data = ok(result)
    assert data["layout"] == "memory_image" and data["exports"]["dll_name"] == "synth.dll"
    assert data["certificates"] == []
    assert any("certificate table is not read" in warning for warning in result["warnings"])


def test_parse_pe_without_optional_directories(nt, write):
    data = ok(nt("parse_pe", path=write("bare.dll", build_pe(exports=False, imports=False, directories={
        5: (0, 0), 9: (0, 0), 10: (0, 0), 2: (0, 0), 14: (0, 0), 3: (0, 0)}))))
    assert data["exports"] is None and data["imports"] == {"module_count": 0, "function_count": 0, "modules": [],
                                                                 "modules_truncated": False}
    assert data["tls"] is None and data["load_config"] is None and data["relocations"] is None
    assert data["resources"] is None and data["clr"] is None and data["exception_entries"] is None
    assert data["certificates"] == []


def _with_sections(extra: int, *, sorted_: bool) -> bytes:
    """build_pe's image with ``extra`` more section headers after .text (the section data moves to 0x20000).

    Sorted extra sections follow .text at consecutive 0x1000-byte RVAs with no file data; unsorted ones
    all repeat the .text mapping (overlapping sections, which the loader rejects).
    """
    raw_offset = 0x20000
    image = bytearray(build_pe(raw_offset=raw_offset))
    table = 0x40 + 24 + 0xF0
    struct.pack_into("<H", image, 0x40 + 6, 1 + extra)
    for index in range(extra):
        if sorted_:
            header = struct.pack("<8sIIIIIIHHI", b".s%d" % index, 0x1000, 0x2000 + 0x1000 * index, 0, 0,
                                 0, 0, 0, 0, 0x40000040)
        else:
            header = struct.pack("<8sIIIIIIHHI", b".o%d" % index, SECTION_SIZE, SECTION_RVA, SECTION_SIZE,
                                 raw_offset, 0, 0, 0, 0, 0x60000020)
        image[table + 40 * (1 + index):table + 40 * (2 + index)] = header
    assert table + 40 * (1 + extra) <= raw_offset
    return bytes(image)


def test_parse_pe_lists_at_most_max_listed_sections(nt, write):
    # more sections than the old core cap of 96: the core parses every one (NumberOfSections is a WORD)
    result = nt("parse_pe", path=write("many.dll", _with_sections(1999, sorted_=True)))
    data = ok(result)
    assert data["headers"]["number_of_sections"] == 2000
    assert len(data["sections"]) == nt_types.MAX_LISTED_SECTIONS == 1024
    assert data["sections"][0]["name"] == ".text" and data["sections"][1] == {
        "name": ".s0", "virtual_address": "0x2000", "virtual_size": 0x1000, "raw_offset": 0, "raw_size": 0,
        "characteristics": "0x40000040", "flags": "R--"}
    assert data["sections"][-1]["name"] == ".s1022" and data["sections"][-1]["virtual_address"] == "0x400000"
    assert result["meta"]["truncated"] is True
    assert "sections lists the first 1024 of 2000 sections" in result["warnings"]
    # the directories inside .text still resolve through the sorted (bisected) section table
    assert data["exports"]["dll_name"] == "synth.dll" and data["exception_entries"] == 1
    assert data["malformed"] == []


def test_parse_pe_sorted_sections_below_the_listing_cap(nt, write):
    result = nt("parse_pe", path=write("some.dll", _with_sections(199, sorted_=True)))
    data = ok(result)
    assert data["headers"]["number_of_sections"] == 200 and len(data["sections"]) == 200
    assert result["meta"]["truncated"] is False and data["exports"]["listed"] == 5


def test_parse_pe_unsorted_sections_above_the_core_limit_fail(nt, write):
    # up to 96 overlapping sections are still accepted (each RVA lookup scans them)
    data = ok(nt("parse_pe", path=write("overlap.dll", _with_sections(95, sorted_=False))))
    assert data["headers"]["number_of_sections"] == 96 and len(data["sections"]) == 96
    assert data["exports"]["dll_name"] == "synth.dll"
    # 97 overlapping sections: the core refuses the headers
    path = write("overlap97.dll", _with_sections(96, sorted_=False))
    for tool in ("parse_pe", "list_exports", "list_imports", "find_syscall_stubs"):
        result = nt(tool, path=path)
        assert code(result) == "analysis_failed", tool
        assert "headers cannot be parsed" in result["error"]["message"]
        assert "97 sections that are not sorted by RVA without overlaps" in result["error"]["message"]


def test_parse_pe_exception_table_is_capped_by_the_core(nt, write, monkeypatch):
    path = write("pdata.dll", build_pe(directories={3: (0x1D80, 3 * 12)}))
    result = nt("parse_pe", path=path)
    assert ok(result)["exception_entries"] == 3 and result["meta"]["truncated"] is False
    pe = plugins.import_core(PLUGIN, "nt_types", "pe")
    monkeypatch.setattr(pe, "MAX_EXCEPTION_ENTRIES", 2)
    result = nt("parse_pe", path=path)
    data = ok(result)
    assert data["exception_entries"] == 2 and data["malformed"] == []
    assert result["meta"]["truncated"] is True
    assert "the exception directory holds more than 2 entries; exception_entries counts the first 2" in \
        result["warnings"]
    # exactly at the cap is complete, not truncated
    monkeypatch.setattr(pe, "MAX_EXCEPTION_ENTRIES", 3)
    result = nt("parse_pe", path=path)
    assert ok(result)["exception_entries"] == 3 and result["meta"]["truncated"] is False


@pytest.mark.parametrize("name, content", [
    ("empty.bin", b""),
    ("garbage.bin", bytes(range(256)) * 4),
    ("x.elf", b"\x7fELF" + bytes(60)),
    ("dos.exe", b"MZ" + bytes(62)),
])
def test_raw_bytes_tools_refuse_other_formats(nt, write, name, content):
    path = write(name, content)
    for tool in ("parse_pe", "list_exports", "list_imports", "find_syscall_stubs"):
        assert code(nt(tool, path=path)) == "unsupported_binary", (tool, name)


def test_truncated_headers_fail_the_analysis(nt, write):
    path = write("cut.exe", build_pe()[:0x40 + 24 + 8])  # the PE signature and COFF header, then nothing
    for tool in ("parse_pe", "list_exports", "list_imports", "find_syscall_stubs"):
        result = nt(tool, path=path)
        assert code(result) == "analysis_failed", tool
        assert "headers cannot be parsed" in result["error"]["message"]


def test_truncated_image_keeps_what_is_readable(nt, write):
    path = write("short.dll", build_pe()[:0x400 + 0x100])  # the section data ends before the directories
    result = nt("parse_pe", path=path)
    data = ok(result)
    assert data["headers"]["bitness"] == 64 and data["sections"][0]["name"] == ".text"
    assert "export directory" in data["malformed"] and "import directory" in data["malformed"]
    assert code(nt("list_exports", path=path)) == "analysis_failed"
    assert code(nt("list_imports", path=path)) == "analysis_failed"
    assert code(nt("find_syscall_stubs", path=path)) == "analysis_failed"


def test_input_larger_than_the_core_cap(nt, write, monkeypatch):
    pe = plugins.import_core(PLUGIN, "nt_types", "pe")
    monkeypatch.setattr(pe, "MAX_INPUT", 0x100)
    result = nt("parse_pe", path=write("big.dll", build_pe()))
    assert code(result) == "limit_exceeded" and result["error"]["details"] == {"max_bytes": 0x100}


def test_missing_file_and_bad_arguments(nt, tmp_path):
    assert code(nt("parse_pe", path=str(tmp_path / "missing.dll"))) == "file_not_found"
    assert code(nt("parse_pe")) == "invalid_input"
    assert code(nt("parse_pe", path="x", extra=1)) == "invalid_input"
    assert code(nt("parse_pe", path=str(tmp_path))) != "internal_error"  # a directory
    assert code(nt("list_imports", path=str(tmp_path / "x.dll"), mapped="yes")) == "invalid_input"


# ---------------------------------------------------------------------------
# work limits of the core parsers
# ---------------------------------------------------------------------------

def _import_bomb(descriptors: int, thunks: int) -> bytes:
    """A PE32+ whose import descriptors all share one long lookup table (work grows as their product)."""
    lookup = b"".join(struct.pack("<Q", (1 << 63) | index) for index in range(1, thunks + 1)) + bytes(8)
    name_rva = 0x1000 + len(lookup)
    table_rva = name_rva + 8
    body = lookup + b"x.dll\0\0\0" + struct.pack("<IIIII", 0x1000, 0, 0, name_rva, 0x1000) * descriptors + bytes(20)
    image = bytearray(build_pe(exports=False, imports=False, directories={1: (table_rva, 20)}))
    image[0x400:0x400 + len(body)] = body  # the section starts at RVA 0x1000, file offset 0x400
    return bytes(image)


def test_amplifying_import_table_is_cut_off(nt, write, monkeypatch):
    monkeypatch.setattr(nt_types, "MAX_READER_OPS", 5000)
    path = write("bomb.dll", _import_bomb(32, 100))  # 3200 thunks: about 13000 reads
    result = nt("parse_pe", path=path)
    data = ok(result)
    assert data["imports"] is None and data["malformed"] == ["import directory"]
    assert result["meta"]["truncated"] is True
    assert any("needs more than 5000 reads" in warning and "was skipped" in warning for warning in result["warnings"])
    failed = nt("list_imports", path=path)
    assert code(failed) == "limit_exceeded" and "import directory of bomb.dll" in failed["error"]["message"]
    assert failed["error"]["details"] == {"max_reads": 5000, "max_read_bytes": nt_types.MAX_READER_BYTES}
    monkeypatch.setattr(nt_types, "MAX_READER_OPS", 500_000)
    assert ok(nt("list_imports", path=path, limit=1))["imports"]["total"] == 3200


def test_read_byte_limit(nt, write, monkeypatch):
    monkeypatch.setattr(nt_types, "MAX_READER_BYTES", 16)  # one import descriptor is 20 bytes
    path = write("synth.dll", build_pe())
    assert "needs more than 16 bytes of reads" in nt("list_imports", path=path)["error"]["message"]
    assert code(nt("list_exports", path=path)) == "limit_exceeded"  # the DLL name string
    assert code(nt("find_syscall_stubs", path=path)) == "limit_exceeded"
    labels = nt("find_syscall_stubs", path=path, addresses=["0x180001000"])  # names are optional here
    assert ok(labels)["stubs"]["items"][0]["name"] is None
    assert any("export directory needs more than 16 bytes" in warning for warning in labels["warnings"])


def test_budgeted_reader_polls_the_call_and_reads_like_the_core(plugin_registry, monkeypatch):
    plugin_registry(PLUGIN)  # configures the plugin roots; skips without a checkout
    reader = plugins.import_core(PLUGIN, "nt_types", "reader")
    pe = plugins.import_core(PLUGIN, "nt_types", "pe")
    source_class = nt_types._source_class(reader)
    assert nt_types._source_class(reader) is source_class  # built once

    class Stop(Exception):
        pass

    class Context:
        calls = 0

        def check(self):
            self.calls += 1
            if self.calls == 3:
                raise Stop()

    monkeypatch.setattr(nt_types, "READER_CHECK_EVERY", 10)
    image = _import_bomb(8, 100)
    headers = pe.parse_headers(image)
    with pytest.raises(Stop):  # the deadline check leaves the core parser at once
        pe.parse_imports(source_class(image, Context(), "imports"), headers, mapped=False)
    plain = pe.parse_imports(image, headers, mapped=False)
    monkeypatch.setattr(nt_types, "READER_CHECK_EVERY", 10 ** 9)
    budgeted = source_class(image, Context(), "imports")
    assert pe.parse_imports(budgeted, headers, mapped=False) == plain and budgeted.ops > 800
    probe = source_class(b"MZ\x90\x00abc\x00\xff\xff\xff\xff\xff\xff\xff\xff", Context(), "probe")
    assert (probe.u8(0), probe.u16(0), probe.i32(12), probe.u64(8), probe.uint(4, 4)) == (
        0x4D, 0x5A4D, -1, 0xFFFFFFFFFFFFFFFF, 0x00636261)
    assert probe.bytes_at(2, 2) == b"\x90\x00" and probe.cstring(4, 8) == b"abc"
    with pytest.raises(plugins.import_core(PLUGIN, "nt_types", "errors").ParseError):
        probe.u32(14)


def test_budgeted_reader_serves_accessors_a_newer_core_adds():
    """A ByteReader accessor the adapter does not name (readable() in a newer core) is served from the
    buffer and counted, and a SourceReader-only method reads the buffer through its page callback."""

    class ByteReader:
        def __init__(self, data):
            self.data = data
            self.size = len(data)

        def has(self, offset, length):
            return 0 <= offset and 0 <= length and offset <= self.size - length

        def require(self, offset, length, what="field"):
            if not self.has(offset, length):
                raise ValueError(what)

        def u8(self, offset, what="u8"):
            self.require(offset, 1, what)
            return self.data[offset]

        u16 = u32 = i32 = u64 = u8

        def uint(self, offset, size, what="integer"):
            return self.u8(offset, what)

        def bytes_at(self, offset, length, what="bytes"):
            self.require(offset, length, what)
            return self.data[offset:offset + length]

        def cstring(self, offset, max_len, what="string"):
            return self.data[offset:self.data.index(b"\x00", offset)]

        def readable(self, offset, length):  # not overridden by name in the adapter
            if offset < 0 or length <= 0 or offset >= self.size:
                return 0
            return min(length, self.size - offset)

    class SourceReader(ByteReader):
        def __init__(self, read, size):
            super().__init__(b"")
            self.size = size
            self._read = read
            self._pages = {}

        def _page(self, index):
            if index not in self._pages:
                self._pages[index] = bytes(self._read(index * 4, min(4, self.size - index * 4)))
            return self._pages[index]

        def readable(self, offset, length):  # the paged path the adapter must never reach with no callback
            return len(self._page(offset // 4)[offset % 4:offset % 4 + length])

        def head(self, length):  # SourceReader-only: served through the page callback
            return self._page(0)[:length]

    class Context:
        def check(self):
            pass

    fake = type(sys)("fake_reader")
    fake.ByteReader, fake.SourceReader = ByteReader, SourceReader
    source = nt_types._source_class(fake)(b"0123456789", Context(), "probe")
    assert source.readable(2, 100) == 8 and source.readable(20, 4) == 0
    assert source.ops == 2  # each counted against the read budget
    assert source.head(3) == b"012" and source.spent == 4 and source.ops == 3
    assert source.u8(1) == ord("1")


def test_budgeted_reader_covers_every_core_accessor(plugin_registry):
    plugin_registry(PLUGIN)  # configures the plugin roots; skips without a checkout
    reader = plugins.import_core(PLUGIN, "nt_types", "reader")
    source_class = nt_types._source_class(reader)
    public = [name for name in dir(reader.ByteReader)
              if not name.startswith("_") and callable(getattr(reader.ByteReader, name))]
    for name in public:  # none falls through to SourceReader's paged callback path
        assert getattr(source_class, name) is not getattr(reader.SourceReader, name), name
    if hasattr(reader.ByteReader, "readable"):
        data = bytes(range(32))
        source = source_class(data, type("Context", (), {"check": lambda self: None})(), "probe")
        assert source.readable(4, 100) == reader.ByteReader(data).readable(4, 100) == 28


def test_large_load_config_count_is_hex(nt, write):
    image = bytearray(build_pe())
    struct.pack_into("<Q", image, 0x400 + 0x900 + 0x88, 1 << 60)  # GuardCFFunctionCount of the PE32+ config
    fields = {item["field"]: item["value"] for item in ok(nt("parse_pe", path=write("lc.dll", bytes(image))))[
        "load_config"]["fields"]}
    assert fields["guard_cf_function_count"] == "0x1000000000000000" and fields["se_handler_count"] == 0


def test_summary_lists_are_capped(nt, write, monkeypatch):
    image = bytearray(build_pe(delay=True, directories={11: (0x200, 32)}))
    image[0x200:0x220] = struct.pack("<IHH", 1, 0x18, 0) + struct.pack("<IHH", 2, 0x18, 0) + bytes(8) + b"a.dll\0\0\0"
    monkeypatch.setattr(nt_types, "MAX_SUMMARY_MODULES", 0)
    monkeypatch.setattr(nt_types, "MAX_LISTED_BOUND_IMPORTS", 1)
    result = nt("parse_pe", path=write("caps.dll", bytes(image)))
    data = ok(result)
    assert data["imports"]["modules"] == [] and data["imports"]["modules_truncated"] is True
    assert data["imports"]["module_count"] == 1 and data["delay_imports"]["modules_truncated"] is True
    assert data["bound_imports"] == [{"module": "a.dll", "forwarder_refs": 0}]
    assert result["meta"]["truncated"] is True
    assert any("first 1 of 2 bound-import entries" in warning for warning in result["warnings"])
    assert any("first 0 of 1 modules" in warning for warning in result["warnings"])


def test_stub_window_stops_at_the_end_of_the_section(nt, write):
    image = bytearray(build_pe())
    image[0x400 + 0xFF8:0x400 + 0x1000] = bytes.fromhex("4c8bd1b80f000000")  # mov r10, rcx; mov eax, 0xf
    path = write("edge.dll", bytes(image) + bytes.fromhex("0f05c3"))  # syscall; ret in the overlay, not mapped
    result = nt("find_syscall_stubs", path=path, addresses=["0x180001ff8", "0x180001000"])
    data = ok(result)
    assert data["checked"] == 2 and [item["address"] for item in data["stubs"]["items"]] == ["0x180001000"]


def test_addresses_wrap_to_the_pointer_size(nt, write):
    image = bytearray(build_pe())
    struct.pack_into("<Q", image, 0x40 + 24 + 0x18, 0xFFFFFFFFFFFFF000)  # ImageBase of the PE32+ header
    data = ok(nt("find_syscall_stubs", path=write("wrap.dll", bytes(image))))
    assert data["stubs"]["items"][0]["address"] == "0x0" and data["stubs"]["items"][0]["rva"] == "0x1000"


# ---------------------------------------------------------------------------
# nt-types.list_exports / list_imports
# ---------------------------------------------------------------------------

def test_list_exports(nt, write):
    path = write("synth.dll", build_pe())
    data = ok(nt("list_exports", path=path))
    assert data["dll_name"] == "synth.dll" and data["number_of_functions"] == 5
    items = data["exports"]["items"]
    assert items[0] == {"ordinal": 1, "name": "NtClose", "rva": "0x1000", "forwarder": None,
                        "nt_prototype": "NtClose"}
    assert items[3]["nt_prototype"] is None  # NtMadeUpService has no bundled prototype
    assert items[4]["forwarder"] == "NTDLL.RtlGetVersion"
    filtered = ok(nt("list_exports", path=path, name_contains="RTL"))
    assert [item["name"] for item in filtered["exports"]["items"]] == ["RtlGetVersion", "RtlForwarded"]


def test_list_exports_pages(nt, write):
    result = nt("list_exports", path=write("synth.dll", build_pe()), offset=1, limit=2)
    page = ok(result)["exports"]
    assert page["returned"] == 2 and page["next_offset"] == 3 and page["total"] == 5
    assert result["meta"]["truncated"] is True


def test_list_exports_without_export_directory(nt, write):
    result = nt("list_exports", path=write("noexp.exe", build_pe(exports=False)))
    data = ok(result)
    assert data["dll_name"] is None and data["exports"]["total"] == 0
    assert result["warnings"] == ["noexp.exe has no export directory"]


def test_list_imports(nt, write):
    path = write("synth.dll", build_pe(delay=True))
    data = ok(nt("list_imports", path=path))
    assert data["module_count"] == 2
    assert data["imports"]["items"] == [
        {"module": "ntdll.dll", "name": "NtClose", "ordinal": None, "hint": 0x10, "iat_slot_rva": "0x14c0",
         "delay_load": False, "nt_prototype": "NtClose"},
        {"module": "ntdll.dll", "name": None, "ordinal": 5, "hint": None, "iat_slot_rva": "0x14c8",
         "delay_load": False, "nt_prototype": None},
        {"module": "user32.dll", "name": "MessageBoxW", "ordinal": None, "hint": 7, "iat_slot_rva": "0x15c0",
         "delay_load": True, "nt_prototype": None},
    ]
    assert ok(nt("list_imports", path=path, include_delay=False))["imports"]["total"] == 2
    assert ok(nt("list_imports", path=path, module="USER32.DLL"))["imports"]["total"] == 1
    result = nt("list_imports", path=path, module="kernel32.dll")
    assert ok(result)["imports"]["total"] == 0
    assert result["warnings"] == ["synth.dll imports nothing from kernel32.dll"]


def test_list_imports_edge_cases(nt, write):
    result = nt("list_imports", path=write("none.dll", build_pe(imports=False)))
    assert ok(result)["module_count"] == 0 and result["warnings"] == ["none.dll imports nothing"]
    broken = nt("list_imports", path=write("baddelay.dll", build_pe(directories={13: (0x9000, 64)})))
    assert ok(broken)["imports"]["total"] == 2
    assert any("delay-load import directory is malformed" in warning for warning in broken["warnings"])
    bad = nt("list_imports", path=write("badimp.dll", build_pe(directories={1: (0x9000, 40)})))
    assert code(bad) == "analysis_failed" and "import directory of badimp.dll" in bad["error"]["message"]


# ---------------------------------------------------------------------------
# nt-types.find_syscall_stubs
# ---------------------------------------------------------------------------

def test_find_syscall_stubs_at_exports(nt, write):
    data = ok(nt("find_syscall_stubs", path=write("synth.dll", build_pe())))
    assert data["arch"] == "x64" and data["source"] == "exports" and data["checked"] == 4
    assert data["stubs"]["items"] == [
        {"address": "0x180001000", "rva": "0x1000", "name": "NtClose", "number": 0x0F, "raw_value": "0xf",
         "gate": "syscall", "service_name": "NtClose"},
        {"address": "0x180001020", "rva": "0x1020", "name": "NtAllocateVirtualMemory", "number": 0x18,
         "raw_value": "0x18", "gate": "syscall", "service_name": "NtAllocateVirtualMemory"},
        {"address": "0x180001060", "rva": "0x1060", "name": "NtMadeUpService", "number": 0x7FF,
         "raw_value": "0x7ff", "gate": "syscall", "service_name": None},
    ]


def test_find_syscall_stubs_x86_and_no_table(nt, write):
    data = ok(nt("find_syscall_stubs", path=write("synth32.dll", build_pe(32)), table="none", limit=1))
    assert data["arch"] == "x86" and data["stubs"]["total"] == 3
    assert data["stubs"]["items"][0]["gate"] == "KiFastSystemCall"
    assert data["stubs"]["items"][0]["service_name"] is None


def test_find_syscall_stubs_at_addresses(nt, write):
    path = write("synth.dll", build_pe())
    result = nt("find_syscall_stubs", path=path, addresses=["0x180001020", 6442455104, "0x180009000", "0x10"])
    data = ok(result)
    assert data["source"] == "addresses" and data["checked"] == 2 and data["unreadable"] == 2
    assert [item["name"] for item in data["stubs"]["items"]] == ["NtAllocateVirtualMemory"]
    assert any("2 address(es) are outside the image" in warning for warning in result["warnings"])
    miss = nt("find_syscall_stubs", path=path, addresses=["0x180001040"])
    assert ok(miss)["stubs"]["total"] == 0
    assert miss["warnings"] == ["no direct system-call stub found at the 1 checked addresses"]
    many = nt("find_syscall_stubs", path=path, addresses=[f"0x{0x190000000 + index:x}" for index in range(12)])
    assert ok(many)["unreadable"] == 12 and any(warning.endswith(" ...") for warning in many["warnings"])


def test_find_syscall_stubs_addresses_without_readable_exports(nt, write):
    path = write("badexp.dll", build_pe(directories={0: (0x9000, 0x200)}))
    result = nt("find_syscall_stubs", path=path, addresses=["0x180001000"])
    item = ok(result)["stubs"]["items"][0]
    assert item["name"] is None and item["service_name"] == "NtClose"
    assert any("export directory is malformed" in warning for warning in result["warnings"])


def test_find_syscall_stubs_memory_image_past_the_end(nt, write):
    image = build_pe(raw_offset=0x1000)[:0x1000 + 0x40]  # a dump that ends right after the first stubs
    data = ok(nt("find_syscall_stubs", path=write("dump.bin", image), mapped=True,
                 addresses=["0x180001000", "0x180001800"]))
    assert data["checked"] == 1 and data["unreadable"] == 1 and data["stubs"]["total"] == 1


def test_find_syscall_stubs_without_exports(nt, write):
    result = nt("find_syscall_stubs", path=write("app.exe", build_pe(exports=False)))
    data = ok(result)
    assert data["checked"] == 0 and data["stubs"]["total"] == 0
    assert "exports no functions to check" in result["warnings"][0]


def test_find_syscall_stubs_refuses_other_machines(nt, write):
    result = nt("find_syscall_stubs", path=write("arm.dll", build_pe(machine=0xAA64)))
    assert code(result) == "unsupported_binary" and "arm64 code" in result["error"]["message"]
    assert ok(nt("parse_pe", path=write("arm2.dll", build_pe(machine=0xAA64))))["headers"]["machine_name"] == "arm64"
    unknown = nt("find_syscall_stubs", path=write("odd.dll", build_pe(machine=0x1234)))
    assert "0x1234 code" in unknown["error"]["message"]


# ---------------------------------------------------------------------------
# nt-types.resolve_prototypes
# ---------------------------------------------------------------------------

def test_resolve_prototypes(nt):
    result = nt("resolve_prototypes", names=["ZwClose", "__imp_NtCreateFile", "CreateFileW"], bitness=32)
    data = ok(result)
    assert data["bitness"] == 32 and data["resolved"] == 2 and data["unresolved"] == 1
    close, create, missing = data["prototypes"]
    assert close == {"name": "ZwClose", "canonical": "NtClose", "prototype": "NTSTATUS __stdcall NtClose(HANDLE Handle)",
                     "convention": "__stdcall", "noreturn": False, "exported_in_bitness": True, "x86_stack_bytes": 4,
                     "x86_return_pop": 4}
    assert create["canonical"] == "NtCreateFile" and create["x86_stack_bytes"] == 44
    assert missing["canonical"] is None and missing["prototype"] is None
    assert result["warnings"] == ["1 name(s) have no bundled ntdll prototype"]


def test_resolve_prototypes_64_bit_and_other_bitness(nt):
    result = nt("resolve_prototypes", names=["RtlExitUserProcess", "NtWow64ReadVirtualMemory64"])
    exit_process, wow64 = ok(result)["prototypes"]
    assert exit_process["convention"] is None and exit_process["noreturn"] is True
    assert exit_process["prototype"].endswith("__noreturn")
    assert wow64["exported_in_bitness"] is False
    assert result["warnings"] == ["only the 32-bit ntdll.dll exports NtWow64ReadVirtualMemory64"]
    assert code(nt("resolve_prototypes", names=[])) == "invalid_input"
    assert code(nt("resolve_prototypes", names=["NtClose"], bitness=16)) == "invalid_input"


# ---------------------------------------------------------------------------
# nt-types.list_types / list_members / resolve_members
# ---------------------------------------------------------------------------

def test_list_types(nt):
    data = ok(nt("list_types", name_contains="teb"))
    names = {item["name"]: item for item in data["types"]["items"]}
    assert names["TEB64"] == {"name": "TEB64", "kind": "struct", "bitness": 64, "versioned": True}
    assert data["default_build"] == "24h2" and [item["key"] for item in data["builds"]][0] == "7sp1"
    enums = ok(nt("list_types", kind="enum", name_contains="PROCESSINFOCLASS"))["types"]["items"]
    assert enums and all(item["kind"] == "enum" for item in enums)
    protos = ok(nt("list_types", kind="prototype", name_contains="ntclose"))["types"]["items"]
    assert {"name": "NtClose", "kind": "prototype", "bitness": None, "versioned": False} in protos
    result = nt("list_types", limit=5)
    assert ok(result)["types"]["returned"] == 5 and result["meta"]["truncated"] is True


def test_list_members(nt):
    result = nt("list_members", type_name="TEB64", limit=7)
    data = ok(result)
    assert data["size"] == 0x1878 and data["bitness"] == 64 and data["build_label"] == "Windows 11 24H2"
    assert data["versioned"] is True and data["definition"].startswith("struct TEB64")
    member = data["members"]["items"][5]
    assert member == {"name": "ProcessEnvironmentBlock", "offset": 0x60, "size": 8, "type": "struct PEB64* __ptr64",
                      "bit_offset": None, "bit_width": None, "dims": [], "padding": False}
    assert result["meta"]["truncated"] is True


def test_list_members_options(nt):
    nested = ok(nt("list_members", type_name="TEB64", expand_nested=True, limit=2000))["members"]["items"]
    assert {"NtTib.Self", "SameTebFlags"} <= {item["name"] for item in nested}
    plain = ok(nt("list_members", type_name="PEB64", limit=2000))["members"]["items"]
    padded = ok(nt("list_members", type_name="PEB64", include_padding=True, limit=2000))["members"]["items"]
    assert len(padded) > len(plain) and any(item["padding"] for item in padded)
    old = ok(nt("list_members", type_name="PEB32", build="7sp1"))
    assert old["build"] == "7sp1" and old["size"] != ok(nt("list_members", type_name="PEB32"))["size"]
    neutral = ok(nt("list_members", type_name="UNICODE_STRING64"))
    assert neutral["bitness"] == 64
    enum = ok(nt("list_members", type_name="PROCESSINFOCLASS", limit=1))
    assert enum["kind"] == "enum" and enum["members"]["items"][0] == {"name": "ProcessBasicInformation",
                                                                      "value": "0x0"}
    assert enum["size"] == 4


def test_list_members_rejections(nt):
    unknown = nt("list_members", type_name="TEB64x")
    assert code(unknown) == "invalid_input" and "did you mean TEB64" in unknown["error"]["message"]
    nothing = nt("list_members", type_name="Zzzzzzzz")
    assert "did you mean" not in nothing["error"]["message"]
    assert "opaque" in nt("list_members", type_name="_KTHREAD")["error"]["message"]
    conflict = nt("list_members", type_name="TEB64", bitness=32)
    assert code(conflict) == "invalid_input" and "64-bit structure" in conflict["error"]["message"]
    assert code(nt("list_members", type_name="bad name")) == "invalid_input"
    assert code(nt("list_members", type_name="TEB64", build="xp")) == "invalid_input"


def test_resolve_members(nt):
    result = nt("resolve_members", type_name="TEB64", member_paths=["ProcessEnvironmentBlock", "NtTib.Self",
                                                                    "TlsSlots[3]", "Missing"],
                struct_offsets=[0x60, 0x1484, 0x100000])
    data = ok(result)
    paths = {item["path"]: item for item in data["paths"]}
    assert paths["ProcessEnvironmentBlock"]["offset"] == 0x60 and paths["NtTib.Self"]["offset"] == 0x30
    assert paths["TlsSlots[3]"] == {"path": "TlsSlots[3]", "found": True, "offset": 0x1480 + 24, "size": 8,
                                    "type": "void* __ptr64[64]", "bit_offset": None, "bit_width": None}
    assert paths["Missing"]["found"] is False and paths["Missing"]["offset"] is None
    assert data["offsets"] == [{"offset": 0x60, "member": "ProcessEnvironmentBlock", "delta": 0},
                               {"offset": 0x1484, "member": "TlsSlots[0]", "delta": 4},
                               {"offset": 0x100000, "member": None, "delta": None}]
    assert "TEB64 has no member Missing" in result["warnings"]
    bits = ok(nt("resolve_members", type_name="TEB32", member_paths=["SameTebFlags"]))
    assert bits["bitness"] == 32 and bits["paths"][0]["found"] is True


def test_resolve_members_rejections(nt):
    assert "at least one" in nt("resolve_members", type_name="TEB64")["error"]["message"]
    bad_path = nt("resolve_members", type_name="TEB64", member_paths=["Ok", "a..b"])
    assert code(bad_path) == "invalid_input" and "member_paths[1]" in bad_path["error"]["message"]
    enum = nt("resolve_members", type_name="PROCESSINFOCLASS", struct_offsets=[0])
    assert code(enum) == "invalid_input" and "enumeration" in enum["error"]["message"]


# ---------------------------------------------------------------------------
# nt-types.classify_segment_accesses
# ---------------------------------------------------------------------------

def classify(nt, instructions, arch="x64", **arguments):
    analysis = {"arch": arch, "instructions": instructions}
    if "functions" in arguments:
        analysis["functions"] = arguments.pop("functions")
    return nt("classify_segment_accesses", analysis=analysis, **arguments)


def test_classify_segment_accesses_user_mode(nt):
    result = classify(nt, [
        {"address": "0x140001000", "code_hex": "65488b042560000000", "function": "0x140001000"},
        {"address": "0x140001009", "code_hex": "65f60425ee17000001"},
        {"address": "0x140001012", "code_hex": "4889c8"},
    ], functions=[{"address": "0x140001000", "name": "get_peb"}])
    data = ok(result)
    assert data["counts"] == {"instructions": 3, "segment_accesses": 2, "classified": 2, "unclassified": 0,
                              "pointer_loads": 1, "build_dependent": 0}
    peb, flags = data["accesses"]["items"]
    assert peb == {"address": "0x140001000", "function": "0x140001000", "function_name": "get_peb",
                   "instruction": "mov gs:[0x60]", "operation": "load", "width": 8, "structure": "TEB64",
                   "kind": "peb_pointer", "offset": "0x60", "member": "ProcessEnvironmentBlock", "delta": 0,
                   "type_name": "PEB64*", "bits": [], "layout_note": None,
                   "comment": "[nt-types] read TEB64.ProcessEnvironmentBlock -> PEB64* (mov gs:[0x60])"}
    assert flags["member"] == "SameTebFlags" and flags["bits"] == ["SafeThunkCall"]
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["warnings"] == []


def test_classify_segment_accesses_x86_base_and_index(nt):
    data = ok(classify(nt, [
        {"address": 0x401000, "code_hex": "64a130000000"},
        {"address": 0x401006, "code_hex": "648b4030", "base_value": 0},
        {"address": 0x40100A, "code_hex": "648b048d100e0000"},
    ], arch="x86"))
    items = data["accesses"]["items"]
    assert [item["member"] for item in items] == ["ProcessEnvironmentBlock", "ProcessEnvironmentBlock",
                                                  "TlsSlots[ecx]"]
    assert items[1]["instruction"] == "mov fs:[eax+0x30]" and items[2]["kind"] == "indexed"


def test_classify_segment_accesses_kernel_mode_and_builds(nt):
    kernel = ok(classify(nt, [{"address": 0, "code_hex": "65488b042588010000"}], mode="kernel"))
    item = kernel["accesses"]["items"][0]
    assert item["structure"] == "KPCR64" and item["member"] == "Prcb.CurrentThread" and item["kind"] == "thread_pointer"
    result = classify(nt, [{"address": 0, "code_hex": "65488b042528170000"}])
    moved = ok(result)
    assert moved["counts"]["build_dependent"] == 1
    assert moved["accesses"]["items"][0]["layout_note"] == "Windows 11 24H2"
    assert any("other Windows builds lay out differently" in warning for warning in result["warnings"])
    old = ok(classify(nt, [{"address": 0, "code_hex": "65488b042528170000"}], build="7sp1"))
    assert old["build"] == "7sp1" and old["accesses"]["items"][0]["member"] != "PerflibData"


def test_classify_segment_accesses_honest_negatives(nt):
    result = classify(nt, [{"address": index, "code_hex": "65488b00"} for index in range(11)]
                      + [{"address": 99, "code_hex": "64488b042560000000"}])
    data = ok(result)
    assert data["counts"]["unclassified"] == 12 and data["accesses"]["total"] == 0
    assert any("could not be classified" in warning and warning.endswith(" ...") for warning in result["warnings"])
    nothing = classify(nt, [{"address": 0, "code_hex": "90"}, {"address": 1, "code_hex": "6548"}])
    assert ok(nothing)["counts"]["segment_accesses"] == 0
    assert any("no supplied instruction is an FS/GS memory access" in warning for warning in nothing["warnings"])


def test_classify_segment_accesses_far_offsets(nt):
    data = ok(classify(nt, [
        {"address": 0, "code_hex": "65488b00", "base_value": "0xfffffffffffffff8"},  # mov rax, gs:[rax]
        {"address": 4, "code_hex": "65488b0425f8ffffff"},  # mov rax, gs:[-8]
    ]))
    first, second = data["accesses"]["items"]
    assert first["offset"] == second["offset"] == "0xfffffffffffffff8" and first["member"] is None
    assert "outside the structure" in first["comment"]


def test_classify_segment_accesses_rejects_malformed_analysis(nt):
    too_long = classify(nt, [{"address": 0, "code_hex": "65" * 16}])
    assert code(too_long) == "invalid_input" and "$.analysis.instructions[0].code_hex" in too_long["error"]["message"]
    assert code(classify(nt, [{"address": 0, "code_hex": "6"}])) == "invalid_input"
    assert code(classify(nt, [{"address": 0, "code_hex": ""}])) == "invalid_input"
    assert code(classify(nt, [])) == "invalid_input"
    assert code(classify(nt, [{"address": 0, "code_hex": "90"}], arch="arm64")) == "invalid_input"
    extra = nt("classify_segment_accesses", analysis={"arch": "x64", "instructions": [], "il": []})
    assert code(extra) == "invalid_input"


def test_classify_segment_accesses_times_out(plugin_registry):
    registry = plugin_registry(PLUGIN)
    arguments = {"analysis": {"arch": "x64", "instructions": [{"address": 0, "code_hex": "65488b042560000000"}]}}
    result = registry.dispatch("nt-types.classify_segment_accesses", arguments, deadline=time.monotonic() - 1)
    assert code(result) == "timeout"


def test_core_lock_wait_is_bounded(plugin_registry):
    registry = plugin_registry(PLUGIN)
    assert nt_types._CORE_LOCK.acquire(timeout=5)
    try:
        result = registry.dispatch("nt-types.list_members", {"type_name": "TEB64"}, deadline=time.monotonic() + 0.2)
    finally:
        nt_types._CORE_LOCK.release()
    assert code(result) == "timeout"


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def _real(plugin_registry, name):
    path = os.path.join(SYSTEM32, name)
    if not os.path.isfile(path):
        pytest.skip(f"{path} does not exist on this machine")
    registry = plugin_registry(PLUGIN, allowed_roots=(SYSTEM32,))
    return path, lambda tool, **arguments: registry.dispatch(f"nt-types.{tool}", dict(arguments, path=path))


@realbin.requires_real_binaries
def test_real_notepad(plugin_registry):
    _path, call = _real(plugin_registry, "notepad.exe")
    data = ok(call("parse_pe"))
    assert data["headers"]["bitness"] == 64 and data["headers"]["machine_name"] == "x64"
    assert data["image_kind"] == "user" and data["segment_structure"] == "TEB64"
    assert data["exports"] is None and data["imports"]["module_count"] > 0 and data["malformed"] == []
    assert data["pdb"] is not None and data["pdb"]["pdb_name"].lower().endswith("notepad.pdb")
    stubs = call("find_syscall_stubs")
    assert ok(stubs)["stubs"]["total"] == 0 and "exports no functions" in stubs["warnings"][0]
    assert ok(call("list_imports", limit=5))["imports"]["total"] > 5
    assert ok(call("list_exports"))["exports"]["total"] == 0


def _plugin_view_stubs(data: bytes, pe, syscalls) -> list:
    """What the plugin's syscall-stub pass finds: find_syscall_stub on bv.read(start, 48) of the mapped image."""
    headers = pe.parse_headers(data)
    memory = bytearray(headers.size_of_image)
    memory[:headers.size_of_headers] = data[:headers.size_of_headers]
    for section in headers.sections:
        mapped_size = min(section.raw_size, section.virtual_size or section.raw_size)
        raw = data[section.raw_offset:section.raw_offset + mapped_size]
        memory[section.virtual_address:section.virtual_address + len(raw)] = raw
    arch = {0x14C: "x86", 0x8664: "x64"}[headers.machine]
    found = []
    for export in pe.parse_exports(data, headers, mapped=False).exports:
        if export.forwarder is None and export.rva:
            stub = syscalls.find_syscall_stub(bytes(memory[export.rva:export.rva + 48]), arch)
            if stub is not None:
                found.append((f"0x{headers.image_base + export.rva:x}", export.name, stub.number, stub.gate,
                              syscalls.service_name(stub.number, "24h2")))
    return found


@realbin.requires_real_binaries
def test_real_ntdll_stubs(plugin_registry):
    path, call = _real(plugin_registry, "ntdll.dll")
    data = ok(call("find_syscall_stubs", limit=2000))
    names = {item["name"] for item in data["stubs"]["items"]}
    assert data["stubs"]["total"] > 400 and "NtClose" in names and "RtlGetVersion" not in names
    close = next(item for item in data["stubs"]["items"] if item["name"] == "NtClose")
    assert close["service_name"] == "NtClose" and close["gate"] == "syscall"
    pe = plugins.import_core(PLUGIN, "nt_types", "pe")
    syscalls = plugins.import_core(PLUGIN, "nt_types", "syscalls")
    with open(path, "rb") as handle:
        expected = _plugin_view_stubs(handle.read(), pe, syscalls)
    got = [(item["address"], item["name"], item["number"], item["gate"], item["service_name"])
           for item in data["stubs"]["items"]]
    assert got == expected
    summary = ok(call("parse_pe"))
    assert summary["exports"]["dll_name"] == "ntdll.dll" and summary["exports"]["with_nt_prototype"] > 1000


@realbin.requires_real_binaries
def test_real_cmd(plugin_registry):
    _path, call = _real(plugin_registry, "cmd.exe")
    data = ok(call("parse_pe"))
    assert data["image_kind"] == "user" and data["headers"]["subsystem_name"] == "windows_cui"
    assert data["headers"]["machine_name"] == "x64" and data["segment_structure"] == "TEB64"
    assert data["pdb"]["pdb_name"].lower() == "cmd.pdb" and data["malformed"] == []
    assert data["exception_entries"] > 100 and data["load_config"]["size"] > 0
    imports = ok(call("list_imports", limit=1000))["imports"]
    assert not imports["truncated"] and imports["total"] == sum(
        item["function_count"] for item in (data["imports"], data["delay_imports"]))
    assert any(item["nt_prototype"] for item in imports["items"] if (item["module"] or "").lower() == "ntdll.dll")
