"""pe-rebuilder adapter tests (need a pe-rebuilder checkout: see the plugin_registry fixture).

Every input is synthetic and built here: a small PE32+ image that is valid in both layouts (FileAlignment equals
SectionAlignment, so the file bytes are the memory image) with an import directory, a delay-load directory, base
relocations and an IAT, in a "file" flavour (IAT slots hold lookup values) and a "dump" flavour (IAT slots hold the
addresses of exports of two fake modules), and a small DLL with an export directory.  Tests that read real system
binaries are gated behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys
import time

import pytest
from realbin import requires_real_binaries, system_binaries

from bn_orchestrator import manifest, plugins
from bn_orchestrator.adapters import pe_rebuilder as adapter
from bn_orchestrator.adapters.base import StrictValidator, ToolSpec
from bn_orchestrator.errors import InputError

PLUGIN = "pe-rebuilder"
PKG = "pe_rebuilder"
NAMES = [
    "pe-rebuilder.parse_headers",
    "pe-rebuilder.list_imports",
    "pe-rebuilder.parse_fixups",
    "pe-rebuilder.list_exports",
    "pe-rebuilder.resolve_imports",
    "pe-rebuilder.rebuild",
]

IMAGE_BASE = 0x140000000
K32 = 0x7FF800000000
U32 = 0x7FF810000000
ALIGN = 0x1000
SIZE_OF_IMAGE = 0x4000

MODULES = [
    {
        "name": "KERNEL32.dll",
        "base": hex(K32),
        "size": 0x100000,
        "exports": [
            {"address": hex(K32 + 0x1000), "name": "ExitProcess"},
            {"address": K32 + 0x2000, "name": "GetTickCount"},
            {"address": str(K32 + 0x3000), "name": "Sleep"},
        ],
        "forwarded": [{"address": hex(U32 + 0x700), "name": "HeapAlloc"}, {"address": hex(U32 + 0x700), "name": "#9"}],
    },
    {
        "name": "USER32.dll",
        "base": hex(U32),
        "exports": [
            {"address": hex(U32 + 0x500), "name": "MessageBoxA"},
            {"address": hex(U32 + 0x500), "name": "#5"},
            {"address": hex(U32 + 0x600), "name": "#17"},
        ],
    },
]


# ---------------------------------------------------------------------------
# synthetic inputs
# ---------------------------------------------------------------------------

def _pe_headers(*, sections, size_of_image, characteristics=0x0022, file_alignment=ALIGN, image_base=IMAGE_BASE,
                entry=0x1000, directories=None, checksum=0):
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, len(sections), 0x5F000000, 0, 0, 0xF0, characteristics)
    dirs = bytearray(16 * 8)
    for index, (rva, size) in (directories or {}).items():
        struct.pack_into("<II", dirs, index * 8, rva, size)
    optional = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 14, 0, ALIGN, 0, 0, entry, ALIGN, image_base, ALIGN, file_alignment,
        6, 0, 0, 0, 6, 0, 0, size_of_image, ALIGN, checksum, 3, 0x8160,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + bytes(dirs)
    table = b"".join(
        struct.pack("<8sIIIIIIHHI", name, ALIGN, rva, ALIGN, rva, 0, 0, 0, 0, flags) for name, rva, flags in sections
    )
    headers = bytes(dos) + b"PE\0\0" + coff + optional + table
    return headers + bytes(ALIGN - len(headers))


def build_image(*, dump=False, import_dir=True, without_lookup=False, bad_descriptor=False, conflict=False,
                junk_slot=False, lone_slot=False, reloc_values=None, file_alignment=ALIGN, overlay=b""):
    """The synthetic image (see the module docstring); ``dump`` selects the memory-dump flavour of the IAT."""
    image = bytearray(SIZE_OF_IMAGE)

    def put(rva, data):
        image[rva:rva + len(data)] = data

    def q(rva, value):
        struct.pack_into("<Q", image, rva, value)

    # .text: xor rax, rax; call [rip -> 0x2000]; jmp [rip -> 0x2018]; and a delay-load thunk (ret) at 0x1100
    put(0x1000, b"\x48\x31\xc0" + b"\xff\x15" + struct.pack("<i", 0x2000 - 0x1009)
        + b"\xff\x25" + struct.pack("<i", 0x2018 - 0x100F) + b"\xc3")
    put(0x1100, b"\xc3")
    # .rdata: IAT, import descriptors, delay descriptor, lookup tables, names, relocations
    if dump:
        q(0x2000, K32 + 0x1000)
        q(0x2008, K32 + (0x3000 if conflict else 0x2000))
        q(0x2010, 0x7FF8DEADBEE0 if junk_slot else 0)
        q(0x2018, U32 + 0x500)
    else:
        q(0x2000, 0x2400)
        q(0x2008, 0x2410)
        q(0x2018, 0x2420)
    descriptors = [(0 if without_lookup else 0x2200, 0x2300, 0x2000), (0x2220, 0x2310, 0x2018)]
    if bad_descriptor:
        descriptors.append((0x2220, 0x7FFF0000, 0x2018))
    for index, (lookup, name, first_thunk) in enumerate(descriptors):
        put(0x2100 + 20 * index, struct.pack("<IIIII", lookup, 0, 0, name, first_thunk))
    put(0x2180, struct.pack("<8I", 1, 0x2330, 0x3000, 0x3010, 0x2240, 0, 0, 0))
    q(0x2200, 0x2400)
    q(0x2208, 0x2410)
    q(0x2220, 0x2420)
    q(0x2240, 0x2430)
    put(0x2300, b"KERNEL32.dll\0")
    put(0x2310, b"USER32.dll\0")
    put(0x2330, b"COMDLG32.dll\0")
    for rva, hint, name in ((0x2400, 0x10, b"ExitProcess"), (0x2410, 0x20, b"GetTickCount"),
                            (0x2420, 0x30, b"MessageBoxA"), (0x2430, 0x05, b"GetOpenFileNameW")):
        put(rva, struct.pack("<H", hint) + name + b"\0")
    values = reloc_values or [IMAGE_BASE + 0x1000 + 0x10 * index for index in range(8)]
    put(0x2500, struct.pack("<II", 0x3000, 8 + 2 * len(values))
        + b"".join(struct.pack("<H", (10 << 12) | (0x20 + 8 * index)) for index in range(len(values))))
    # .data: delay-load module handle (0x3000) and IAT (0x3010, unbound), relocated pointers, an isolated slot
    q(0x3010, IMAGE_BASE + 0x1100)
    for index, value in enumerate(values):
        q(0x3020 + 8 * index, value)
    if lone_slot:
        q(0x3080, K32 + 0x2000)
    directories = {5: (0x2500, 8 + 2 * len(values)), 12: (0x2000, 0x28), 13: (0x2180, 64)}
    if import_dir:
        directories[1] = (0x2100, 20 * (len(descriptors) + 1))
    sections = [(b".text", 0x1000, 0x60000020), (b".rdata", 0x2000, 0x40000040), (b".data", 0x3000, 0xC0000040)]
    put(0, _pe_headers(sections=sections, size_of_image=SIZE_OF_IMAGE, file_alignment=file_alignment,
                       directories=directories))
    return bytes(image) + overlay


def build_dll(*, alias_count=1, bogus=True):
    """TESTLIB.dll: Alpha (ordinal 1, with aliases), an export by ordinal 2 only, Beta forwarded to NTDLL.RtlBeta."""
    image = bytearray(0x2000)
    names = [("Alpha", 0), ("Beta", 2)] + [(f"AlphaAlias{index}", 0) for index in range(alias_count)]
    if bogus:
        names.append(("Bogus", 7))  # its function index is out of range: skipped by the core
    struct.pack_into("<IIHHIIIIIII", image, 0x1000, 0, 0, 0, 0, 0x1300, 1, 3, len(names), 0x1040, 0x1100, 0x1200)
    struct.pack_into("<III", image, 0x1040, 0x1800, 0x1900, 0x1320)
    image[0x1300:0x130C] = b"TESTLIB.dll\0"
    image[0x1320:0x132E] = b"NTDLL.RtlBeta\0"
    for position, (name, index) in enumerate(names):
        rva = 0x1400 + 16 * position
        image[rva:rva + len(name) + 1] = name.encode() + b"\0"
        struct.pack_into("<I", image, 0x1100 + 4 * position, rva)
        struct.pack_into("<H", image, 0x1200 + 2 * position, index)
    image[0x1800] = 0xC3
    image[0x1900] = 0xC3
    image[0:ALIGN] = _pe_headers(sections=[(b".edata", 0x1000, 0x60000020)], size_of_image=0x2000,
                                 characteristics=0x2022, image_base=0x180000000, entry=0,
                                 directories={0: (0x1000, 0x400)})
    return bytes(image)


def damaged_pe() -> bytes:
    """A DOS header and a PE signature, but no optional header."""
    data = bytearray(0x58)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x40).to_bytes(4, "little")
    data[0x40:0x44] = b"PE\0\0"
    return bytes(data)


def write(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def call(plugin_registry, tool, **arguments):
    return plugin_registry(PLUGIN).dispatch(tool, arguments)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


# ---------------------------------------------------------------------------
# tool specifications and the manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid_and_match_the_manifest():
    assert [spec.name for spec in adapter.TOOLS] == NAMES
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec)
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert "path" in spec.input_schema["required"]
        if spec.requirement == "bn_analysis":
            assert spec.bn_sources == adapter.BN_SOURCES and "analysis" in spec.input_schema["required"]
        else:
            assert spec.requirement == "raw_bytes" and spec.bn_sources == ()
    fragment = next(item for item in manifest.load_fragments() if item["plugin_id"] == PLUGIN)
    assert fragment["package"] == PKG and fragment["source"]["ref"] == "1.0.0"
    assert fragment["tools"] == [
        {"name": spec.name, "requirement": spec.requirement, "bn_sources": list(spec.bn_sources)}
        for spec in adapter.TOOLS
    ]


def test_missing_plugin_still_lists_every_tool(registry, tiny_pe):
    for name in NAMES:
        assert registry.get(name) is not None
        arguments = {"path": tiny_pe}
        if name in ("pe-rebuilder.resolve_imports", "pe-rebuilder.rebuild"):
            arguments["analysis"] = {"modules": []}
        assert registry.dispatch(name, arguments)["error"]["code"] == "plugin_unavailable", name


def test_schema_rejects_bad_arguments(plugin_registry, tiny_pe):
    result = call(plugin_registry, "pe-rebuilder.parse_headers", path=tiny_pe, layout="mapped")
    assert result["error"]["code"] == "invalid_input" and "$.layout" in result["error"]["message"]
    result = call(plugin_registry, "pe-rebuilder.resolve_imports", path=tiny_pe,
                  analysis={"modules": [{"name": "X.dll", "base": 1}]})
    assert result["error"]["code"] == "invalid_input" and "$.analysis.modules[0]" in result["error"]["message"]


def test_load_base_must_fit_a_pe32_image():
    class Header:
        is_pe32_plus = False
        image_base = 0x400000

    assert adapter._load_base({}, Header) == 0x400000
    assert adapter._load_base({"image_base": "0x10000000"}, Header) == 0x10000000
    with pytest.raises(InputError, match="32-bit address space"):
        adapter._load_base({"image_base": "0x100000000"}, Header)


# ---------------------------------------------------------------------------
# wrong, empty, truncated and damaged input
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", NAMES)
def test_every_tool_refuses_other_formats(plugin_registry, tmp_path, name):
    registry = plugin_registry(PLUGIN)
    for label, content in (("empty.bin", b""), ("garbage.bin", bytes(range(256)) * 4),
                           ("x.elf", b"\x7fELF" + bytes(60)), ("dos.exe", b"MZ" + bytes(62))):
        arguments = {"path": write(tmp_path, label, content)}
        if name in ("pe-rebuilder.resolve_imports", "pe-rebuilder.rebuild"):
            arguments["analysis"] = {"modules": MODULES}
        result = registry.dispatch(name, arguments)
        assert result["ok"] is False and result["data"] is None
        assert result["error"]["code"] == "unsupported_binary", (name, label)


@pytest.mark.parametrize("name", NAMES)
def test_every_tool_reports_truncated_and_damaged_headers(plugin_registry, tmp_path, tiny_pe, name):
    registry = plugin_registry(PLUGIN)
    with open(tiny_pe, "rb") as handle:
        truncated = handle.read()[:0x100]
    for label, content, fragment in (
        ("truncated.exe", truncated, "the section table is truncated"),
        ("damaged.exe", damaged_pe(), "headers cannot be parsed"),
    ):
        arguments = {"path": write(tmp_path, label, content)}
        if name in ("pe-rebuilder.resolve_imports", "pe-rebuilder.rebuild"):
            arguments["analysis"] = {"modules": []}
        result = registry.dispatch(name, arguments)
        assert result["error"]["code"] == "analysis_failed", (name, label)
        assert fragment in result["error"]["message"]


def test_a_file_with_invalid_alignments_cannot_be_mapped(plugin_registry, tmp_path):
    path = write(tmp_path, "badalign.bin", build_image(dump=True, file_alignment=0))
    result = call(plugin_registry, "pe-rebuilder.list_imports", path=path)
    assert result["error"]["code"] == "analysis_failed" and "cannot be mapped" in result["error"]["message"]
    # as a memory dump it is readable, and the headers tool says what a rebuild would repair
    assert ok(call(plugin_registry, "pe-rebuilder.list_imports", path=path, layout="memory"))["slots"]["total"] == 4
    data = ok(call(plugin_registry, "pe-rebuilder.parse_headers", path=path, layout="memory"))
    assert any("FileAlignment 0 is invalid" in note for note in data["repairs"])


def test_a_huge_mapped_image_is_refused(plugin_registry, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_MAPPED_IMAGE", 0x1000)
    path = write(tmp_path, "image.bin", build_image())
    result = call(plugin_registry, "pe-rebuilder.parse_fixups", path=path)
    assert result["error"]["code"] == "limit_exceeded" and result["error"]["details"]["image_size"] == SIZE_OF_IMAGE


def test_a_short_dump_is_flagged(plugin_registry, tmp_path):
    path = write(tmp_path, "short.bin", build_image(dump=True)[:0x3000])
    result = call(plugin_registry, "pe-rebuilder.list_imports", path=path, layout="memory")
    assert result["ok"] is True
    assert any("fewer than its SizeOfImage" in item for item in result["warnings"])


# ---------------------------------------------------------------------------
# pe-rebuilder.parse_headers
# ---------------------------------------------------------------------------

def test_parse_headers_of_the_bundled_pe(plugin_registry, tiny_pe):
    result = call(plugin_registry, "pe-rebuilder.parse_headers", path=tiny_pe)
    data = ok(result)
    assert data["layout"] == "file" and data["file"]["size"] == 1024
    pe = data["pe"]
    assert pe["machine"] == "x86-64" and pe["machine_id"] == "0x8664" and pe["pe32_plus"] is True
    assert pe["image_base"] == "0x140000000" and pe["entry_point_rva"] == "0x1000" and pe["entry_section"] == ".text"
    assert pe["dll"] is False and pe["subsystem"] == 3 and pe["file_alignment"] == 0x200
    assert data["sections"] == [{"name": ".text", "virtual_address": "0x1000", "virtual_size": 3, "raw_offset": 512,
                                 "raw_size": 512, "characteristics": "0x60000020", "flags": "r-x"}]
    assert data["data_directories"] == []
    assert data["checksum"]["stored"] == "0x0" and data["checksum"]["matches"] is False
    assert data["checksum"]["computed"].startswith("0x")
    assert data["overlay"] == {"offset": 1024, "size": 0, "certificate_size": 0}
    assert data["repairs"] == []
    assert result["meta"]["bytes_read"] == 1024 and result["meta"]["truncated"] is False


def test_parse_headers_reports_directories_and_overlay(plugin_registry, tmp_path):
    path = write(tmp_path, "image.exe", build_image(overlay=b"OVERLAY!"))
    data = ok(call(plugin_registry, "pe-rebuilder.parse_headers", path=path))
    assert [(item["index"], item["name"]) for item in data["data_directories"]] == [
        (1, "Import"), (5, "Base Relocation"), (12, "IAT"), (13, "Delay Import")
    ]
    assert data["overlay"] == {"offset": SIZE_OF_IMAGE, "size": 8, "certificate_size": 0}
    assert [section["flags"] for section in data["sections"]] == ["r-x", "r--", "rw-"]
    dump = ok(call(plugin_registry, "pe-rebuilder.parse_headers", path=path, layout="memory"))
    assert dump["overlay"] is None and dump["checksum"]["computed"] is None and dump["checksum"]["matches"] is None


def test_parse_headers_caps_the_repair_notes(plugin_registry, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_NOTES", 0)
    path = write(tmp_path, "badalign.bin", build_image(dump=True, file_alignment=0))
    result = call(plugin_registry, "pe-rebuilder.parse_headers", path=path, layout="memory")
    assert ok(result)["repairs"] == [] and result["meta"]["truncated"] is True
    assert any("header repairs are listed" in item for item in result["warnings"])


# ---------------------------------------------------------------------------
# pe-rebuilder.list_imports
# ---------------------------------------------------------------------------

def test_list_imports_of_a_file(plugin_registry, tmp_path):
    path = write(tmp_path, "image.exe", build_image())
    result = call(plugin_registry, "pe-rebuilder.list_imports", path=path)
    data = ok(result)
    assert data["import_directory"] == {"present": True, "descriptors": 2, "functions": 3, "without_lookup": 0}
    assert data["delay_directory"] == {"present": True, "descriptors": 1, "functions": 1}
    assert data["modules"] == [
        {"module": "KERNEL32.dll", "kind": "import", "descriptor_rva": "0x2100", "iat_rva": "0x2000", "functions": 2},
        {"module": "USER32.dll", "kind": "import", "descriptor_rva": "0x2114", "iat_rva": "0x2018", "functions": 1},
        {"module": "COMDLG32.dll", "kind": "delay", "descriptor_rva": "0x2180", "iat_rva": "0x3010", "functions": 1},
    ]
    slots = data["slots"]["items"]
    assert slots[0] == {"slot_rva": "0x2000", "module": "KERNEL32.dll", "name": "ExitProcess", "ordinal": None,
                        "hint": 16, "source": "directory", "kind": "import", "slot_value": "0x2400"}
    assert slots[3] == {"slot_rva": "0x3010", "module": "COMDLG32.dll", "name": "GetOpenFileNameW", "ordinal": None,
                        "hint": 5, "source": "delay", "kind": "delay", "slot_value": "0x140001100"}
    assert data["problems"] == [] and result["warnings"] == [] and result["meta"]["truncated"] is False


def test_list_imports_of_a_dump_pages_the_slots(plugin_registry, tmp_path):
    path = write(tmp_path, "dump.bin", build_image(dump=True))
    result = call(plugin_registry, "pe-rebuilder.list_imports", path=path, layout="memory", limit=2, offset=1)
    page = ok(result)["slots"]
    assert page["total"] == 4 and page["returned"] == 2 and page["next_offset"] == 3
    assert page["items"][0]["slot_value"] == hex(K32 + 0x2000)
    assert result["meta"]["truncated"] is True


def test_list_imports_reports_damaged_descriptors(plugin_registry, tmp_path):
    path = write(tmp_path, "odd.exe", build_image(without_lookup=True, bad_descriptor=True))
    result = call(plugin_registry, "pe-rebuilder.list_imports", path=path)
    data = ok(result)
    assert data["import_directory"]["without_lookup"] == 1
    assert {"module": "KERNEL32.dll", "kind": "import_without_lookup", "descriptor_rva": "0x2100",
            "iat_rva": "0x2000", "functions": None} in data["modules"]
    assert len(data["problems"]) == 1 and "the DLL name cannot be read" in data["problems"][0]
    assert any("no OriginalFirstThunk" in item for item in result["warnings"])


def test_list_imports_without_directories(plugin_registry, tiny_pe):
    result = call(plugin_registry, "pe-rebuilder.list_imports", path=tiny_pe)
    data = ok(result)
    assert data["import_directory"]["present"] is False and data["delay_directory"]["present"] is False
    assert data["slots"]["total"] == 0 and data["modules"] == []
    assert "the image has no import or delay-load directory" in result["warnings"]


def test_list_imports_caps_the_descriptor_rows(plugin_registry, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_MODULE_ROWS", 1)
    path = write(tmp_path, "image.exe", build_image())
    result = call(plugin_registry, "pe-rebuilder.list_imports", path=path)
    assert len(ok(result)["modules"]) == 1 and result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# pe-rebuilder.parse_fixups
# ---------------------------------------------------------------------------

def test_parse_fixups_of_a_consistent_image(plugin_registry, tmp_path):
    path = write(tmp_path, "image.exe", build_image())
    result = call(plugin_registry, "pe-rebuilder.parse_fixups", path=path)
    data = ok(result)
    relocations = data["relocations"]
    assert relocations["present"] is True and relocations["blocks"] == 1 and relocations["entries"] == 8
    assert relocations["pointers_in_image"] == 8 and relocations["fatal"] is False
    assert relocations["mismatched"] is False and relocations["sections"] == [".data"]
    assert relocations["uncovered_code"] == [".text"]
    assert data["inferred_load_base"] == "0x140000000" and data["load_base_matches"] is True
    assert data["tls"] == {"present": False, "array_rva": None, "callbacks": [], "problems": []}
    config = data["load_config"]
    assert config["present"] is False and config["cookie_default"] is None and config["cfg_slots"] == []
    assert result["warnings"] == []


def test_parse_fixups_infers_the_real_load_base(plugin_registry, tmp_path):
    path = write(tmp_path, "dump.bin", build_image(dump=True))
    result = call(plugin_registry, "pe-rebuilder.parse_fixups", path=path, layout="memory", image_base="0x150000000")
    data = ok(result)
    assert data["load_base"] == "0x150000000" and data["relocations"]["mismatched"] is True
    assert data["inferred_load_base"] == "0x140000000" and data["load_base_matches"] is False
    assert any("pass image_base=0x140000000" in item for item in result["warnings"])


def test_parse_fixups_flags_relocations_that_describe_another_image(plugin_registry, tmp_path):
    scattered = [0x10000000 * (index + 1) for index in range(8)]
    path = write(tmp_path, "dump.bin", build_image(dump=True, reloc_values=scattered))
    result = call(plugin_registry, "pe-rebuilder.parse_fixups", path=path, layout="memory")
    data = ok(result)
    assert data["relocations"]["mismatched"] is True and data["inferred_load_base"] is None
    assert data["load_base_matches"] is None
    assert any("does not describe it" in item for item in result["warnings"])


def with_tls_callbacks(image: bytes, count: int) -> bytes:
    """``image`` with a TLS directory (RVA 0x2600) whose callback array (RVA 0x3100) holds ``count`` callbacks."""
    data = bytearray(image)
    struct.pack_into("<II", data, 0x58 + 112 + 9 * 8, 0x2600, 40)  # data directory 9 of the PE32+ optional header
    struct.pack_into("<Q", data, 0x2600 + 24, IMAGE_BASE + 0x3100)  # AddressOfCallBacks
    for index in range(count):
        struct.pack_into("<Q", data, 0x3100 + 8 * index, IMAGE_BASE + 0x1100)
    return bytes(data)


def test_parse_fixups_flags_the_core_tls_callback_cap(plugin_registry, tmp_path):
    registry = plugin_registry(PLUGIN)
    few = ok(registry.dispatch("pe-rebuilder.parse_fixups",
                               {"path": write(tmp_path, "few.exe", with_tls_callbacks(build_image(), 2))}))
    assert [item["section"] for item in few["tls"]["callbacks"]] == [".text", ".text"]
    path = write(tmp_path, "many.exe", with_tls_callbacks(build_image(), adapter.MAX_TLS_CALLBACKS + 1))
    result = registry.dispatch("pe-rebuilder.parse_fixups", {"path": path})
    data = ok(result)
    assert len(data["tls"]["callbacks"]) == adapter.MAX_TLS_CALLBACKS and data["tls"]["array_rva"] == "0x3100"
    assert result["meta"]["truncated"] is True
    assert any("TLS callbacks are listed" in item for item in result["warnings"])


def test_relocation_problems_at_the_core_cap_are_flagged(plugin_registry, tmp_path):
    data = bytearray(build_image(dump=True, import_dir=False))
    for index in range(8):  # every relocation of type 15, which is not valid for x86-64
        struct.pack_into("<H", data, 0x2508 + 2 * index, (15 << 12) | (0x20 + 8 * index))
    path = write(tmp_path, "badreloc.bin", bytes(data))
    registry = plugin_registry(PLUGIN)
    result = registry.dispatch("pe-rebuilder.parse_fixups", {"path": path, "layout": "memory"})
    assert len(ok(result)["relocations"]["problems"]) == adapter.MAX_RELOCATION_PROBLEMS
    assert result["meta"]["truncated"] is True and any("relocation problems" in item for item in result["warnings"])
    rebuilt = registry.dispatch("pe-rebuilder.rebuild", {"path": path, "layout": "memory",
                                                         "analysis": {"modules": MODULES}})
    assert ok(rebuilt)["relocations"]["fatal"] is True and rebuilt["meta"]["truncated"] is True


def test_parse_fixups_without_relocations(plugin_registry, tiny_pe):
    data = ok(call(plugin_registry, "pe-rebuilder.parse_fixups", path=tiny_pe))
    assert data["relocations"]["present"] is False and data["inferred_load_base"] is None


# ---------------------------------------------------------------------------
# pe-rebuilder.list_exports
# ---------------------------------------------------------------------------

def test_list_exports_of_a_dll(plugin_registry, tmp_path):
    path = write(tmp_path, "testlib.dll", build_dll())
    result = call(plugin_registry, "pe-rebuilder.list_exports", path=path, image_base="0x7ff900000000")
    data = ok(result)
    assert data["module"] == {"name": "TESTLIB.dll", "dll_name": "TESTLIB.dll", "base": "0x7ff900000000",
                              "size": 0x2000}
    assert data["counts"] == {"functions": 2, "named": 3, "forwarders": 1, "skipped": 1}
    assert data["exports"]["items"] == [
        {"address": "0x7ff900001800", "name": "Alpha", "ordinal": 1, "other_names": ["AlphaAlias0"], "hint": 0,
         "forwarder": None},
        {"address": "0x7ff900001900", "name": "#2", "ordinal": 2, "other_names": [], "hint": None,
         "forwarder": None},
        {"address": None, "name": "Beta", "ordinal": 3, "other_names": [], "hint": 1, "forwarder": "NTDLL.RtlBeta"},
    ]
    assert "1 malformed export entries were skipped" in result["warnings"]


def test_list_exports_defaults_and_paging(plugin_registry, tmp_path):
    path = write(tmp_path, "testlib.dll", build_dll(bogus=False))
    result = call(plugin_registry, "pe-rebuilder.list_exports", path=path, layout="memory", module_name="lib.dll",
                  limit=1)
    data = ok(result)
    assert data["module"]["name"] == "lib.dll" and data["module"]["base"] == "0x180000000"
    assert data["exports"]["items"][0]["address"] == "0x180001800" and data["exports"]["next_offset"] == 1
    assert result["meta"]["truncated"] is True and result["warnings"] == []


def test_list_exports_caps_aliases(plugin_registry, tmp_path):
    path = write(tmp_path, "testlib.dll", build_dll(alias_count=adapter.MAX_ALIASES + 1, bogus=False))
    result = call(plugin_registry, "pe-rebuilder.list_exports", path=path)
    assert len(ok(result)["exports"]["items"][0]["other_names"]) == adapter.MAX_ALIASES
    assert any("other names" in item for item in result["warnings"])


def test_list_exports_of_a_module_without_exports(plugin_registry, tiny_pe):
    result = call(plugin_registry, "pe-rebuilder.list_exports", path=tiny_pe)
    data = ok(result)
    assert data["exports"]["total"] == 0 and data["module"]["name"] is None and data["module"]["dll_name"] is None
    assert "tiny_pe.bin exports no functions" in result["warnings"]


def test_list_exports_of_a_damaged_export_directory(plugin_registry, tmp_path):
    dll = bytearray(build_dll())
    struct.pack_into("<I", dll, 0x1000 + 20, 0x7FFFFFFF)  # NumberOfFunctions beyond the core's limit
    path = write(tmp_path, "bad.dll", bytes(dll))
    result = call(plugin_registry, "pe-rebuilder.list_exports", path=path)
    assert result["error"]["code"] == "analysis_failed"
    assert "export directory of bad.dll cannot be parsed" in result["error"]["message"]


# ---------------------------------------------------------------------------
# pe-rebuilder.resolve_imports
# ---------------------------------------------------------------------------

def test_resolve_imports_from_a_dump_without_import_directory(plugin_registry, tmp_path):
    path = write(tmp_path, "dump.bin", build_image(dump=True, import_dir=False, lone_slot=True, junk_slot=True))
    result = call(plugin_registry, "pe-rebuilder.resolve_imports", path=path, layout="memory",
                  analysis={"modules": MODULES})
    data = ok(result)
    assert data["exports"] == {"modules": 2, "functions": 6}
    assert [(item["slot_rva"], item["module"], item["name"], item["source"]) for item in data["imports"]["items"]] == [
        ("0x2000", "KERNEL32.dll", "ExitProcess", "scan"),
        ("0x2008", "KERNEL32.dll", "GetTickCount", "scan"),
        ("0x2018", "USER32.dll", "MessageBoxA", "scan"),
    ]
    assert data["imports"]["items"][0]["slot_value"] == hex(K32 + 0x1000)
    assert data["summary"] == {"imports": 3, "modules": 2, "runs": 2, "traced": 0, "rejected": 1, "unresolved": 1,
                               "disagreements": 0}
    assert data["runs"] == [
        {"start_rva": "0x2000", "end_rva": "0x2020", "slots": 3, "modules": ["KERNEL32.dll", "USER32.dll"]},
        {"start_rva": "0x3080", "end_rva": "0x3088", "slots": 1, "modules": ["KERNEL32.dll"]},
    ]
    assert data["rejected"][0]["slot_rva"] == "0x3080" and "isolated slot" in data["rejected"][0]["reason"]
    assert data["unresolved"] == [{"slot_rva": "0x2010", "slot_value": "0x7ff8deadbee0"}]
    assert data["sources"] == [{"source": "exact", "count": 3}]
    assert data["modules"] == [{"module": "KERNEL32.dll", "functions": 2}, {"module": "USER32.dll", "functions": 1}]
    assert data["delay"] == [{"module": "COMDLG32.dll", "iat_rva": "0x3010", "slots": 1, "bound": 0,
                              "action": "delayed", "detail": "not bound yet; left as it is"}]
    assert data["iat_directory"] == {"rva": "0x2000", "size": 0x28}
    assert data["import_directory"] == {"used": [], "ignored": []}
    assert result["meta"]["analysis_source"] == "caller_supplied"
    assert any("match no export" in item for item in result["warnings"])


def test_resolve_imports_follows_the_import_directory_over_hooked_slots(plugin_registry, tmp_path):
    path = write(tmp_path, "dump.bin", build_image(dump=True, conflict=True))
    data = ok(call(plugin_registry, "pe-rebuilder.resolve_imports", path=path, layout="memory",
                   analysis={"modules": MODULES}))
    names = {item["slot_rva"]: (item["name"], item["source"]) for item in data["imports"]["items"]}
    assert names["0x2008"] == ("GetTickCount", "directory")
    assert data["disagreements"] == [{"slot_rva": "0x2008", "directory": "KERNEL32.dll!GetTickCount",
                                      "scan": "KERNEL32.dll!Sleep", "slot_value": hex(K32 + 0x3000)}]
    assert data["import_directory"]["used"] == ["KERNEL32.dll", "USER32.dll"]


def test_resolve_imports_without_exports_uses_the_directory_only(plugin_registry, tmp_path):
    path = write(tmp_path, "image.exe", build_image())
    data = ok(call(plugin_registry, "pe-rebuilder.resolve_imports", path=path, analysis={"modules": []},
                   delay_imports="import", limit=10))
    assert data["exports"] == {"modules": 0, "functions": 0} and data["summary"]["imports"] == 4
    assert {item["source"] for item in data["imports"]["items"]} == {"directory", "delay"}
    assert data["delay"][0]["action"] == "imported"


def test_resolve_imports_says_when_nothing_is_found(plugin_registry, tmp_path):
    path = write(tmp_path, "dump.bin", build_image(dump=True, import_dir=False))
    registry = plugin_registry(PLUGIN)
    empty = registry.dispatch("pe-rebuilder.resolve_imports",
                              {"path": path, "layout": "memory", "analysis": {"modules": []}})
    assert ok(empty)["summary"]["imports"] == 0 and data_warning(empty, "no module exports were supplied")
    other = [{"name": "OTHER.dll", "base": "0x7ff700000000", "exports": [{"address": "0x7ff700001000", "name": "F"}]}]
    unmatched = registry.dispatch("pe-rebuilder.resolve_imports",
                                  {"path": path, "layout": "memory", "analysis": {"modules": other}})
    assert ok(unmatched)["summary"]["imports"] == 0
    assert data_warning(unmatched, "no IAT slot holds an address of the supplied exports")
    nameless = [{"name": "EMPTY.dll", "base": "0x7ff700000000", "exports": []}]
    result = registry.dispatch("pe-rebuilder.resolve_imports",
                               {"path": path, "layout": "memory", "analysis": {"modules": nameless}})
    assert ok(result)["exports"] == {"modules": 0, "functions": 0}


def data_warning(result, fragment):
    return any(fragment in item for item in result["warnings"])


@pytest.mark.parametrize(
    "modules, fragment",
    [
        ([MODULES[0], dict(MODULES[0], name="kernel32.DLL")], "is listed twice"),
        ([{"name": "A.dll", "base": "0x10000", "size": 0x1000, "exports": [{"address": "0x20000", "name": "F"}]}],
         "lies outside the module"),
        ([{"name": "A.dll", "base": "0x10000", "exports": [{"address": "0x100", "name": "F"}]}],
         "lies outside the module"),
        ([{"name": "A.dll", "base": "0x10000", "exports": [], "forwarded": [{"address": 0, "name": "F"}]}],
         "must not be 0"),
    ],
)
def test_resolve_imports_validates_the_supplied_modules(plugin_registry, tmp_path, modules, fragment):
    path = write(tmp_path, "dump.bin", build_image(dump=True))
    result = call(plugin_registry, "pe-rebuilder.resolve_imports", path=path, layout="memory",
                  analysis={"modules": modules})
    assert result["error"]["code"] == "invalid_input" and fragment in result["error"]["message"]
    assert "$.analysis.modules[" in result["error"]["message"]


def _with_export(name):
    return [{"name": "KERNEL32.dll", "base": hex(K32), "exports": [{"address": hex(K32 + 0x1000), "name": name}]}]


@pytest.mark.parametrize(
    "modules, fragment",
    [
        # the core's module identity: KERNEL32 and kernel32.dll are the same module
        ([MODULES[0], dict(MODULES[0], name="kernel32")], "is listed twice"),
        ([dict(MODULES[0], name="C:\\Windows\\System32\\KERNEL32.dll")], "must be a file name without a path"),
        ([dict(MODULES[0], name="KERNEL32.dll/x")], "must be a file name without a path"),
        ([dict(MODULES[0], name="KER\x00NEL32.dll")], "must not be blank or contain a NUL"),
        ([dict(MODULES[0], name="   ")], "must not be blank or contain a NUL"),
        (_with_export("Exit\x00Process"), "must not contain a NUL"),
        # names the core could not write into an import directory: unencodable, or too long once encoded
        ([dict(MODULES[0], name="K\ud800.dll")], "cannot be encoded"),
        ([dict(MODULES[0], name="é" * 200 + ".dll")], "the limit is 255"),
        (_with_export("E\ud800"), "cannot be encoded"),
        (_with_export("é" * 3000), "the limit is 4096"),
        (_with_export("#abc"), "is neither a function name nor an ordinal"),
        (_with_export("#"), "is neither a function name nor an ordinal"),
        (_with_export("#99999999"), "is neither a function name nor an ordinal"),
        ([dict(MODULES[0], forwarded=[{"address": hex(U32 + 0x700), "name": "#70000"}])],
         "$.analysis.modules[0].forwarded[0].name"),
    ],
)
@pytest.mark.parametrize("tool", ["pe-rebuilder.resolve_imports", "pe-rebuilder.rebuild"])
def test_supplied_names_are_checked_like_a_module_map(plugin_registry, tmp_path, modules, fragment, tool):
    path = write(tmp_path, "dump.bin", build_image(dump=True))
    result = call(plugin_registry, tool, path=path, layout="memory", analysis={"modules": modules})
    assert result["error"]["code"] == "invalid_input" and fragment in result["error"]["message"], result["error"]


def test_ordinal_names_from_0_to_65535_are_accepted(plugin_registry, tmp_path):
    path = write(tmp_path, "dump.bin", build_image(dump=True, import_dir=False))
    data = ok(call(plugin_registry, "pe-rebuilder.resolve_imports", path=path, layout="memory",
                   analysis={"modules": _with_export("#65535")}))
    first = data["imports"]["items"][0]
    assert (first["name"], first["ordinal"]) == ("#65535", 65535)


@pytest.mark.parametrize("tool", ["pe-rebuilder.list_imports", "pe-rebuilder.list_exports",
                                  "pe-rebuilder.resolve_imports", "pe-rebuilder.rebuild"])
def test_paging_offsets_stay_safe_json_integers(plugin_registry, tmp_path, tool):
    path = write(tmp_path, "dump.bin", build_image(dump=True))
    arguments = {"path": path, "layout": "memory"}
    if tool in ("pe-rebuilder.resolve_imports", "pe-rebuilder.rebuild"):
        arguments["analysis"] = {"modules": MODULES}
    registry = plugin_registry(PLUGIN)
    result = registry.dispatch(tool, dict(arguments, offset=2 ** 63))
    assert result["error"]["code"] == "invalid_input" and "$.offset" in result["error"]["message"]
    page = next(value for value in ok(registry.dispatch(tool, dict(arguments, offset=adapter.MAX_OFFSET))).values()
                if isinstance(value, dict) and "next_offset" in value)
    assert page["items"] == [] and page["offset"] == adapter.MAX_OFFSET


def test_resolve_imports_bounds_the_total_exports(plugin_registry, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_TOTAL_EXPORTS", 3)
    path = write(tmp_path, "dump.bin", build_image(dump=True))
    result = call(plugin_registry, "pe-rebuilder.resolve_imports", path=path, layout="memory",
                  analysis={"modules": MODULES})
    assert result["error"]["code"] == "limit_exceeded" and result["error"]["details"]["exports"] == 8


def test_resolve_imports_caps_the_detail_lists(plugin_registry, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_ROWS", 0)
    path = write(tmp_path, "dump.bin", build_image(dump=True, import_dir=False, lone_slot=True))
    result = call(plugin_registry, "pe-rebuilder.resolve_imports", path=path, layout="memory",
                  analysis={"modules": MODULES})
    data = ok(result)
    assert data["runs"] == [] and data["rejected"] == [] and data["summary"]["rejected"] == 1
    assert result["meta"]["truncated"] is True
    assert any("IAT runs are listed" in item for item in result["warnings"])


def test_resolve_imports_caps_the_module_names_of_a_run(plugin_registry, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_RUN_MODULES", 1)
    path = write(tmp_path, "dump.bin", build_image(dump=True, import_dir=False))
    result = call(plugin_registry, "pe-rebuilder.resolve_imports", path=path, layout="memory",
                  analysis={"modules": MODULES})
    assert ok(result)["runs"][0]["modules"] == ["KERNEL32.dll"] and result["meta"]["truncated"] is True
    assert any("module names of each run are listed" in item for item in result["warnings"])


# ---------------------------------------------------------------------------
# pe-rebuilder.rebuild
# ---------------------------------------------------------------------------

def test_rebuild_a_dump_without_import_directory(plugin_registry, tmp_path):
    path = write(tmp_path, "dump.bin", build_image(dump=True, import_dir=False))
    result = call(plugin_registry, "pe-rebuilder.rebuild", path=path, layout="memory", analysis={"modules": MODULES},
                  entry_point="0x140001003")
    data = ok(result)
    output = data["output"]
    assert output["format"] == "pe" and len(output["sha256"]) == 64 and output["size"] > SIZE_OF_IMAGE
    assert output["image_base"] == "0x140000000" and output["entry_point_rva"] == "0x1003"
    assert output["entry_point_source"] == "given by the caller"
    assert [section["name"] for section in output["sections"]] == [".text", ".rdata", ".data", ".imports"]
    assert [(item["slot_rva"], item["name"]) for item in data["imports"]["items"]] == [
        ("0x2000", "ExitProcess"), ("0x2008", "GetTickCount"), ("0x2018", "MessageBoxA")
    ]
    table = data["import_table"]
    assert table["section_rva"] == "0x4000" and table["descriptors"] == 2 and table["iat_rva"] == "0x2000"
    assert data["import_problem"] is None and data["rebuild_imports"] is True
    assert data["relocations"] == {"present": True, "fatal": False, "mismatched": False, "stripped": False,
                                   "problems": []}
    assert data["inferred_load_base"] is None and data["overlay_size"] == 0
    assert data["tls"] == {"callbacks": 0, "removed": 0}
    assert data["load_config"] == {"present": False, "cookie_reset": False, "cfg_restored": []}


def test_rebuild_with_the_original_file(plugin_registry, tmp_path):
    registry = plugin_registry(PLUGIN)
    dump = write(tmp_path, "dump.bin", build_image(dump=True))
    original = write(tmp_path, "original.exe", build_image(overlay=b"PAYLOAD-DATA"))
    arguments = {"path": dump, "layout": "memory", "analysis": {"modules": MODULES}, "original_path": original}
    data = ok(registry.dispatch("pe-rebuilder.rebuild", arguments))
    assert data["overlay_size"] == 12
    without = ok(registry.dispatch("pe-rebuilder.rebuild", dict(arguments, append_overlay=False)))
    assert without["overlay_size"] == 0 and without["output"]["size"] == data["output"]["size"] - 12


def test_rebuild_refuses_a_bad_original_file_and_entry_point(plugin_registry, tmp_path):
    registry = plugin_registry(PLUGIN)
    dump = write(tmp_path, "dump.bin", build_image(dump=True))
    elf = write(tmp_path, "x.elf", b"\x7fELF" + bytes(60))
    base = {"path": dump, "layout": "memory", "analysis": {"modules": MODULES}}
    result = registry.dispatch("pe-rebuilder.rebuild", dict(base, original_path=elf))
    assert result["error"]["code"] == "unsupported_binary" and "x.elf" in result["error"]["message"]
    # another module's file (here a DLL with another SizeOfImage) must not lend its directories and overlay
    other = write(tmp_path, "other.dll", build_dll())
    result = registry.dispatch("pe-rebuilder.rebuild", dict(base, original_path=other))
    assert result["error"]["code"] == "invalid_input" and "is not the file of this module" in result["error"]["message"]
    result = registry.dispatch("pe-rebuilder.rebuild", dict(base, entry_point="0x150000000"))
    assert result["error"]["code"] == "invalid_input" and "outside the image" in result["error"]["message"]


def test_rebuild_keeping_the_import_directory(plugin_registry, tmp_path):
    path = write(tmp_path, "dump.bin", build_image(dump=True))
    data = ok(call(plugin_registry, "pe-rebuilder.rebuild", path=path, layout="memory",
                   analysis={"modules": MODULES}, rebuild_imports=False, relocations="strip"))
    assert data["rebuild_imports"] is False and data["import_table"] is None
    assert data["lookup_values_restored"] == 3 and data["imports"]["total"] == 0
    assert data["relocations"]["stripped"] is True


def test_rebuild_without_any_import_evidence(plugin_registry, tmp_path):
    path = write(tmp_path, "dump.bin", build_image(dump=True, import_dir=False))
    result = call(plugin_registry, "pe-rebuilder.rebuild", path=path, layout="memory", analysis={"modules": []})
    data = ok(result)
    assert data["import_table"] is None and "no module exports were given" in data["import_problem"]
    assert data_warning(result, "no module exports were given")


def test_rebuild_of_a_file_round_trips(plugin_registry, tmp_path):
    path = write(tmp_path, "image.exe", build_image())
    data = ok(call(plugin_registry, "pe-rebuilder.rebuild", path=path, analysis={"modules": []}))
    assert data["layout"] == "file" and data["imports"]["total"] == 3
    assert data["output"]["entry_point_source"] == "the header's AddressOfEntryPoint"


# ---------------------------------------------------------------------------
# core errors and cancellation through a stand-in core
# ---------------------------------------------------------------------------

class StandIn:
    """The real core package with some attributes replaced."""

    def __init__(self, real, overrides):
        self._real = real
        self.__dict__.update(overrides)

    def __getattr__(self, name):
        return getattr(self._real, name)


def with_stand_in(monkeypatch, **overrides):
    original = plugins.import_core
    real = original(PLUGIN, PKG)

    def fake(plugin_id, pkg, module=""):
        found = original(plugin_id, pkg, module)
        return StandIn(found, overrides) if module == "" else found

    monkeypatch.setattr(plugins, "import_core", fake)
    return real


def test_core_cancellation_becomes_a_timeout(plugin_registry, tmp_path, monkeypatch):
    registry = plugin_registry(PLUGIN)
    path = write(tmp_path, "dump.bin", build_image(dump=True))

    def analyze_iat(*args, is_cancelled, **kwargs):
        while not is_cancelled():
            time.sleep(0.01)
        raise real.Cancelled("stopped")

    real = with_stand_in(monkeypatch, analyze_iat=analyze_iat)
    arguments = {"path": path, "layout": "memory", "analysis": {"modules": MODULES}}
    result = registry.dispatch("pe-rebuilder.resolve_imports", arguments, deadline=time.monotonic() + 0.3)
    assert result["error"]["code"] == "timeout"


def test_an_unrequested_core_cancellation_is_a_defect(plugin_registry, tmp_path, monkeypatch):
    registry = plugin_registry(PLUGIN)
    path = write(tmp_path, "dump.bin", build_image(dump=True))

    def rebuild_pe(*args, **kwargs):
        raise real.Cancelled("nobody asked")

    real = with_stand_in(monkeypatch, rebuild_pe=rebuild_pe)
    result = registry.dispatch("pe-rebuilder.rebuild", {"path": path, "layout": "memory",
                                                        "analysis": {"modules": MODULES}})
    assert result["error"]["code"] == "internal_error"


def test_core_scan_errors_become_input_errors(plugin_registry, tmp_path, monkeypatch):
    registry = plugin_registry(PLUGIN)
    path = write(tmp_path, "dump.bin", build_image(dump=True))

    def analyze_iat(*args, **kwargs):
        raise real.ScanError("more than 262144 slots match known exports; restrict the scanned ranges")

    real = with_stand_in(monkeypatch, analyze_iat=analyze_iat)
    result = registry.dispatch("pe-rebuilder.resolve_imports", {"path": path, "layout": "memory",
                                                                "analysis": {"modules": MODULES}})
    assert result["error"]["code"] == "invalid_input" and "restrict the scanned ranges" in result["error"]["message"]


def test_core_build_errors_become_analysis_errors(plugin_registry, tmp_path, monkeypatch):
    registry = plugin_registry(PLUGIN)
    path = write(tmp_path, "dump.bin", build_image(dump=True))

    def rebuild_pe(*args, **kwargs):
        raise real.BuildError("self-check failed: the rebuilt import directory does not parse back")

    real = with_stand_in(monkeypatch, rebuild_pe=rebuild_pe)
    result = registry.dispatch("pe-rebuilder.rebuild", {"path": path, "layout": "memory",
                                                        "analysis": {"modules": MODULES}})
    assert result["error"]["code"] == "analysis_failed"
    assert result["error"]["message"].startswith("the image cannot be rebuilt: self-check failed")


def test_the_handlers_never_raise(plugin_registry, tmp_path, monkeypatch):
    registry = plugin_registry(PLUGIN)
    path = write(tmp_path, "image.exe", build_image())

    def parse_pe_header(data):
        raise MemoryError("simulated")

    with_stand_in(monkeypatch, parse_pe_header=parse_pe_header)
    for name in NAMES:
        arguments = {"path": path}
        if name in ("pe-rebuilder.resolve_imports", "pe-rebuilder.rebuild"):
            arguments["analysis"] = {"modules": []}
        result = registry.dispatch(name, arguments)
        assert result["ok"] is False and result["error"]["code"] == "internal_error", name


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

def _all_items(registry, tool, arguments, key):
    items, offset = [], 0
    while offset is not None:
        page = ok(registry.dispatch(tool, dict(arguments, offset=offset, limit=1000)))[key]
        items += page["items"]
        offset = page["next_offset"]
    return items


def _directory_offset(data: bytes, index: int) -> int:
    """File offset of data directory ``index`` of a PE32+ file."""
    return struct.unpack_from("<I", data, 0x3C)[0] + 24 + 112 + 8 * index


@requires_real_binaries
def test_real_dump_of_notepad_is_resolved_again(plugin_registry, tmp_path):
    """A dump of notepad.exe as a packer leaves it: every IAT slot of a DLL found in System32 holds the address of
    its export at a made-up load base, and the import directory is wiped.  The exports are supplied the way the
    tool descriptions say (pe-rebuilder.list_exports rebased per module); every slot must be named again with the
    imported function or, when several exports share its address, an alias of it, and the rebuild must import it."""
    path = next((item for item in system_binaries() if os.path.basename(item).lower() == "notepad.exe"), None)
    if path is None or sys.platform != "win32":
        pytest.skip("notepad.exe is not available")
    system32 = os.path.dirname(path)
    registry = plugin_registry(PLUGIN, allowed_roots=(system32, str(tmp_path)))
    with open(path, "rb") as handle:
        original = handle.read()
    core = plugins.import_core(PLUGIN, PKG)
    image = bytearray(core.map_pe(original, core.parse_pe_header(original)))
    modules, truth, base = {}, {}, 0x7FF900000000
    for slot in _all_items(registry, "pe-rebuilder.list_imports", {"path": path}, "slots"):
        dll = slot["module"]
        if slot["kind"] != "import" or not os.path.isfile(os.path.join(system32, dll)):
            continue  # API set contracts have no file to read exports from
        if dll.lower() not in modules:
            exports = _all_items(registry, "pe-rebuilder.list_exports",
                                 {"path": os.path.join(system32, dll), "image_base": hex(base)}, "exports")
            modules[dll.lower()] = {"name": dll, "base": hex(base), "items": exports}
            base += 0x10000000
        for item in modules[dll.lower()]["items"]:
            labels = {item["name"], *item["other_names"]} | ({f"#{item['ordinal']}"} if item["ordinal"] else set())
            if slot["name"] in labels and item["address"] is not None:
                struct.pack_into("<Q", image, int(slot["slot_rva"], 16), int(item["address"], 16))
                truth[slot["slot_rva"]] = (dll.lower(), labels)
                break
    assert len(truth) > 20
    struct.pack_into("<II", image, _directory_offset(original, 1), 0, 0)  # the import directory is gone
    dump = write(tmp_path, "notepad.dmp", bytes(image))
    supplied = [
        {"name": entry["name"], "base": entry["base"],
         "exports": [{"address": item["address"], "name": label}
                     for item in entry["items"] if item["address"] is not None
                     for label in [item["name"], *item["other_names"]]
                     + ([f"#{item['ordinal']}"] if item["ordinal"] is not None else [])]}
        for entry in modules.values()
    ]
    arguments = {"path": dump, "layout": "memory", "analysis": {"modules": supplied}}
    found = {item["slot_rva"]: item for item in _all_items(registry, "pe-rebuilder.resolve_imports", arguments,
                                                            "imports")}
    for rva, (dll, labels) in truth.items():
        assert found[rva]["module"].lower() == dll and found[rva]["name"] in labels, (rva, found.get(rva))
        assert found[rva]["source"] == "scan"
    rebuilt = registry.dispatch("pe-rebuilder.rebuild", dict(arguments, original_path=path))
    data = ok(rebuilt)
    assert data["output"]["format"] == "pe" and data["import_problem"] is None
    assert data["import_table"]["descriptors"] >= len(modules)  # one per contiguous block of a module's slots
    rebuilt_slots = {item["slot_rva"]: item for item in _all_items(registry, "pe-rebuilder.rebuild",
                                                                    dict(arguments, original_path=path), "imports")}
    assert {item["module"].lower() for item in rebuilt_slots.values()} == set(modules)
    assert all(rebuilt_slots[rva]["name"] in labels for rva, (_dll, labels) in truth.items())


@requires_real_binaries
def test_real_system_binaries(plugin_registry):
    binaries = system_binaries()
    if not binaries:
        pytest.skip("no system binaries found on this machine")
    for path in binaries:
        registry = plugin_registry(PLUGIN, allowed_roots=(os.path.dirname(path),))
        headers = registry.dispatch("pe-rebuilder.parse_headers", {"path": path})
        if sys.platform != "win32":
            assert headers["error"]["code"] == "unsupported_binary", path
            continue
        data = ok(headers)
        assert data["pe"]["machine"] in ("x86-64", "ARM64", "x86") and data["sections"]
        assert data["checksum"]["matches"] is True and data["repairs"] == []
        fixups = ok(registry.dispatch("pe-rebuilder.parse_fixups", {"path": path}))
        # a clean file on disk is not a dump: no run-time state to repair
        assert fixups["relocations"]["fatal"] is False and fixups["relocations"]["mismatched"] is False
        assert fixups["load_config"]["cookie_changed"] is False and fixups["load_config"]["runtime_cfg_slots"] == []
        assert fixups["load_base_matches"] in (True, None)
        if os.path.basename(path).lower() == "notepad.exe":
            imports = ok(registry.dispatch("pe-rebuilder.list_imports", {"path": path}))
            assert imports["import_directory"]["functions"] > 50 and imports["problems"] == []
            rebuilt = ok(registry.dispatch("pe-rebuilder.rebuild", {"path": path, "analysis": {"modules": []}}))
            assert rebuilt["output"]["format"] == "pe" and rebuilt["import_problem"] is None
            assert rebuilt["imports"]["total"] == imports["import_directory"]["functions"]
        if os.path.basename(path).lower() == "kernel32.dll":
            exports = ok(registry.dispatch("pe-rebuilder.list_exports", {"path": path, "image_base": "0x7ff800000000"}))
            assert exports["counts"]["functions"] > 500 and exports["counts"]["forwarders"] > 0
            with open(path, "rb") as handle:
                assert hashlib.sha256(handle.read()).hexdigest() == data["file"]["sha256"]
