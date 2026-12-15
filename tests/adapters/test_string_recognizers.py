"""string-recognizers adapter tests (need a string-recognizers checkout: see the plugin_registry fixture).

Every fixture is synthetic and built here: a small PE32+ image whose ``.rdata`` holds a Delphi
UnicodeString and AnsiString literal, a ``UNICODE_STRING`` pointing at UTF-16 text (by virtual address,
so it resolves only when the image is mapped like a loader maps it), a BSTR, a pointer and an
xor-encoded string, and whose ``.rsrc`` holds an ``RT_STRING`` table and a version resource.  Tests
that read real system binaries are gated behind BN_ORCH_REAL_BINARIES and carry no coverage.
"""

from __future__ import annotations

import os
import struct
import time
import types

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import string_recognizers as adapter
from bn_orchestrator.adapters.base import StrictValidator, ToolSpec
from bn_orchestrator.manifest import load_fragments
from realbin import requires_real_binaries, system_binaries

PLUGIN = "string-recognizers"
BASE = 0x140000000
RDATA = BASE + 0x2000
RSRC_RVA = 0x3000
TOOL_NAMES = {
    "string-recognizers.scan",
    "string-recognizers.identify_string",
    "string-recognizers.resolve_pointers",
    "string-recognizers.list_string_tables",
    "string-recognizers.decode_range",
    "string-recognizers.decode_bytes",
    "string-recognizers.find_stack_strings",
}
SECRET = b"this is a secret message for the decoder test\x00"
XOR_KEY = 0x5A


# ---------------------------------------------------------------------------
# fixture builders
# ---------------------------------------------------------------------------

def delphi_unicode(text: str) -> bytes:
    """A Delphi 2009+ UnicodeString literal: codePage 1200, elemSize 2, refCnt -1, length, chars, #0."""
    return struct.pack("<HHiI", 1200, 2, -1, len(text)) + text.encode("utf-16-le") + b"\x00\x00"


def delphi_ansi(text: str, codepage: int = 1252) -> bytes:
    return struct.pack("<HHiI", codepage, 1, -1, len(text)) + text.encode("cp1252") + b"\x00"


def bstr(text: str) -> bytes:
    raw = text.encode("utf-16-le")
    return struct.pack("<I", len(raw)) + raw + b"\x00\x00"


def place(buffer: bytearray, offset: int, data: bytes) -> None:
    buffer[offset:offset + len(data)] = data


def build_rdata() -> bytes:
    rdata = bytearray(0x400)
    place(rdata, 0x00, delphi_unicode("Hello Delphi"))  # characters at RDATA + 0x0c
    text = "Kernel Object".encode("utf-16-le")
    place(rdata, 0x40, struct.pack("<HHIQ", len(text), len(text) + 2, 0, RDATA + 0x80))  # UNICODE_STRING
    place(rdata, 0x80, text + b"\x00\x00")
    place(rdata, 0x100, bstr("BSTR value"))
    place(rdata, 0x140, delphi_ansi("AnsiText"))  # characters at RDATA + 0x14c
    place(rdata, 0x180, struct.pack("<Q", RDATA + 0x0C))  # a pointer to the UnicodeString characters
    place(rdata, 0x200, bytes(b ^ XOR_KEY for b in SECRET))
    return bytes(rdata)


def resource_tree(rva: int, resources) -> bytes:
    """A resource section: one type / name / language path per ``(type, name, lang, data)``."""
    count = len(resources)
    root = bytearray(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, count))
    name_dirs = 16 + 8 * count
    lang_dirs = name_dirs + 24 * count
    entries = lang_dirs + 24 * count
    payload = entries + 16 * count
    tail = bytearray()
    for index, (rtype, _name, _lang, _data) in enumerate(resources):
        root += struct.pack("<II", rtype, 0x80000000 | (name_dirs + 24 * index))
    names = bytearray()
    langs = bytearray()
    datas = bytearray()
    for index, (_rtype, name, lang, data) in enumerate(resources):
        names += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", name, 0x80000000 | (lang_dirs + 24 * index))
        langs += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, 1) + struct.pack("<II", lang, entries + 16 * index)
        offset = payload + len(tail)
        datas += struct.pack("<IIII", rva + offset, len(data), 0, 0)
        tail += data + bytes(-len(data) % 4)
    return bytes(root + names + langs + datas + tail)


def string_table(strings) -> bytes:
    out = b""
    for index in range(16):
        text = strings.get(index, "")
        out += struct.pack("<H", len(text)) + text.encode("utf-16-le")
    return out


def version_resource(langid: int, codepage: int) -> bytes:
    key = "Translation\x00".encode("utf-16-le")
    head = struct.pack("<HHH", 36, 4, 0) + key
    return head + bytes(-len(head) % 4) + struct.pack("<HH", langid, codepage)


def build_rsrc(lang: int = 0x411, version: bool = True) -> bytes:
    resources = [(6, 1, lang, string_table({1: "Open File", 2: "Save As"}))]
    if version:
        resources.append((16, 1, lang, version_resource(lang, 932)))
    tree = resource_tree(RSRC_RVA, resources)
    return tree + bytes(-len(tree) % 0x200)


def section(name, va, vsize, raw_ptr, raw_size, flags, content=b""):
    return {"name": name, "va": va, "vsize": vsize, "raw_ptr": raw_ptr, "raw_size": raw_size, "flags": flags,
            "content": content}


def default_sections():
    rsrc = build_rsrc()
    return [
        section(b".text", 0x1000, 0x10, 0x200, 0x200, 0x60000020, b"\x31\xc0\xc3"),
        section(b".rdata", 0x2000, 0x400, 0x400, 0x400, 0x40000040, build_rdata()),
        section(b".rsrc", RSRC_RVA, len(rsrc), 0x800, len(rsrc), 0x40000040, rsrc),
        section(b".bss", 0x4000, 0x1000, 0, 0, 0xC0000080),
    ]


def build_pe(sections=None, *, magic=0x20B, image_base=BASE, size_of_headers=0x200, file_alignment=0x200,
             number_of_sections=None, resource_dir=None) -> bytes:
    """A PE32+ (or PE32 with magic 0x10b) image with the given sections."""
    sections = default_sections() if sections is None else sections
    if resource_dir is None:
        rsrc = [item for item in sections if item["name"] == b".rsrc"]
        resource_dir = (rsrc[0]["va"], rsrc[0]["vsize"]) if rsrc else (0, 0)
    pe32 = magic == 0x10B
    optional_size = 0xE0 if pe32 else 0xF0
    count = len(sections) if number_of_sections is None else number_of_sections
    coff = struct.pack("<HHIIIHH", 0x14C if pe32 else 0x8664, count, 0, 0, 0, optional_size, 0x0022)
    directories = bytearray(16 * 8)
    struct.pack_into("<II", directories, 2 * 8, *resource_dir)
    if pe32:
        optional = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", magic, 14, 0, 0x200, 0, 0, 0x1000, 0x1000, 0x2000,
                               image_base, 0x1000, file_alignment, 6, 0, 0, 0, 6, 0, 0, 0x5000, size_of_headers, 0,
                               3, 0x8140, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    else:
        optional = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", magic, 14, 0, 0x200, 0, 0, 0x1000, 0x1000,
                               image_base, 0x1000, file_alignment, 6, 0, 0, 0, 6, 0, 0, 0x5000, size_of_headers, 0,
                               3, 0x8160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    optional += bytes(directories)
    assert len(optional) == optional_size
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    table = b"".join(struct.pack("<8sIIIIIIHHI", item["name"], item["vsize"], item["va"], item["raw_size"],
                                 item["raw_ptr"], 0, 0, 0, 0, item["flags"]) for item in sections)
    image = bytearray(bytes(dos) + b"PE\0\0" + coff + optional + table)
    end = max([0x200] + [item["raw_ptr"] + item["raw_size"] for item in sections if item["raw_size"]])
    image += bytes(max(0, end - len(image)))
    for item in sections:
        place(image, item["raw_ptr"], item["content"])
    return bytes(image)


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


@pytest.fixture
def sr(plugin_registry):
    registry = plugin_registry(PLUGIN)

    def call(tool: str, **arguments):
        return registry.dispatch(f"string-recognizers.{tool}", arguments)

    call.registry = registry
    return call


@pytest.fixture
def pe_path(tmp_path):
    return write(tmp_path, "sample.exe", build_pe())


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def error_code(result):
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


def by_kind(data, kind):
    return [item for item in data["strings"]["items"] if item["kind"] == kind]


# ---------------------------------------------------------------------------
# tool specifications and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid_and_match_the_manifest():
    assert {spec.name for spec in adapter.TOOLS} == TOOL_NAMES
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == PLUGIN
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) <= set(spec.data_schema["properties"])
        assert spec.input_schema["additionalProperties"] is False
        assert len(spec.description) < 600 and len(spec.name) <= 40
    fragment = next(item for item in load_fragments() if item["plugin_id"] == PLUGIN)
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    requirements = {spec.name: spec.requirement for spec in adapter.TOOLS}
    assert requirements["string-recognizers.find_stack_strings"] == "bn_analysis"
    assert requirements["string-recognizers.decode_bytes"] == "none"
    assert {name for name, requirement in requirements.items() if requirement == "raw_bytes"} == TOOL_NAMES - {
        "string-recognizers.find_stack_strings", "string-recognizers.decode_bytes"}


def test_manifest_is_lf_utf8():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "string-recognizers.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw and raw.endswith(b"\n")
    raw.decode("utf-8")


def test_missing_plugin_still_lists_the_tools(registry, tiny_pe):
    for name in TOOL_NAMES:
        assert registry.get(name) is not None
    calls = {
        "string-recognizers.scan": {"path": tiny_pe},
        "string-recognizers.identify_string": {"path": tiny_pe, "address": "0x140001000"},
        "string-recognizers.resolve_pointers": {"path": tiny_pe, "addresses": ["0x140001000"]},
        "string-recognizers.list_string_tables": {"path": tiny_pe},
        "string-recognizers.decode_range": {"path": tiny_pe, "address": "0x140001000", "length": 3},
        "string-recognizers.decode_bytes": {"data_hex": "4142"},
        "string-recognizers.find_stack_strings": {"analysis": {"functions": [{"address": 1, "writes": []}]}},
    }
    for name, arguments in calls.items():
        assert error_code(registry.dispatch(name, arguments)) == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------

def test_scan_maps_the_pe_like_a_loader(sr, pe_path):
    result = sr("scan", path=pe_path)
    data = ok(result)
    assert data["format"] == "pe" and data["mapping"] == {"mode": "image", "base": "0x140000000", "end": "0x140005000"}
    names = [segment["name"] for segment in data["segments"]]
    assert names == ["headers", ".text", ".rdata", ".rsrc", ".bss"]
    rdata = data["segments"][2]
    assert rdata["start"] == "0x140002000" and rdata["file_offset"] == 0x400 and rdata["scanned"] is True
    assert data["segments"][4]["file_offset"] is None and data["segments"][4]["file_size"] == 0
    settings = data["settings"]
    assert settings["pointer_size"] == 8 and settings["byteorder"] == "little"
    assert settings["ansi_codepage"] == 932 and settings["ansi_codepage_source"] == "pe_resources"
    assert settings["kinds"] == adapter.DEFAULT_KINDS and settings["std_compiler"] is None
    assert settings["free_pascal"] is False and settings["free_pascal_source"] == "not_detected"
    unicode = by_kind(data, "delphi_unicode")
    assert [(item["address"], item["value"], item["file_offset"]) for item in unicode] == [
        ("0x14000200c", "Hello Delphi", 0x40C)]
    assert unicode[0]["start"] == "0x140002000" and unicode[0]["details"]["refcount"] == -1
    assert [item["value"] for item in by_kind(data, "delphi_ansi")] == ["AnsiText"]
    counted = by_kind(data, "unicode_string")
    assert [(item["address"], item["value"]) for item in counted] == [("0x140002040", "Kernel Object")]
    assert counted[0]["details"]["buffer"] == "0x140002080" and counted[0]["data_start"] == "0x140002080"
    tables = {item["value"]: item for item in by_kind(data, "u16_prefixed")}
    assert set(tables) == {"Open File", "Save As"}
    assert tables["Open File"]["details"]["string_id"] == 1 and tables["Open File"]["details"]["langid"] == 0x411
    assert data["kind_counts"] == {"delphi_ansi": 1, "delphi_unicode": 1, "u16_prefixed": 2, "unicode_string": 1}
    assert data["complete"] is True and data["strings"]["total"] == 5 and data["scanned_bytes"] > 0
    assert not by_kind(data, "bstr")  # BSTR is opt-in, as in the plugin
    assert result["meta"]["truncated"] is False and result["meta"]["bytes_read"] == len(build_pe())


def test_scan_pages_the_strings(sr, pe_path):
    result = sr("scan", path=pe_path, limit=2, offset=1)
    page = ok(result)["strings"]
    assert page["returned"] == 2 and page["offset"] == 1 and page["next_offset"] == 3 and page["total"] == 5
    assert result["meta"]["truncated"] is True


def test_scan_opt_in_kinds_and_options(sr, pe_path):
    data = ok(sr("scan", path=pe_path, kinds=["bstr", "std_strings", "short_strings", "prefixed_chains",
                                              "delphi_heap"], std_compiler="libc++", std_char_type="all",
                 ansi_codepage=1251, fpc="on", pointer_size=4, include_code=False, relaxed_counted=True,
                 min_length=3, max_string_bytes=4096, min_printable_ratio=0.8))
    assert [item["value"] for item in by_kind(data, "bstr")] == ["BSTR value"]
    settings = data["settings"]
    assert settings["std_compiler"] == "libc++" and settings["std_char_sizes"] == [1, 2, 4]
    assert settings["ansi_codepage"] == 1251 and settings["ansi_encoding"] == "cp1251"
    assert settings["ansi_codepage_source"] == "argument"
    assert settings["free_pascal"] is True and settings["free_pascal_source"] == "argument"
    assert settings["pointer_size"] == 4 and settings["include_code"] is False and settings["relaxed_counted"]
    assert settings["min_length"] == 3 and settings["max_string_bytes"] == 4096
    assert [segment["scanned"] for segment in data["segments"]] == [True, False, True, True, True]
    assert "string_tables" not in settings["kinds"]


def test_scan_string_tables_only_does_not_sweep(sr, pe_path):
    data = ok(sr("scan", path=pe_path, kinds=["string_tables"]))
    assert data["scanned_bytes"] == 0 and data["kind_counts"] == {"u16_prefixed": 2}
    assert not any(segment["scanned"] for segment in data["segments"])


def test_scan_with_file_mapping_is_honest_about_pointers(sr, pe_path):
    result = sr("scan", path=pe_path, mapping="file")
    data = ok(result)
    assert data["mapping"] == {"mode": "file", "base": "0x0", "end": hex(len(build_pe()))}
    assert data["settings"]["ansi_codepage"] == 1252 and data["settings"]["ansi_codepage_source"] == "default_windows"
    assert [item["address"] for item in by_kind(data, "delphi_unicode")] == ["0x40c"]  # a file offset
    assert not by_kind(data, "unicode_string")  # its Buffer is a virtual address, not a file offset
    assert not by_kind(data, "u16_prefixed")
    warnings = " ".join(result["warnings"])
    assert "string_tables needs a PE image" in warnings and "pointers inside structures" in warnings


def test_scan_raw_dump_at_a_base(sr, tmp_path):
    blob = bytes(16) + delphi_unicode("Dumped text") + bytes(16) + b"FPC 3.2.2 " + bytes(8)
    path = write(tmp_path, "dump.bin", blob)
    data = ok(sr("scan", path=path, base="0x400000", kinds=["delphi"]))
    assert data["format"] == "raw" and data["mapping"]["base"] == "0x400000"
    item = by_kind(data, "delphi_unicode")[0]
    assert item["address"] == hex(0x400000 + 16 + 12) and item["file_offset"] == 28
    assert data["settings"]["free_pascal"] is True and data["settings"]["free_pascal_source"] == "detected"
    assert data["settings"]["ansi_codepage"] == 65001 and data["settings"]["ansi_codepage_source"] == "default_non_windows"


def test_scan_elf_uses_the_header_facts(sr, tmp_path):
    from fixtures.builders import build_elf_header

    blob = build_elf_header(bits=32, little=False, machine=20) + bytes(12) + b"FPC  FPC x" + bytes(4)
    data = ok(sr("scan", path=write(tmp_path, "a.elf", blob), kinds=["std_strings"]))
    settings = data["settings"]
    assert data["format"] == "elf" and settings["pointer_size"] == 4 and settings["byteorder"] == "big"
    assert settings["std_compiler"] == "libstdc++" and settings["std_char_sizes"] == [1, 4]
    assert settings["free_pascal"] is False


def test_scan_empty_file_is_unsupported(sr, tmp_path):
    result = sr("scan", path=write(tmp_path, "empty.bin", b""))
    assert error_code(result) == "unsupported_binary"


def test_scan_garbage_finds_nothing_and_says_why(sr, tmp_path):
    blob = bytes((index * 37 + 11) % 256 for index in range(4096))
    result = sr("scan", path=write(tmp_path, "noise.bin", blob))
    data = ok(result)
    assert data["strings"]["total"] == 0 and data["format"] == "raw"
    assert any("no string was recognized" in item for item in result["warnings"])


def test_image_mapping_needs_a_pe(sr, tmp_path):
    path = write(tmp_path, "noise.bin", b"\x01\x02\x03\x04" * 64)
    assert error_code(sr("scan", path=path, mapping="image")) == "unsupported_binary"
    assert error_code(sr("list_string_tables", path=path)) == "unsupported_binary"


def test_truncated_headers_are_analysis_failed(sr, tmp_path):
    path = write(tmp_path, "cut.exe", build_pe()[:0x60])
    result = sr("scan", path=path)
    assert error_code(result) == "analysis_failed" and "truncated" in result["error"]["message"]


def test_bad_optional_magic_is_analysis_failed(sr, tmp_path):
    result = sr("scan", path=write(tmp_path, "magic.exe", build_pe(magic=0x30B)))
    assert error_code(result) == "analysis_failed" and "0x30b" in result["error"]["message"]


def test_missing_pe_signature_under_explicit_image_mapping(sr, tmp_path):
    data = bytearray(build_pe())
    data[0x40:0x44] = b"XX\0\0"  # the sniff now says "mz"
    path = write(tmp_path, "nosig.exe", bytes(data))
    assert error_code(sr("scan", path=path, mapping="image")) == "unsupported_binary"
    assert ok(sr("scan", path=path))["mapping"]["mode"] == "file"


def test_huge_image_base_is_analysis_failed(sr, tmp_path):
    result = sr("scan", path=write(tmp_path, "high.exe", build_pe(image_base=0xFFFFFFFFFFFF0000)))
    assert error_code(result) == "analysis_failed" and "ImageBase" in result["error"]["message"]


def test_truncated_sections_are_mapped_as_far_as_they_go(sr, tmp_path):
    result = sr("scan", path=write(tmp_path, "short.exe", build_pe()[:0x500]))
    data = ok(result)
    warnings = " ".join(result["warnings"])
    assert "section .rdata is cut short" in warnings and "section .rsrc is cut short" in warnings
    rdata = next(item for item in data["segments"] if item["name"] == ".rdata")
    assert rdata["file_size"] == 0x100
    assert [item["value"] for item in by_kind(data, "delphi_unicode")] == ["Hello Delphi"]


def test_truncated_section_table(sr, tmp_path):
    data = build_pe(number_of_sections=40)
    result = sr("scan", path=write(tmp_path, "table.exe", data[:0x1F0]))
    assert ok(result)["format"] == "pe"
    assert any("section table is truncated" in item for item in result["warnings"])


def test_too_many_sections_are_capped(sr, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_PE_SECTIONS", 2)
    result = sr("scan", path=write(tmp_path, "many.exe", build_pe()))
    names = [segment["name"] for segment in ok(result)["segments"]]
    assert names == ["headers", ".text", ".rdata"]
    assert any("only the first 2 are mapped" in item for item in result["warnings"])


def test_pe32_overlaps_and_odd_sections(sr, tmp_path):
    rdata = build_rdata()
    sections = [
        section(b".text", 0x1000, 0x1000, 0x200, 0x200, 0x60000020, b"\xc3"),
        section(b".inner", 0x1800, 0x100, 0x400, 0x100, 0x40000040),  # inside .text
        section(b".over", 0x1F00, 0x1500, 0x500, 0x200, 0x40000040),  # overlaps the end of .text
        section(b".empty", 0x4000, 0, 0x700, 0, 0x40000040),  # no size at all: not mapped
        section(b"", 0x5000, 0x400, 0x1010, 0x400, 0x40000040, rdata),  # no name; raw pointer not 512-aligned
    ]
    path = write(tmp_path, "odd.exe", build_pe(sections, magic=0x10B, image_base=0x400000, size_of_headers=0x1200,
                                               file_alignment=0x80))
    result = sr("scan", path=path, kinds=["delphi"])
    data = ok(result)
    assert data["settings"]["pointer_size"] == 4 and data["mapping"]["base"] == "0x400000"
    segments = {item["name"]: item for item in data["segments"]}
    assert set(segments) == {"headers", ".text", ".over", "#4"}
    assert segments["headers"]["end"] == "0x401000"  # SizeOfHeaders reached into .text
    assert segments[".over"]["start"] == "0x402000" and segments[".over"]["file_offset"] == 0x600
    assert segments["#4"]["file_offset"] == 0x1010  # FileAlignment < 0x200: not rounded down
    assert segments["headers"]["file_size"] == 0x1000
    warnings = " ".join(result["warnings"])
    assert "section .inner lies inside" in warnings and "section .over overlaps" in warnings


def test_no_sections_maps_only_the_headers(sr, tmp_path):
    result = sr("scan", path=write(tmp_path, "bare.exe", build_pe([], resource_dir=(0, 0))))
    data = ok(result)
    assert [item["name"] for item in data["segments"]] == ["headers"]
    assert data["settings"]["ansi_codepage_source"] == "default_windows"
    assert any("no mappable sections" in item for item in result["warnings"])


def test_scan_base_is_ignored_for_images_and_checked_for_files(sr, pe_path):
    result = sr("scan", path=pe_path, base="0x1000")
    assert ok(result)["mapping"]["base"] == "0x140000000"
    assert any("base applies only to mapping 'file'" in item for item in result["warnings"])
    assert error_code(sr("scan", path=pe_path, mapping="file", base="0xffffffffffffffff")) == "invalid_input"


def test_scan_rejects_bad_code_pages(sr, pe_path):
    for codepage in (1200, 12345):
        result = sr("scan", path=pe_path, ansi_codepage=codepage)
        assert error_code(result) == "invalid_input" and "single-byte code page" in result["error"]["message"]


def test_scan_rejects_schema_violations(sr, pe_path):
    assert error_code(sr("scan", path=pe_path, kinds=[])) == "invalid_input"
    assert error_code(sr("scan", path=pe_path, kinds=["plain"])) == "invalid_input"
    assert error_code(sr("scan", path=pe_path, max_string_bytes=adapter.MAX_STRING_BYTES + 1)) == "invalid_input"


def test_scan_reports_a_capped_result_list(sr, pe_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_RESULTS", 2)
    result = sr("scan", path=pe_path)
    data = ok(result)
    assert data["complete"] is False and data["strings"]["total"] == 2
    assert result["meta"]["truncated"] is True
    assert any("more than 2 strings" in item for item in result["warnings"])


def test_scan_reports_a_core_cap_in_one_window(sr, pe_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_RESULTS", 1)
    data = ok(sr("scan", path=pe_path, kinds=["delphi", "windows_structs"]))
    assert data["complete"] is False and data["strings"]["total"] == 1


def test_scan_walks_large_segments_window_by_window(sr, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "CHUNK_BYTES", 0x40)
    data = ok(sr("scan", path=write(tmp_path, "sample.exe", build_pe())))
    assert data["strings"]["total"] == 5  # results are neither lost nor duplicated at window edges


class StandIn:
    """A core module with some attributes replaced (to reach defensive branches deterministically)."""

    def __init__(self, real, **replaced):
        self._real = real
        self.__dict__.update(replaced)

    def __getattr__(self, name):
        return getattr(self._real, name)


def with_stand_in(monkeypatch, module_name, **replaced):
    real_import = plugins.import_core

    def fake(plugin_id, pkg, module=""):
        real = real_import(plugin_id, pkg, module)
        return StandIn(real, **replaced) if module == module_name else real

    monkeypatch.setattr(plugins, "import_core", fake)
    return real_import(PLUGIN, "string_recognizers", module_name)


def test_scan_stops_early_once_the_result_cap_is_far_exceeded(sr, tmp_path, monkeypatch):
    # Like the plugin's scan_view, the sweep stops once it holds more than twice max_results results instead
    # of collecting every window of the file (memory would grow with the file size, not with the cap).
    monkeypatch.setattr(adapter, "MAX_RESULTS", 20)
    monkeypatch.setattr(adapter, "CHUNK_BYTES", 0x40)
    calls = []

    def scan(data, **kwargs):
        calls.append(kwargs["base"])
        return real.scan(data, **kwargs)

    real = with_stand_in(monkeypatch, "scanner", scan=scan)
    blob = b"\x04abcd" * 0x400
    result = sr("scan", path=write(tmp_path, "short.bin", blob), kinds=["short_strings"], limit=1)
    data = ok(result)
    windows = -(-len(blob) // 0x40)
    assert 0 < len(calls) <= 5 < windows
    assert data["scanned_bytes"] < len(blob) and data["complete"] is False
    assert data["strings"]["total"] == 20 and result["meta"]["truncated"] is True
    assert any("more than 20 strings" in item for item in result["warnings"])


def test_scan_reports_a_pointer_budget_honestly(sr, pe_path, monkeypatch):
    # A window that reached its budget for reads behind pointers is truncated (results may be missing) but did
    # not drop results: the envelope must not claim the result cap was exceeded.
    def scan(data, **kwargs):
        outcome = real.scan(data, **kwargs)
        return real.ScanOutcome(outcome.results, True, False, False, True)

    real = with_stand_in(monkeypatch, "scanner", scan=scan)
    result = sr("scan", path=pe_path, kinds=["delphi", "windows_structs"])
    data = ok(result)
    assert data["complete"] is False and result["meta"]["truncated"] is True
    assert data["strings"]["total"] > 0
    assert not any("strings were found; later strings were dropped" in item for item in result["warnings"])
    assert any("budget for reads behind pointers" in item for item in result["warnings"])


def test_core_cancellation_becomes_a_timeout(sr, pe_path, monkeypatch):
    def scan(data, *, should_cancel, **kwargs):
        while not should_cancel():
            time.sleep(0.01)
        return real.ScanOutcome((), False, True)

    real = with_stand_in(monkeypatch, "scanner", scan=scan)
    arguments = {"path": pe_path}
    result = sr.registry.dispatch("string-recognizers.scan", arguments, deadline=time.monotonic() + 0.3)
    assert error_code(result) == "timeout"


# ---------------------------------------------------------------------------
# identify_string / resolve_pointers
# ---------------------------------------------------------------------------

def test_identify_string_at_the_characters(sr, pe_path):
    data = ok(sr("identify_string", path=pe_path, address="0x14000200c"))
    assert data["address"] == "0x14000200c" and data["file_offset"] == 0x40C
    first = data["interpretations"][0]
    assert (first["kind"], first["value"], first["rank"], first["via_pointer"]) == (
        "delphi_unicode", "Hello Delphi", 1, False)
    assert data["mapping"]["mode"] == "image" and data["pointer_size"] == 8 and data["ansi_encoding"] == "cp932"


def test_identify_string_by_file_offset(sr, pe_path):
    data = ok(sr("identify_string", path=pe_path, file_offset=0x440))
    assert data["address"] == "0x140002040"
    assert ("unicode_string", "Kernel Object") in {(item["kind"], item["value"]) for item in data["interpretations"]}


def test_identify_string_follows_a_stored_pointer(sr, pe_path):
    data = ok(sr("identify_string", path=pe_path, address=RDATA + 0x180))
    assert data["pointer_target"] == "0x14000200c"
    pointed = [item for item in data["interpretations"] if item["via_pointer"]]
    assert [(item["kind"], item["value"]) for item in pointed] == [("delphi_unicode", "Hello Delphi")]
    plain = ok(sr("identify_string", path=pe_path, address=RDATA + 0x180, follow_pointer=False))
    assert plain["pointer_target"] is None and not any(item["via_pointer"] for item in plain["interpretations"])


def test_identify_string_without_a_match(sr, pe_path):
    result = sr("identify_string", path=pe_path, address=BASE + 0x4800)  # zero-filled .bss
    data = ok(result)
    assert data["interpretations"] == [] and data["file_offset"] is None
    assert any("no string layout matches" in item for item in result["warnings"])


def test_identify_string_at_the_start_of_a_raw_file(sr, tmp_path):
    path = write(tmp_path, "start.bin", bstr("Start text") + bytes(32))
    data = ok(sr("identify_string", path=path, file_offset=0))
    assert data["address"] == "0x0" and data["mapping"]["mode"] == "file"
    assert ("bstr", "Start text") in {(item["kind"], item["value"]) for item in data["interpretations"]}


def test_identify_string_address_errors(sr, pe_path):
    cases = [
        ({}, "exactly one of address and file_offset"),
        ({"address": "0x14000200c", "file_offset": 0x40C}, "exactly one of address and file_offset"),
        ({"address": "0x10"}, "is not mapped"),
        ({"file_offset": 0x100000}, "is not part of the mapped file"),
    ]
    for arguments, fragment in cases:
        result = sr("identify_string", path=pe_path, **arguments)
        assert error_code(result) == "invalid_input" and fragment in result["error"]["message"], arguments


def test_resolve_pointers(sr, pe_path):
    result = sr("resolve_pointers", path=pe_path,
                addresses=["0x14000200c", RDATA + 0x40, hex(RDATA + 0x104), "0x10", str(BASE + 0x4800)])
    data = ok(result)
    pointers = data["pointers"]
    assert [item["found_by"] for item in pointers] == ["pointer", "pointer", "pointer", None, None]
    assert pointers[0]["strings"][0]["value"] == "Hello Delphi" and pointers[0]["file_offset"] == 0x40C
    assert pointers[1]["strings"][0]["kind"] == "unicode_string"
    assert pointers[2]["strings"][0]["kind"] == "bstr"
    assert pointers[3]["mapped"] is False and pointers[3]["file_offset"] is None
    assert pointers[4]["mapped"] is True and pointers[4]["strings"] == []
    assert data["resolved"] == 3
    assert any("1 of the addresses are outside" in item for item in result["warnings"])


def test_resolve_pointers_falls_back_to_layouts(sr, pe_path):
    address = hex(RDATA + 0x140)  # the AnsiString header, not its characters
    data = ok(sr("resolve_pointers", path=pe_path, addresses=[address], short_strings=False))
    assert data["pointers"][0]["found_by"] == "layout"
    assert "AnsiText" in {item["value"] for item in data["pointers"][0]["strings"]}
    bare = ok(sr("resolve_pointers", path=pe_path, addresses=[address], short_strings=False,
                 fallback_layouts=False))
    assert bare["pointers"][0]["found_by"] is None and bare["resolved"] == 0


# ---------------------------------------------------------------------------
# list_string_tables
# ---------------------------------------------------------------------------

def test_list_string_tables(sr, pe_path):
    result = sr("list_string_tables", path=pe_path)
    data = ok(result)
    assert data["image_base"] == "0x140000000" and data["resources"] == 2 and data["string_table_blocks"] == 1
    assert data["version_translations"] == [{"langid": 0x411, "codepage": 932, "encoding": "cp932"}]
    assert data["ansi_codepage"] == 932 and data["ansi_encoding"] == "cp932"
    items = data["strings"]["items"]
    assert [(item["string_id"], item["langid"], item["value"], item["length"]) for item in items] == [
        (1, 0x411, "Open File", 9), (2, 0x411, "Save As", 7)]
    table = 16 + 72 * 2  # the RT_STRING data follows the directories and data entries of two resources
    assert items[0]["address"] == hex(BASE + RSRC_RVA + table + 2) and items[0]["file_offset"] == 0x800 + table + 2
    assert result["warnings"] == []


def test_list_string_tables_filters_and_pages(sr, pe_path):
    data = ok(sr("list_string_tables", path=pe_path, min_length=8, limit=1))
    assert data["strings"]["total"] == 1 and data["strings"]["items"][0]["value"] == "Open File"


def test_list_string_tables_without_resources(sr, tmp_path):
    sections = [item for item in default_sections() if item["name"] != b".rsrc"]
    result = sr("list_string_tables", path=write(tmp_path, "nores.exe", build_pe(sections)))
    data = ok(result)
    assert data["resources"] == 0 and data["ansi_codepage"] is None and data["ansi_encoding"] is None
    assert any("no readable resource directory" in item for item in result["warnings"])


def test_list_string_tables_without_rt_string(sr, tmp_path):
    rsrc = resource_tree(RSRC_RVA, [(16, 1, 0x409, version_resource(0x409, 1252))])
    sections = default_sections()
    sections[2] = section(b".rsrc", RSRC_RVA, len(rsrc), 0x800, 0x200, 0x40000040, rsrc)
    result = sr("list_string_tables", path=write(tmp_path, "norts.exe", build_pe(sections)))
    data = ok(result)
    assert data["string_table_blocks"] == 0 and data["ansi_codepage"] == 1252
    assert any("no RT_STRING table" in item for item in result["warnings"])


def test_list_string_tables_reports_caps(sr, pe_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_TRANSLATIONS", 0)
    result = sr("list_string_tables", path=pe_path)
    assert ok(result)["version_translations"] == [] and result["meta"]["truncated"] is True
    assert any("only the first 0 of 1 version translations" in item for item in result["warnings"])


def test_list_string_tables_reports_the_resource_cap(sr, pe_path, monkeypatch):
    core_pe = plugins.import_core(PLUGIN, "string_recognizers", "pe")
    monkeypatch.setattr(core_pe, "MAX_RESOURCES", 1)
    result = sr("list_string_tables", path=pe_path)
    assert ok(result)["resources"] == 1 and result["meta"]["truncated"] is True
    assert any("stopped at 1 resources" in item for item in result["warnings"])


# ---------------------------------------------------------------------------
# decode_range / decode_bytes
# ---------------------------------------------------------------------------

def test_decode_range_auto_detects_the_key(sr, pe_path):
    data = ok(sr("decode_range", path=pe_path, address=RDATA + 0x200, length=len(SECRET)))
    assert data["auto_detected"] is True and data["operations"] == "xor_const 0x5a"
    assert data["guesses"][0]["operations"] == "xor_const 0x5a" and data["guesses"][0]["text_bytes_after"] > 0
    assert data["decoded"]["hex"].startswith(b"this".hex()) and data["decoded"]["size"] == len(SECRET)
    item = data["strings"]["items"][0]
    assert item["value"] == SECRET[:-1].decode() and item["address"] == hex(RDATA + 0x200) and item["offset"] == 0
    assert data["file_offset"] == 0x600 and data["requested_length"] == len(SECRET)


def test_decode_range_with_given_operations_by_file_offset(sr, pe_path):
    data = ok(sr("decode_range", path=pe_path, file_offset=0x600, length=len(SECRET), operations="xor 0x5a"))
    assert data["auto_detected"] is False and data["operations"] == "xor_const 0x5a" and data["guesses"] == []
    assert data["strings"]["items"][0]["value"].startswith("this is a secret")


def test_decode_range_reads_only_mapped_bytes(sr, tmp_path):
    path = write(tmp_path, "tail.bin", bytes(b ^ XOR_KEY for b in SECRET))
    result = sr("decode_range", path=path, address=0, length=1000, operations="xor_const 0x5a")
    data = ok(result)
    assert data["length"] == len(SECRET) and data["requested_length"] == 1000
    assert any(f"only {len(SECRET)} of the 1000 requested bytes" in item for item in result["warnings"])


def test_decode_range_without_a_decoding(sr, pe_path):
    result = sr("decode_range", path=pe_path, address=BASE + 0x4000, length=64)
    data = ok(result)
    assert data["operations"] is None and data["decoded"] is None and data["strings"]["total"] == 0
    assert any("no single-key operation" in item for item in result["warnings"])


def test_decode_range_errors(sr, pe_path):
    result = sr("decode_range", path=pe_path, address=RDATA, length=16, operations="frobnicate 3")
    assert error_code(result) == "invalid_input" and "cannot be parsed" in result["error"]["message"]
    result = sr("decode_range", path=pe_path, address=RDATA, length=16, operations=" ; ")
    assert error_code(result) == "invalid_input" and "names no operation" in result["error"]["message"]
    assert error_code(sr("decode_range", path=pe_path, address=RDATA, length=0)) == "invalid_input"
    assert error_code(sr("decode_range", path=pe_path, address="0x10", length=4)) == "invalid_input"


def test_decode_bytes(sr):
    data_hex = bytes(b ^ XOR_KEY for b in SECRET).hex()
    data = ok(sr("decode_bytes", data_hex=data_hex))
    assert data["operations"] == "xor_const 0x5a" and data["strings"]["items"][0]["offset"] == 0
    assert "address" not in data["strings"]["items"][0]
    given = ok(sr("decode_bytes", data_hex=b"plain text here\x00".hex(), operations="not; not", min_length=5))
    assert given["strings"]["items"][0]["value"] == "plain text here"


def test_decode_bytes_with_nothing_to_find(sr):
    result = sr("decode_bytes", data_hex="ff" * 32, operations="add 1")
    data = ok(result)
    assert data["strings"]["total"] == 0 and data["decoded"]["hex"] == "00" * 32
    assert any("no plausible string" in item for item in result["warnings"])


def test_decode_bytes_rejects_empty_and_malformed_input(sr):
    assert error_code(sr("decode_bytes", data_hex="")) == "invalid_input"
    assert error_code(sr("decode_bytes", data_hex="abc")) == "invalid_input"
    assert error_code(sr("decode_bytes", data_hex="zz")) == "invalid_input"


def test_long_values_are_cut_and_flagged(sr, tmp_path):
    text = "A" * (adapter.MAX_VALUE_CHARS + 10)
    data = ok(sr("decode_bytes", data_hex=text.encode().hex(), operations="xor_const 0"))
    item = data["strings"]["items"][0]
    assert item["value_truncated"] is True and item["value_chars"] == len(text)
    assert len(item["value"]) == adapter.MAX_VALUE_CHARS


# ---------------------------------------------------------------------------
# find_stack_strings (bn_analysis)
# ---------------------------------------------------------------------------

def stores(text: bytes, offset: int, address: int, width: int = 4):
    """Constant stores that write ``text`` from stack ``offset`` in ``width``-byte pieces (values beyond 2**53-1 as
    hex text, as JSON-safe arguments need)."""
    out = []
    for index in range(0, len(text), width):
        piece = text[index:index + width]
        value = int.from_bytes(piece, "little")
        out.append({"offset": offset + index, "size": len(piece), "value": value if value < 1 << 53 else hex(value),
                    "address": hex(address + 4 * index)})
    return out


def test_find_stack_strings(sr):
    writes = stores(b"Hello, World!\x00", -0x30, 0x401000)
    writes[1]["value"] = hex(writes[1]["value"])  # values may be hex strings
    analysis = {"functions": [{"address": "0x401000", "name": "main", "writes": writes}]}
    result = sr("find_stack_strings", analysis=analysis)
    data = ok(result)
    assert data["mode"] == "plain" and data["operations"] is None
    assert data["functions"] == [{"address": "0x401000", "name": "main", "writes": 4, "strings": 1,
                                  "auto_decode_skipped": False, "decodings": []}]
    item = data["strings"]["items"][0]
    assert (item["value"], item["stack_offset"], item["stack_offset_text"], item["address"]) == (
        "Hello, World!", -0x30, "-0x30", "0x401000")
    assert item["function"] == "0x401000" and item["function_name"] == "main"
    assert item["decoded"] is False and item["overwritten"] is False and item["encoding"] == "utf-8"
    assert result["meta"]["analysis_source"] == "caller_supplied"


def test_find_stack_strings_reports_overwritten_buffers(sr):
    writes = stores(b"first string\x00", -0x40, 0x1000) + stores(b"other words\x00", -0x40, 0x2000)
    writes.append({"offset": 8, "data_hex": b"wide".hex(), "address": 0x3000})
    writes.append({"offset": -0x80, "size": 2, "value": "-0x1", "address": 0x3004})  # 0xffff: not text
    data = ok(sr("find_stack_strings", analysis={"functions": [{"address": 0x1000, "writes": writes}]},
                 byteorder="little"))
    values = {(item["value"], item["overwritten"]) for item in data["strings"]["items"]}
    assert ("other words", False) in values and ("first string", True) in values
    assert ("wide", False) in values
    assert data["functions"][0]["name"] is None


def test_find_stack_strings_decodes(sr):
    secret = bytes(b ^ 0x41 for b in b"password123\x00")
    writes = [{"offset": -0x20, "data_hex": secret[:8].hex(), "address": "0x5000", "size": 8},
              {"offset": -0x18, "data_hex": secret[8:].hex(), "address": "0x5008"}]
    analysis = {"functions": [{"address": "0x5000", "writes": writes}]}
    given = ok(sr("find_stack_strings", analysis=analysis, operations="xor_const 0x41"))
    assert given["mode"] == "decode" and given["operations"] == "xor_const 0x41"
    assert [(item["value"], item["decoded"]) for item in given["strings"]["items"]] == [("password123", True)]
    auto = ok(sr("find_stack_strings", analysis=analysis, auto_decode=True))
    assert auto["mode"] == "auto"
    decoding = auto["functions"][0]["decodings"][0]
    assert decoding["operations"].startswith("xor_const 0x41") and decoding["stack_offset_text"] == "-0x20"
    assert "password123" in {item["value"] for item in auto["strings"]["items"]}


def test_find_stack_strings_with_nothing_found(sr):
    analysis = {"functions": [{"address": 1, "writes": [{"offset": 0, "size": 4, "value": 0, "address": 2}]}]}
    result = sr("find_stack_strings", analysis=analysis)
    assert ok(result)["strings"]["total"] == 0
    assert any("no stack string was found in the supplied writes" in item for item in result["warnings"])


def test_find_stack_strings_input_errors(sr):
    write = {"offset": 0, "size": 1, "value": 65, "address": 1}
    cases = [
        ({"functions": [{"address": 1, "writes": [write]}, {"address": "0x1", "writes": []}]}, {}, "listed twice"),
        ({"functions": [{"address": 1, "writes": [{**write, "data_hex": "41"}]}]}, {}, "exactly one of value"),
        ({"functions": [{"address": 1, "writes": [{"offset": 0, "address": 1}]}]}, {}, "exactly one of value"),
        ({"functions": [{"address": 1, "writes": [{"offset": 0, "value": 1, "address": 1}]}]}, {}, "needs its size"),
        ({"functions": [{"address": 1, "writes": [{"offset": 0, "data_hex": "", "address": 1}]}]}, {}, "1 to 64"),
        ({"functions": [{"address": 1, "writes": [{"offset": 0, "data_hex": "4142", "size": 1, "address": 1}]}]}, {},
         "size says 1"),
        ({"functions": [{"address": 1, "writes": [write]}]}, {"operations": "xor 1", "auto_decode": True},
         "not both"),
    ]
    for analysis, extra, fragment in cases:
        result = sr("find_stack_strings", analysis=analysis, **extra)
        assert error_code(result) == "invalid_input" and fragment in result["error"]["message"], fragment
    result = sr("find_stack_strings", analysis={"functions": [{"address": 1, "writes": [{"offset": 0}]}]})
    assert error_code(result) == "invalid_input" and "$.analysis.functions[0].writes[0]" in result["error"]["message"]
    result = sr("find_stack_strings", analysis={"functions": [{"address": 1, "writes": [write]}], "extra": 1})
    assert error_code(result) == "invalid_input"


def test_find_stack_strings_limits(sr, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_TOTAL_WRITES", 2)
    writes = stores(b"abcdefghijkl", 0, 0x10)
    result = sr("find_stack_strings", analysis={"functions": [{"address": 1, "writes": writes}]})
    assert error_code(result) == "limit_exceeded" and result["error"]["details"]["writes"] == 3


def test_find_stack_strings_caps_decodings(sr, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_DECODINGS_PER_FUNCTION", 0)
    secret = bytes(b ^ 0x41 for b in b"password123\x00")
    analysis = {"functions": [{"address": 1, "writes": [{"offset": 0, "data_hex": secret.hex(), "address": 2}]}]}
    result = sr("find_stack_strings", analysis=analysis, auto_decode=True)
    assert ok(result)["functions"][0]["decodings"] == [] and result["meta"]["truncated"] is True


def test_find_stack_strings_bounds_auto_detection_work(sr, monkeypatch):
    secret = bytes(b ^ 0x41 for b in b"password123\x00")
    function = {"writes": [{"offset": -0x20, "data_hex": secret.hex(), "address": "0x5000"}]}
    analysis = {"functions": [{"address": "0x5000", **function}, {"address": "0x6000", **function}]}
    cost = adapter._AUTO_BLOCK_COST + len(secret)
    monkeypatch.setattr(adapter, "MAX_AUTO_DECODE_COST", cost)  # room for the first function only
    result = sr("find_stack_strings", analysis=analysis, auto_decode=True)
    data = ok(result)
    first, second = data["functions"]
    assert first["auto_decode_skipped"] is False and first["decodings"]
    assert second["auto_decode_skipped"] is True and second["decodings"] == []
    values = {(item["function"], item["value"], item["decoded"]) for item in data["strings"]["items"]}
    assert ("0x5000", "password123", True) in values
    assert not any(function == "0x6000" and decoded for function, _value, decoded in values)
    assert result["meta"]["truncated"] is True
    assert any("auto-detection would take too long for 1 function(s) (first 0x6000)" in item
               for item in result["warnings"])


def test_auto_decode_cost_counts_only_blocks_the_core_ranks(sr):
    stackstring = plugins.import_core(PLUGIN, "string_recognizers", "stackstring")
    writes = [stackstring.StackWrite(0, b"ab", 1),  # two non-NUL bytes: below min_length, skipped by the core
              stackstring.StackWrite(16, b"abcdefgh", 2),
              stackstring.StackWrite(64, b"A" * 64, 3)]
    assert adapter._auto_decode_cost(stackstring, writes, 4) == 2 * adapter._AUTO_BLOCK_COST + 8 + 64
    assert adapter._auto_decode_cost(stackstring, writes, 1) == 3 * adapter._AUTO_BLOCK_COST + 2 + 8 + 64


# ---------------------------------------------------------------------------
# the response size limit
# ---------------------------------------------------------------------------

LONG = 3000  # characters of each long string: cut to MAX_VALUE_CHARS in the output


def long_delphi_file(tmp_path, count: int) -> str:
    blob = b"".join(delphi_unicode(f"{index:04d}" + "x" * LONG) + bytes(4) for index in range(count))
    return write(tmp_path, "long.bin", blob)


def small_responses(plugin_registry):
    registry = plugin_registry(PLUGIN, max_response_bytes=64 * 1024)

    def call(tool, **arguments):
        return registry.dispatch(f"string-recognizers.{tool}", arguments)

    return call


def test_scan_pages_are_cut_to_the_response_limit(plugin_registry, tmp_path):
    call = small_responses(plugin_registry)
    path = long_delphi_file(tmp_path, 60)
    result = call("scan", path=path, kinds=["delphi"], limit=100)
    page = ok(result)["strings"]
    assert page["total"] == 60 and 0 < page["returned"] < 60 and len(page["items"]) == page["returned"]
    assert page["truncated"] is True and page["next_offset"] == page["returned"]
    assert result["meta"]["truncated"] is True
    assert any(f"continue with offset={page['returned']}" in item for item in result["warnings"])
    seen = [item["value"][:4] for item in page["items"]]
    offset = page["next_offset"]
    while offset is not None:  # the remaining strings come page by page, nothing is lost
        page = ok(call("scan", path=path, kinds=["delphi"], limit=100, offset=offset))["strings"]
        seen += [item["value"][:4] for item in page["items"]]
        offset = page["next_offset"]
    assert seen == [f"{index:04d}" for index in range(60)]


def test_decode_and_stack_pages_are_cut_to_the_response_limit(plugin_registry):
    call = small_responses(plugin_registry)
    text = (b"y" * LONG + b"\x00") * 40
    page = ok(call("decode_bytes", data_hex=text.hex(), operations="xor_const 0", limit=100))["strings"]
    assert page["total"] == 40 and 0 < page["returned"] < 40 and page["next_offset"] == page["returned"]
    functions = [{"address": index + 1, "writes": stores(b"z" * 2100 + b"\x00", 0, 0x1000, width=64)}
                 for index in range(40)]
    result = call("find_stack_strings", analysis={"functions": functions}, limit=100)
    page = ok(result)["strings"]
    assert page["total"] == 40 and 0 < page["returned"] < 40 and result["meta"]["truncated"] is True


def test_resolve_pointers_omits_strings_beyond_the_response_limit(plugin_registry, tmp_path):
    call = small_responses(plugin_registry)
    path = long_delphi_file(tmp_path, 1)
    result = call("resolve_pointers", path=path, addresses=[12] * 60)  # the characters of the one literal
    data = ok(result)
    flags = [item["strings_omitted"] for item in data["pointers"]]
    first = flags.index(True)
    assert first > 0 and all(flags[first:]) and not any(flags[:first])
    assert all(item["strings"] == [] for item in data["pointers"][first:])
    assert data["pointers"][0]["strings"][0]["value"].startswith("0000")
    assert data["resolved"] == 60 and result["meta"]["truncated"] is True
    assert any(f"addresses[{first}:]" in item for item in result["warnings"])


def test_scan_segments_fit_the_response_limit(plugin_registry, tmp_path):
    # 1024 one-byte sections: the segment list alone would exceed a 64 KiB response, whatever offset/limit is.
    call = small_responses(plugin_registry)
    sections = [section(b".s%d" % index, 0x1000 * (index + 1), 1, 0, 0, 0x40000040) for index in range(1024)]
    path = write(tmp_path, "many.exe", build_pe(sections, resource_dir=(0, 0)))
    result = call("scan", path=path, kinds=["delphi"], limit=1)
    data = ok(result)
    assert 1 <= len(data["segments"]) < 1025 and data["segments"][0]["name"] == "headers"
    assert result["meta"]["truncated"] is True
    assert any("of 1025 segments are listed" in item for item in result["warnings"])


def test_identify_string_keeps_the_best_interpretations_that_fit(sr, pe_path, monkeypatch):
    address = hex(RDATA + 0x100)  # a BSTR, which is also a 32-bit length-prefixed string
    full = ok(sr("identify_string", path=pe_path, address=address))["interpretations"]
    assert [item["kind"] for item in full[:2]] == ["bstr", "u32_prefixed"]
    monkeypatch.setattr(adapter, "_budget", lambda ctx: 1)
    result = sr("identify_string", path=pe_path, address=address)
    assert ok(result)["interpretations"] == full[:1] and result["meta"]["truncated"] is True


def test_core_assembly_errors_become_input_errors(sr, monkeypatch):
    errors = plugins.import_core(PLUGIN, "string_recognizers", "errors")

    def recover(*args, **kwargs):
        raise errors.ParseError("stack writes cover more than 1048576 bytes")

    with_stand_in(monkeypatch, "stackstring", recover_stack_strings=recover)
    analysis = {"functions": [{"address": 1, "writes": [{"offset": 0, "size": 1, "value": 65, "address": 1}]}]}
    result = sr("find_stack_strings", analysis=analysis)
    assert error_code(result) == "invalid_input" and "cannot be assembled" in result["error"]["message"]


# ---------------------------------------------------------------------------
# the mapping itself
# ---------------------------------------------------------------------------

def test_map_pe_refuses_a_missing_signature():
    data = bytearray(build_pe())
    data[0x40:0x44] = b"NOPE"
    with pytest.raises(adapter.AnalysisError, match="PE signature is missing"):
        adapter._map_pe(bytes(data), lambda message: None)


def test_image_reads_follow_the_memory_protocol():
    segments = [adapter._Segment("a", 0x1000, 0x1010, 0, 8, True, False),
                adapter._Segment("b", 0x1010, 0x1020, 8, 8, True, False),
                adapter._Segment("c", 0x2000, 0x2004, 0, 4, False, False)]
    image = adapter._Image(bytes(range(16)), "image", 0x1000, segments, 8)
    assert image.read(0x1006, 6) == bytes([6, 7, 0, 0, 0, 0])  # backed bytes, then the zero-filled tail
    assert image.read(0x100E, 4) == b"\x00\x00" + bytes([8, 9])  # across two adjacent segments
    assert image.read(0x101E, 8) == b"\x00\x00"  # stops at the gap
    assert image.read(0x3000, 4) == b"" and image.read(0x1000, 0) == b"" and image.read(-1, 4) == b""
    assert image.file_offset(0x1009) is None and image.file_offset(0x1011) == 9
    assert image.address_of(9) == 0x1011 and image.address_of(99) is None
    assert adapter._pointer_at(image, 0x101E, 8, "little") is None  # only two bytes are readable


def test_number_and_detail_forms():
    assert adapter._number(5) == 5 and adapter._number(1 << 60) == hex(1 << 60) and adapter._number(-(1 << 60)) == "-" + hex(1 << 60)
    details = adapter._details((("buffer", 0x401000), ("origin", -1), ("terminated", True), ("layout", "msvc"),
                                ("size", None), ("capacity", 1 << 62)))
    assert details == {"buffer": "0x401000", "origin": -1, "terminated": True, "layout": "msvc", "size": None,
                       "capacity": hex(1 << 62)}
    assert adapter._parse_int(" -0x10") == -16 and adapter._parse_int("42") == 42 and adapter._parse_int(7) == 7


def test_fpc_detection_probes_are_bounded():
    assert adapter._detect_fpc(b"FPC 3.2.2") is True
    assert adapter._detect_fpc(b"FPC x" * 10) is False
    assert adapter._detect_fpc(b"FPC x" * (adapter._MAX_FPC_PROBES + 1) + b"FPC 3.0") is False


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1; no coverage is claimed from these)
# ---------------------------------------------------------------------------

@requires_real_binaries
def test_real_binaries_scan_and_identify(plugin_registry):
    paths = system_binaries()
    if not paths:
        pytest.skip("no system binaries on this platform")
    for path in paths:
        registry = plugin_registry(PLUGIN, allowed_roots=(os.path.dirname(path),))
        result = registry.dispatch("string-recognizers.scan", {"path": path, "limit": 20})
        data = ok(result)
        assert data["scanned_bytes"] > 0 and data["strings"]["returned"] <= 20, path
        if data["format"] != "pe":
            continue
        assert data["mapping"]["mode"] == "image" and data["settings"]["pointer_size"] in (4, 8)
        assert data["segments"][0]["name"] == "headers" and len(data["segments"]) > 2
        assert data["settings"]["free_pascal"] is False  # Microsoft binaries are not Free Pascal
        assert not {"delphi_ansi", "delphi_unicode"} & set(data["kind_counts"])  # nor Delphi
        tables = ok(registry.dispatch("string-recognizers.list_string_tables", {"path": path}))
        assert tables["resources"] >= 0 and tables["image_base"] == data["mapping"]["base"]
        start = int(data["segments"][1]["start"], 16)
        identified = ok(registry.dispatch("string-recognizers.identify_string", {"path": path, "address": start}))
        assert identified["address"] == hex(start)
        decoded = registry.dispatch("string-recognizers.decode_range", {"path": path, "address": start, "length": 64})
        assert decoded["ok"] is True


@requires_real_binaries
def test_real_notepad_is_a_clean_x64_pe(plugin_registry):
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")
    if not os.path.isfile(path):
        pytest.skip("notepad.exe is not available")
    registry = plugin_registry(PLUGIN, allowed_roots=(os.path.dirname(path),))
    data = ok(registry.dispatch("string-recognizers.scan", {"path": path}))
    assert data["mapping"]["base"] == "0x140000000" and data["settings"]["pointer_size"] == 8
    assert {".text", ".rdata", ".rsrc"} <= {segment["name"] for segment in data["segments"]}
    assert data["settings"]["ansi_codepage_source"] in ("pe_resources", "default_windows")
    assert data["settings"]["free_pascal_source"] == "not_detected"
    assert not {"delphi_ansi", "delphi_unicode", "delphi_short"} & set(data["kind_counts"])
    file_mode = ok(registry.dispatch("string-recognizers.scan", {"path": path, "mapping": "file"}))
    assert file_mode["mapping"]["mode"] == "file"


@requires_real_binaries
def test_real_cmd_unicode_strings_point_into_the_image(plugin_registry):
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
    if not os.path.isfile(path):
        pytest.skip("cmd.exe is not available")
    registry = plugin_registry(PLUGIN, allowed_roots=(os.path.dirname(path),))
    data = ok(registry.dispatch("string-recognizers.scan", {"path": path, "kinds": ["windows_structs"]}))
    segments = [(int(item["start"], 16), int(item["end"], 16), item["executable"]) for item in data["segments"]]
    found = by_kind(data, "unicode_string")
    for item in found:  # each structure lies in data, and its Buffer (a virtual address) inside the image
        address, buffer = int(item["address"], 16), int(item["details"]["buffer"], 16)
        assert any(start <= address < end and not executable for start, end, executable in segments), item
        assert any(start <= buffer < end for start, end, _executable in segments), item
        assert item["value"] and item["value"].isprintable() and item["file_offset"] is not None
        pointed = ok(registry.dispatch("string-recognizers.resolve_pointers", {"path": path, "addresses": [address]}))
        assert pointed["pointers"][0]["strings"][0]["value"] == item["value"]
