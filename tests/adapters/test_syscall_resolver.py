"""syscall-resolver adapter tests (need a syscall-resolver checkout: see the ``registry_for`` fixture).

Every input is built here: Windows 10/11-style system-call stubs, raw code blobs, small PE files (an
ntdll-like DLL with Nt*/Zw* exports, a WoW64 variant, damaged and foreign-machine images) and a synthetic SSN
database file (the plugin bundles no SSN table since 1.0.1).  System binaries are read only behind
BN_ORCH_REAL_BINARIES.

The registry is built from this adapter's tools alone (``Registry(adapter.TOOLS, config)``), so the tests do
not depend on which other adapters exist.
"""

from __future__ import annotations

import gzip
import json
import os
import struct
import time
from types import SimpleNamespace

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS, TINY_PE
from fixtures.builders import build_elf_header
from realbin import requires_real_binaries

from bn_orchestrator import plugins
from bn_orchestrator.adapters import syscall_resolver as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, NONE, RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

SCAN = "syscall-resolver.scan"
SCAN_REGIONS = "syscall-resolver.scan_regions"
PARSE = "syscall-resolver.parse_ssn_table"
RESOLVE = "syscall-resolver.resolve_syscalls"
LIST_BUILDS = "syscall-resolver.list_builds"
EXPECTED = {SCAN: RAW_BYTES, SCAN_REGIONS: BN_ANALYSIS, PARSE: RAW_BYTES, RESOLVE: RAW_BYTES, LIST_BUILDS: RAW_BYTES}

IMAGE_BASE = 0x180000000
TEXT_RVA = 0x1000
CODE = 0x60000020
RDATA = 0x40000040
KUSD_TEST = bytes.fromhex("f60425 0803fe7f 01".replace(" ", ""))
UNKNOWN_SSN = 0x7FF0  # no build of SSN_DATABASE defines it
#: (name, SSN) pairs that every build of SSN_DATABASE agrees on.
KNOWN = [("NtAccessCheck", 0x0), ("NtClose", 0xF), ("NtQueryValueKey", 0x17), ("NtAllocateVirtualMemory", 0x18)]
AMBIGUOUS_SSN = 0x50  # named differently by the two x64 builds of SSN_DATABASE
#: A synthetic SSN database (the plugin's JSON format): two x64 builds and one WoW64 build, no x86 build.
SSN_DATABASE = {
    "format": "syscall-resolver.ssn-db",
    "version": 1,
    "builds": {
        "10.0.19045.1-x64": {"arch": "x64", "source": "synthetic",
                             "ssns": {**{str(ssn): name for name, ssn in KNOWN}, str(AMBIGUOUS_SSN): "NtOldName"}},
        "10.0.26100.1-x64": {"arch": "x64", "source": "synthetic",
                             "ssns": {**{str(ssn): name for name, ssn in KNOWN}, str(AMBIGUOUS_SSN): "NtNewName"}},
        "10.0.26100.1-wow64": {"arch": "wow64", "source": "synthetic",
                               "ssns": {str(ssn): name for name, ssn in KNOWN}},
    },
}


# ---------------------------------------------------------------------------
# fixture builders
# ---------------------------------------------------------------------------

def u32(value: int) -> bytes:
    return (value & 0xFFFFFFFF).to_bytes(4, "little")


def x64_stub(ssn: int) -> bytes:
    """32-byte stub exactly as in Windows 10/11 x64 ntdll.dll."""
    return (b"\x4c\x8b\xd1\xb8" + u32(ssn) + KUSD_TEST + b"\x75\x03\x0f\x05\xc3\xcd\x2e\xc3"
            + b"\x0f\x1f\x84\x00\x00\x00\x00\x00")


def wow64_stub(ssn: int) -> bytes:
    """16-byte Windows 10/11 WoW64 ntdll stub: mov eax, SSN; mov edx, imm32; call edx; ret 8; nop."""
    return b"\xb8" + u32(ssn) + b"\xba" + u32(0x4B33A220) + b"\xff\xd2\xc2\x08\x00\x90"


DYNAMIC_STUB = b"\x4c\x8b\xd1\x8b\x44\x24\x08\x0f\x05\xc3"  # mov r10, rcx; mov eax, [rsp+8]; syscall; ret


def hooked_blob() -> bytes:
    """Six clean x64 stubs (SSN 0x10..0x15), the fourth with its first five bytes replaced by a jmp (inline hook)."""
    stubs = [bytearray(x64_stub(0x10 + i)) for i in range(6)]
    stubs[3][0:5] = b"\xe9" + u32(0x1000)
    return b"".join(bytes(stub) for stub in stubs)


def version_block(ms: int, ls: int) -> bytes:
    """A VS_VERSION_INFO key followed by a VS_FIXEDFILEINFO (file version ms.ls)."""
    fixed = b"\xbd\x04\xef\xfe" + u32(0x00010000) + u32(ms) + u32(ls) + bytes(36)
    return "VS_VERSION_INFO".encode("utf-16-le") + b"\x00\x00" + fixed


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def export_directory(rva: int, dll_name: str, exports) -> bytes:
    """An export directory at ``rva`` for ``exports`` = [(name, function rva)] (names sorted, one ordinal each)."""
    exports = sorted(exports)
    count = len(exports)
    functions_at = rva + 40
    names_at = functions_at + 4 * count
    ordinals_at = names_at + 4 * count
    strings_at = ordinals_at + 2 * count
    strings = bytearray(dll_name.encode() + b"\0")
    name_rvas = []
    for name, _ in exports:
        name_rvas.append(strings_at + len(strings))
        strings += name.encode() + b"\0"
    directory = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, strings_at, 1, count, count, functions_at, names_at,
                            ordinals_at)
    body = b"".join(u32(target) for _, target in exports) + b"".join(u32(item) for item in name_rvas)
    body += b"".join(struct.pack("<H", index) for index in range(count))
    return directory + body + bytes(strings)


def build_pe(*, machine: int = 0x8664, text: bytes = b"\xc3", exports=(), dll_name: str = "ntdll.dll",
             text_characteristics: int = CODE, extra: bytes = b"", image_base: int = IMAGE_BASE,
             export_rva_override=None, text_copies: int = 0) -> bytes:
    """A small PE image: .text at RVA 0x1000, then .edata (exports + ``extra``) when there are exports.

    ``text_copies`` adds that many more sections whose headers point at the raw bytes of .text (overlapping
    sections, as in damaged or hostile images).
    """
    is64 = machine != 0x014C
    sections = []
    text_raw = align(max(len(text), 1), 0x200)
    sections.append((b".text", TEXT_RVA, len(text), 0x400, text_raw, text_characteristics))
    edata_rva = align(TEXT_RVA + max(len(text), 1), 0x1000)
    edata = b""
    if exports:
        edata = export_directory(edata_rva, dll_name, exports) + extra
        sections.append((b".edata", edata_rva, len(edata), 0x400 + text_raw, align(len(edata), 0x200), RDATA))
    for index in range(text_copies):
        sections.append((f".dup{index}".encode(), edata_rva + 0x10000 * (index + 1), len(text), 0x400, text_raw,
                         CODE))
    optional_size = 0xF0 if is64 else 0xE0
    optional = bytearray(optional_size)
    struct.pack_into("<H", optional, 0, 0x20B if is64 else 0x10B)
    if is64:
        struct.pack_into("<Q", optional, 24, image_base)
    else:
        struct.pack_into("<I", optional, 28, image_base & 0xFFFFFFFF)
    struct.pack_into("<II", optional, 32, 0x1000, 0x200)
    struct.pack_into("<II", optional, 56, edata_rva + 0x10000 * (text_copies + 1), 0x400)
    directories_at = 112 if is64 else 96
    struct.pack_into("<I", optional, directories_at - 4, 16)
    if exports:
        export_rva = edata_rva if export_rva_override is None else export_rva_override
        struct.pack_into("<II", optional, directories_at, export_rva, len(edata))
    coff = struct.pack("<HHIIIHH", machine, len(sections), 0, 0, 0, optional_size, 0x2022)
    headers = bytearray(0x40)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x40)
    headers += b"PE\0\0" + coff + bytes(optional)
    for name, va, vsize, raw, rsize, characteristics in sections:
        headers += struct.pack("<8sIIIIIIHHI", name, vsize, va, rsize, raw, 0, 0, 0, 0, characteristics)
    data = bytes(headers) + bytes(0x400 - len(headers))
    data += text + bytes(text_raw - len(text))
    if exports:
        data += edata + bytes(align(len(edata), 0x200) - len(edata))
    return data


def ntdll_like(syscalls, *, zw: bool = True, extra: bytes = b"", machine: int = 0x8664, positions=None) -> bytes:
    """An ntdll-like DLL: one stub per (name, SSN) at stride 32 (16 for x86), exported as Nt* (and Zw*).

    ``positions`` orders the stubs in .text (default: as listed), which decides the sorted-Zw numbering.
    """
    stride = 32 if machine != 0x014C else 16
    make = x64_stub if machine != 0x014C else wow64_stub
    order = list(range(len(syscalls))) if positions is None else positions
    text = bytearray(stride * len(syscalls))
    exports = []
    for slot, index in enumerate(order):
        name, ssn = syscalls[index]
        text[slot * stride:(slot + 1) * stride] = make(ssn)
        exports.append((name, TEXT_RVA + slot * stride))
        if zw:
            exports.append(("Zw" + name[2:], TEXT_RVA + slot * stride))
    return build_pe(machine=machine, text=bytes(text), exports=exports, extra=extra)


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def database_file(tmp_path, database=None, name: str = "ssn_db.json") -> str:
    """An SSN database file (SSN_DATABASE by default) to pass as ssn_table_path or path."""
    return write(tmp_path, name, json.dumps(SSN_DATABASE if database is None else database).encode())


# ---------------------------------------------------------------------------
# registry
# ---------------------------------------------------------------------------

@pytest.fixture
def registry_for(tmp_path):
    """``registry_for(*extra_roots)`` -> a registry with this adapter's tools and the plugin checkout.

    A missing checkout skips the test, or fails it under BN_ORCH_REQUIRE_PLUGINS (CI).
    """

    def build(*extra_roots: str, **overrides) -> Registry:
        if plugins.PluginManager(PLUGIN_ROOTS).package_dir(adapter.PLUGIN_ID) is None:
            message = "plugin checkout not found: syscall-resolver (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        plugins.configure(PLUGIN_ROOTS)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path), *extra_roots),
                        include_timing=False)
        settings.update(overrides)
        return Registry(adapter.TOOLS, Config(**settings))

    return build


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


# ---------------------------------------------------------------------------
# tool specifications and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    assert {spec.name: spec.requirement for spec in adapter.TOOLS} == EXPECTED
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec)
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert spec.input_schema["additionalProperties"] is False
        assert len(spec.name) <= 40
        assert all(schema.get("description") for schema in spec.input_schema["properties"].values())
        if spec.requirement == BN_ANALYSIS:
            assert spec.bn_sources and "analysis" in spec.input_schema["required"]
        else:
            assert spec.bn_sources == ()
        if spec.requirement == RAW_BYTES:
            assert "path" in spec.input_schema["required"]


def test_manifest_fragment_matches_the_adapter():
    path = os.path.join(os.path.dirname(adapter.__file__), os.pardir, "manifest", "syscall-resolver.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "syscall-resolver.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["package"] == adapter.PACKAGE and fragment["source"]["ref"] == "1.0.3"


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False))
    calls = {
        SCAN: {"path": TINY_PE},
        PARSE: {"path": TINY_PE},
        SCAN_REGIONS: {"analysis": {"arch": "x64", "regions": [{"address": 0, "data_hex": "c3"}]}},
        RESOLVE: {"path": TINY_PE, "ssns": [1]},
        LIST_BUILDS: {"path": TINY_PE},
    }
    for name, arguments in calls.items():
        assert registry.get(name) is not None
        assert code_of(registry.dispatch(name, arguments)) == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# syscall-resolver.scan
# ---------------------------------------------------------------------------

def test_scan_a_pe_names_its_stubs(registry_for, tmp_path):
    path = write(tmp_path, "ntdll_like.dll", ntdll_like(KNOWN))
    result = registry_for().dispatch(SCAN, {"path": path, "ssn_table_path": database_file(tmp_path)})
    data = ok(result)
    assert data["arch"] == "x64" and data["file"] == {"name": "ntdll_like.dll", "format": "pe"}
    assert data["image"] == {"machine": "x64", "image_base": "0x180000000", "base": "0x180000000", "mapped": False,
                             "executable_only": True}
    assert data["regions"] == [{"name": ".text", "address": "0x180001000", "size": 128, "file_offset": 0x400}]
    items = data["findings"]["items"]
    assert [(item["name"], item["ssn"]) for item in items] == KNOWN
    first = items[1]
    assert first["address"] == "0x180001020" and first["file_offset"] == 0x420 and first["region"] == ".text"
    assert first["kind"] == "direct" and first["confidence"] == 0.95 and first["table_arch"] == "x64"
    assert first["agreeing_builds"] == 2 and first["names"] == ["NtClose"] and first["ambiguous"] is False
    assert first["annotation"] == "[syscall-resolver] NtClose (SSN 0xf, direct, confidence 0.95)"
    assert first["bytes"]["hex"].startswith("4c8bd1b80f000000")
    assert data["summary"] == {"findings": 4, "by_kind": {"direct": 4}, "resolved": 4, "unresolved": 0,
                               "runtime_ssn": 0, "ambiguous": 0}
    database = data["database"]
    assert database["builds"] == 3 and database["selected_builds"] == database["builds"]
    assert database["build_filter"] is None and [source["kind"] for source in database["sources"]] == ["file"]
    assert database["sources"][0]["name"] == "ssn_db.json" and database["sources"][0]["builds"] == 3
    assert result["warnings"] == [] and result["meta"]["truncated"] is False
    assert result["meta"]["inputs"][0]["format"] == "pe"


def test_scan_without_an_ssn_table_reports_unnamed_ssns(registry_for, tmp_path, monkeypatch):
    """The plugin bundles no SSN table: without ssn_table_path the stubs are found, their SSNs left unnamed."""
    registry = registry_for()
    ssn_table = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "ssn_table")

    def never(*args, **kwargs):
        raise AssertionError("the adapter must not consult a bundled SSN database")

    monkeypatch.setattr(ssn_table, "load_default_database", never)
    path = write(tmp_path, "ntdll_like.dll", ntdll_like(KNOWN))
    result = registry.dispatch(SCAN, {"path": path})
    data = ok(result)
    assert [(item["ssn"], item["name"], item["names"]) for item in data["findings"]["items"]] == [
        (ssn, None, []) for _, ssn in KNOWN]
    assert data["summary"]["resolved"] == 0 and data["summary"]["unresolved"] == 4
    assert data["database"] == {"builds": 0, "entries": 0, "build_filter": None, "selected_builds": 0,
                                "sources": []}
    assert any("4 stubs have an SSN but no SSN table was given, and the plugin bundles none" in item
               for item in result["warnings"])


def test_scan_pages_the_findings(registry_for, tmp_path):
    path = write(tmp_path, "ntdll_like.dll", ntdll_like(KNOWN))
    result = registry_for().dispatch(SCAN, {"path": path, "offset": 1, "limit": 2,
                                            "ssn_table_path": database_file(tmp_path)})
    page = ok(result)["findings"]
    assert [item["name"] for item in page["items"]] == ["NtClose", "NtQueryValueKey"]
    assert page["total"] == 4 and page["next_offset"] == 3 and result["meta"]["truncated"] is True


def test_scan_a_raw_blob_needs_an_architecture(registry_for, tmp_path):
    path = write(tmp_path, "blob.bin", x64_stub(0xF) + DYNAMIC_STUB + x64_stub(UNKNOWN_SSN))
    registry = registry_for()
    result = registry.dispatch(SCAN, {"path": path})
    assert code_of(result) == "invalid_input" and "pass arch" in result["error"]["message"]
    result = registry.dispatch(SCAN, {"path": path, "arch": "x64", "base": "0x10000", "mapped": True,
                                      "ssn_table_path": database_file(tmp_path)})
    data = ok(result)
    assert data["image"] is None and data["regions"] == [{"name": "file", "address": "0x10000", "size": 74,
                                                          "file_offset": 0}]
    kinds = [(item["kind"], item["ssn"], item["name"], item["address"]) for item in data["findings"]["items"]]
    assert kinds == [("direct", 0xF, "NtClose", "0x10000"), ("dynamic", None, None, "0x10020"),
                     ("direct", UNKNOWN_SSN, None, "0x1002a")]
    assert data["findings"]["items"][2]["file_offset"] == 0x2A
    assert data["summary"]["runtime_ssn"] == 1 and data["summary"]["unresolved"] == 1
    assert any("mapped only applies to PE files" in item for item in result["warnings"])
    assert any("no selected build of the SSN table defines" in item for item in result["warnings"])
    dynamic = data["findings"]["items"][1]
    assert dynamic["annotation"].startswith("[syscall-resolver] syscall with a run-time SSN")


def test_scan_filters_by_confidence(registry_for, tmp_path):
    path = write(tmp_path, "blob.bin", x64_stub(0xF) + x64_stub(UNKNOWN_SSN))
    data = ok(registry_for().dispatch(SCAN, {"path": path, "arch": "x64", "min_confidence": 0.5,
                                             "ssn_table_path": database_file(tmp_path)}))
    assert [item["ssn"] for item in data["findings"]["items"]] == [0xF] and data["min_confidence"] == 0.5


def test_scan_recovers_hooked_stubs(registry_for, tmp_path):
    path = write(tmp_path, "hooked.bin", hooked_blob())
    registry = registry_for()
    data = ok(registry.dispatch(SCAN, {"path": path, "arch": "x64"}))
    hooked = [item for item in data["findings"]["items"] if item["kind"] == "hooked"]
    assert len(hooked) == 1 and hooked[0]["ssn"] == 0x13 and hooked[0]["address"] == "0x60"
    assert "inferred from neighbouring stubs" in hooked[0]["detail"]
    data = ok(registry.dispatch(SCAN, {"path": path, "arch": "x64", "recover_hooked": False,
                                       "find_resolvers": False}))
    assert [item["kind"] for item in data["findings"]["items"]] == ["direct"] * 5


def test_scan_flags_ssns_named_differently_across_builds(registry_for, tmp_path):
    registry = registry_for()
    result = registry.dispatch(SCAN, {"path": write(tmp_path, "blob.bin", x64_stub(AMBIGUOUS_SSN)), "arch": "x64",
                                      "ssn_table_path": database_file(tmp_path)})
    item = ok(result)["findings"]["items"][0]
    assert item["ambiguous"] is True and set(item["names"]) == {"NtOldName", "NtNewName"}
    assert item["names_total"] == 2
    assert item["confidence"] < 0.95 and ok(result)["summary"]["ambiguous"] == 1
    assert any("pass build to choose" in warning for warning in result["warnings"])


def test_scan_build_filter(registry_for, tmp_path):
    path = write(tmp_path, "ntdll_like.dll", ntdll_like(KNOWN))
    table = database_file(tmp_path)
    registry = registry_for()
    builds = ok(registry.dispatch(LIST_BUILDS, {"path": table, "numbering": "x64"}))["builds"]["items"]
    chosen = builds[0]["build_id"]
    data = ok(registry.dispatch(SCAN, {"path": path, "build": chosen, "ssn_table_path": table}))
    assert data["database"]["build_filter"] == chosen and data["database"]["selected_builds"] == 1
    assert all(item["agreeing_builds"] == 1 for item in data["findings"]["items"])
    data = ok(registry.dispatch(SCAN, {"path": path, "build": "   ", "ssn_table_path": table}))
    assert data["database"]["build_filter"] is None
    result = registry.dispatch(SCAN, {"path": path, "build": "99999", "ssn_table_path": table})
    assert code_of(result) == "invalid_input" and "no SSN table matches build" in result["error"]["message"]


def test_scan_pe_architecture_override_and_foreign_machine(registry_for, tmp_path):
    registry = registry_for()
    x64 = write(tmp_path, "x64.dll", ntdll_like(KNOWN))
    result = registry.dispatch(SCAN, {"path": x64, "arch": "x86"})
    assert ok(result)["arch"] == "x86"
    assert any("scanned as x86, as requested" in item for item in result["warnings"])
    arm = write(tmp_path, "arm64.dll", build_pe(machine=0xAA64, text=x64_stub(0xF)))
    result = registry.dispatch(SCAN, {"path": arm})
    assert code_of(result) == "unsupported_binary" and "0xaa64" in result["error"]["message"]
    data = ok(registry.dispatch(SCAN, {"path": arm, "arch": "x64", "ssn_table_path": database_file(tmp_path)}))
    assert data["image"]["machine"] is None and data["findings"]["items"][0]["name"] == "NtClose"


def test_scan_wow64_pe(registry_for, tmp_path):
    path = write(tmp_path, "wow64.dll", ntdll_like(KNOWN, machine=0x014C))
    data = ok(registry_for().dispatch(SCAN, {"path": path, "ssn_table_path": database_file(tmp_path)}))
    assert data["arch"] == "x86" and data["image"]["image_base"] == "0x80000000"
    items = data["findings"]["items"]
    assert {item["kind"] for item in items} == {"wow64"} and items[1]["name"] == "NtClose"
    assert items[1]["table_arch"] == "wow64"


def test_scan_section_selection(registry_for, tmp_path):
    registry = registry_for()
    data_only = write(tmp_path, "data_only.dll", build_pe(text=x64_stub(0xF), text_characteristics=RDATA))
    result = registry.dispatch(SCAN, {"path": data_only})
    assert ok(result)["findings"]["total"] == 1
    assert any("no executable section" in item for item in result["warnings"])
    with_exports = write(tmp_path, "exports.dll", ntdll_like(KNOWN))
    data = ok(registry.dispatch(SCAN, {"path": with_exports, "executable_only": False, "base": 0x400000}))
    assert [region["name"] for region in data["regions"]] == [".text", ".edata"]
    assert data["image"]["base"] == "0x400000" and data["findings"]["items"][0]["address"] == "0x401000"


def test_scan_pe_without_scannable_sections(registry_for, tmp_path):
    image = bytearray(build_pe(text=x64_stub(0xF)))
    struct.pack_into("<I", image, 0x40 + 4 + 20 + 0xF0 + 20, 0x100000)  # .text PointerToRawData past the end
    path = write(tmp_path, "nosections.dll", bytes(image))
    result = registry_for().dispatch(SCAN, {"path": path})
    data = ok(result)
    assert data["regions"] == [] and data["findings"]["total"] == 0
    assert any("no section of the image has file data" in item for item in result["warnings"])


def test_scan_stops_on_overlapping_sections(registry_for, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "CHUNK_SIZE", 0x40)  # also exercises the chunked scan and the merge of chunks
    path = write(tmp_path, "overlap.dll", build_pe(text=x64_stub(0xF) * 16, text_copies=8))
    result = registry_for().dispatch(SCAN, {"path": path})
    data = ok(result)
    assert 1 < len(data["regions"]) < 9 and result["meta"]["truncated"] is True
    assert any("sections overlap each other" in item for item in result["warnings"])
    assert data["findings"]["total"] == 16 * len(data["regions"])
    assert len({item["address"] for item in data["findings"]["items"]}) == data["findings"]["returned"]


def test_scan_rejects_other_formats(registry_for, tmp_path):
    registry = registry_for()
    cases = {
        "empty.bin": (b"", "unsupported_binary", "is empty"),
        "x.elf": (build_elf_header() + bytes(64), "unsupported_binary", "is a elf file"),
        "dos.exe": (b"MZ" + bytes(62), "unsupported_binary", "is a mz file"),
    }
    for name, (content, code, fragment) in cases.items():
        result = registry.dispatch(SCAN, {"path": write(tmp_path, name, content)})
        assert code_of(result) == code, name
        assert fragment in result["error"]["message"], name


def test_scan_reports_a_damaged_pe(registry_for, tmp_path):
    truncated = ntdll_like(KNOWN)[:0x40 + 4 + 20 + 8]  # the optional header is cut off
    result = registry_for().dispatch(SCAN, {"path": write(tmp_path, "truncated.dll", truncated)})
    assert code_of(result) == "analysis_failed"
    assert "headers cannot be parsed" in result["error"]["message"]


def test_scan_garbage_as_raw_code(registry_for, tmp_path):
    garbage = bytes((i * 131 + 7) % 251 for i in range(4096))
    result = registry_for().dispatch(SCAN, {"path": write(tmp_path, "garbage.bin", garbage), "arch": "x86"})
    data = ok(result)
    assert data["findings"]["total"] == 0 and data["arch"] == "x86"
    assert result["warnings"] == ["no system-call stubs were found in the scanned regions of the file"]


def test_scan_rejects_bad_arguments(registry_for, tmp_path):
    registry = registry_for()
    path = write(tmp_path, "blob.bin", x64_stub(0xF))
    assert code_of(registry.dispatch(SCAN, {"path": path, "arch": "arm64"})) == "invalid_input"
    assert code_of(registry.dispatch(SCAN, {"path": path, "arch": "x64", "min_confidence": 2})) == "invalid_input"
    result = registry.dispatch(SCAN, {"path": path, "arch": "x64", "base": "0xffffffffffffffff"})
    assert code_of(result) == "invalid_input" and "address space" in result["error"]["message"]
    assert code_of(registry.dispatch(SCAN, {"path": str(tmp_path / "missing.bin")})) == "file_not_found"


def test_scan_with_an_extra_ssn_table_dll(registry_for, tmp_path):
    registry = registry_for()
    blob = write(tmp_path, "blob.bin", x64_stub(0xF) + x64_stub(UNKNOWN_SSN))
    table = write(tmp_path, "custom_ntdll.dll", ntdll_like([("NtMadeUp", UNKNOWN_SSN)], zw=False))
    result = registry.dispatch(SCAN, {"path": blob, "arch": "x64", "ssn_table_path": table})
    data = ok(result)
    items = data["findings"]["items"]
    assert items[1]["name"] == "NtMadeUp" and items[1]["confidence"] == 0.95
    assert items[0]["ssn"] == 0xF and items[0]["name"] is None  # the table is the DLL's alone: nothing is bundled
    sources = data["database"]["sources"]
    assert [source["kind"] for source in sources] == ["file"]
    assert sources[0]["name"] == "custom_ntdll.dll" and sources[0]["builds"] == 1 and sources[0]["entries"] == 1
    assert "ntdll-00000000-x64" in sources[0]["detail"]
    assert data["database"]["builds"] == 1
    assert len(result["meta"]["inputs"]) == 2


def test_scan_with_an_extra_ssn_database_file(registry_for, tmp_path):
    registry = registry_for()
    blob = write(tmp_path, "blob.bin", x64_stub(UNKNOWN_SSN))
    database = {"format": "syscall-resolver.ssn-db", "version": 1,
                "builds": {"custom-x64": {"arch": "x64", "source": "test", "ssns": {str(UNKNOWN_SSN): "NtFromJson"}},
                           "10.0.26100.9818-x64": {"arch": "wow64", "ssns": {"1": "NtClash"}}}}
    table = write(tmp_path, "custom.json", b"  " + json.dumps(database).encode())
    result = registry.dispatch(SCAN, {"path": blob, "arch": "x64", "ssn_table_path": table})
    data = ok(result)
    assert data["findings"]["items"][0]["name"] == "NtFromJson"
    assert data["database"]["sources"][0]["detail"] == "SSN database with 2 builds"
    assert data["database"]["builds"] == 2 and result["warnings"] == []


def test_scan_rejects_unusable_ssn_tables(registry_for, tmp_path):
    registry = registry_for()
    blob = write(tmp_path, "blob.bin", x64_stub(0xF))
    cases = {
        "not_syscalls.dll": (build_pe(text=b"\xc3"), "invalid_input", "holds no system-call stubs"),
        "table.elf": (build_elf_header() + bytes(16), "unsupported_binary", "neither a PE file"),
        "broken.json": (b"{broken", "analysis_failed", "is not a valid SSN database"),
        "broken.json.gz": (b"\x1f\x8b\x08\x00garbage", "analysis_failed", "is not a valid SSN database"),
        "arm64.dll": (build_pe(machine=0xAA64), "unsupported_binary", "x64 and x86 DLLs only"),
    }
    for name, (content, code, fragment) in cases.items():
        table = write(tmp_path, name, content)
        result = registry.dispatch(SCAN, {"path": blob, "arch": "x64", "ssn_table_path": table})
        assert code_of(result) == code, name
        assert fragment in result["error"]["message"], name


def test_scan_refuses_ssn_database_bracket_bombs_unparsed(registry_for, tmp_path, monkeypatch):
    """30 KB of gzip can hold 30 MB of empty brackets, which would parse into about 700 MB."""
    registry = registry_for()
    blob = write(tmp_path, "blob.bin", x64_stub(0xF))
    bomb = b'{"format": "syscall-resolver.ssn-db", "builds": [' + b"[]," * 100_000 + b"[]]}"
    for name, content in (("bomb.json.gz", gzip.compress(bomb, mtime=0)), ("bomb.json", bomb)):
        result = registry.dispatch(SCAN, {"path": blob, "arch": "x64", "ssn_table_path": write(tmp_path, name, content)})
        assert code_of(result) == "limit_exceeded", name
        assert "more than a valid document can" in result["error"]["message"]
    database = {"format": "syscall-resolver.ssn-db", "version": 1,
                "builds": {"custom-x64": {"arch": "x64", "ssns": {str(UNKNOWN_SSN): "NtFromGzip"}}}}
    packed = write(tmp_path, "custom.json.gz", gzip.compress(json.dumps(database).encode(), mtime=0))
    unknown = write(tmp_path, "unknown.bin", x64_stub(UNKNOWN_SSN))
    data = ok(registry.dispatch(SCAN, {"path": unknown, "arch": "x64", "ssn_table_path": packed}))
    assert data["findings"]["items"][0]["name"] == "NtFromGzip"
    core = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "ssn_table")
    monkeypatch.setattr(core, "MAX_DB_BYTES", 64)  # the same caps as SsnDatabase.from_gzip_bytes
    big = write(tmp_path, "big.json.gz", gzip.compress(json.dumps(database).encode() + b" " * 4096, mtime=0, compresslevel=0))
    result = registry.dispatch(SCAN, {"path": blob, "arch": "x64", "ssn_table_path": big})
    assert code_of(result) == "analysis_failed" and "compressed SSN database is larger" in result["error"]["message"]
    padded = write(tmp_path, "padded.json.gz", gzip.compress(json.dumps(database).encode() + b" " * 8192, mtime=0))
    monkeypatch.setattr(core, "MAX_DB_BYTES", 1024)  # the file is smaller than this, its text is not
    result = registry.dispatch(SCAN, {"path": blob, "arch": "x64", "ssn_table_path": padded})
    assert code_of(result) == "analysis_failed" and "decompressed SSN database exceeds" in result["error"]["message"]


def test_scan_refuses_an_ssn_database_of_many_gzip_members_quickly(registry_for, tmp_path):
    """2 MB of empty gzip members used to cost quadratic copying (minutes); the member cap refuses it at once."""
    import time

    registry = registry_for()
    blob = write(tmp_path, "blob.bin", x64_stub(0xF))
    table = write(tmp_path, "members.json.gz", gzip.compress(b"", mtime=0) * 100_000)
    started = time.monotonic()
    result = registry.dispatch(SCAN, {"path": blob, "arch": "x64", "ssn_table_path": table})
    assert code_of(result) == "analysis_failed"
    assert "invalid gzip data: more than 64 gzip members" in result["error"]["message"]
    assert time.monotonic() - started < 30  # an algorithmic bound only, not a benchmark


def test_scan_rejects_an_ssn_table_dll_with_unusable_export_names(registry_for, tmp_path):
    registry = registry_for()
    blob = write(tmp_path, "blob.bin", x64_stub(0xF))
    image = ntdll_like([("NtMadeUp", UNKNOWN_SSN)], zw=False)
    at = image.index(b"NtMadeUp")
    damaged = image[:at + 4] + b"$" + image[at + 5:]  # "NtMa$eUp": a name the SSN database format refuses
    table = write(tmp_path, "damaged_ntdll.dll", damaged)
    result = registry.dispatch(SCAN, {"path": blob, "arch": "x64", "ssn_table_path": table})
    assert code_of(result) == "analysis_failed"
    assert "the SSN table of damaged_ntdll.dll cannot be used" in result["error"]["message"]


def test_scan_rejects_an_image_base_past_the_address_space(registry_for, tmp_path):
    registry = registry_for()
    path = write(tmp_path, "high.dll", build_pe(text=x64_stub(0xF), image_base=0xFFFFFFFFFFFFF000))
    result = registry.dispatch(SCAN, {"path": path})
    assert code_of(result) == "analysis_failed" and "address space" in result["error"]["message"]
    assert "0x10000000000000000" in result["error"]["message"]
    data = ok(registry.dispatch(SCAN, {"path": path, "base": "0x180000000"}))
    assert data["findings"]["items"][0]["address"] == "0x180001000"
    result = registry.dispatch(SCAN, {"path": path, "base": "0xfffffffffffff800"})
    assert code_of(result) == "invalid_input" and "address space" in result["error"]["message"]


def test_scan_reports_core_caps_as_truncation(registry_for, tmp_path, monkeypatch):
    registry = registry_for()
    scanner = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "scanner")
    errors = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "errors")

    def refuse(*args, **kwargs):
        raise errors.ParseError("more than 4000000 candidate stub positions; refusing to continue")

    monkeypatch.setattr(scanner, "scan_syscalls", refuse)
    result = registry.dispatch(SCAN, {"path": write(tmp_path, "blob.bin", x64_stub(0xF)), "arch": "x64"})
    assert ok(result)["findings"]["total"] == 0 and result["meta"]["truncated"] is True
    assert any("skipped 32 bytes at 0x0 (file)" in item for item in result["warnings"])


def test_scan_caps_the_findings_across_chunks(registry_for, tmp_path, monkeypatch):
    """The core's MAX_STUBS caps one chunk; the adapter stops after the chunk that reaches MAX_FINDINGS."""
    monkeypatch.setattr(adapter, "CHUNK_SIZE", 0x40)  # two stubs per chunk: 16 stubs make 8 chunks
    monkeypatch.setattr(adapter, "MAX_FINDINGS", 4)
    path = write(tmp_path, "blob.bin", b"".join(x64_stub(ssn) for ssn in range(16)))
    result = registry_for().dispatch(SCAN, {"path": path, "arch": "x64"})
    data = ok(result)
    assert 4 <= data["findings"]["total"] < 16 and result["meta"]["truncated"] is True
    assert any(item.startswith("stopped after ") for item in result["warnings"])
    assert [item["ssn"] for item in data["findings"]["items"]] == list(range(data["findings"]["total"]))


def test_scan_formats_only_the_returned_page(registry_for, tmp_path, monkeypatch):
    """Findings outside the requested page get no annotation or byte preview built for them."""
    formatted = []
    original = adapter._finding

    def counting(core, result, region):
        formatted.append(result.address)
        return original(core, result, region)

    monkeypatch.setattr(adapter, "_finding", counting)
    path = write(tmp_path, "blob.bin", b"".join(x64_stub(ssn) for ssn in range(16)))
    result = registry_for().dispatch(SCAN, {"path": path, "arch": "x64", "offset": 3, "limit": 2})
    page = ok(result)["findings"]
    assert page["total"] == 16 and page["returned"] == 2 and page["next_offset"] == 5
    assert [item["ssn"] for item in page["items"]] == [3, 4]
    assert formatted == [3 * 32, 4 * 32]


def test_scan_timeout(registry_for, tmp_path):
    path = write(tmp_path, "blob.bin", x64_stub(0xF))
    result = registry_for().dispatch(SCAN, {"path": path, "arch": "x64"}, deadline=time.monotonic() - 1)
    assert code_of(result) == "timeout"


def test_dedupe_prefers_known_ssns_and_confidence():
    core = SimpleNamespace(stubs=SimpleNamespace(KIND_HELLS_GATE="hells_gate", KIND_DYNAMIC="dynamic"))

    def finding(address, kind, confidence, size=8):
        return SimpleNamespace(address=address, kind=kind, confidence=confidence, instruction_bytes=bytes(size))

    region = object()
    items = [
        (finding(0x10, "dynamic", 0.7), region),
        (finding(0x10, "direct", 0.95), region),  # same address: the known SSN wins
        (finding(0x10, "direct", 0.9), region),  # same address, lower confidence: dropped
        (finding(0x14, "hells_gate", 0.85), region),  # overlaps the stub at 0x10 and ranks lower: dropped
        (finding(0x40, "hells_gate", 0.85, 32), region),
        (finding(0x48, "direct", 0.95), region),  # overlaps the resolver at 0x40 and ranks higher: replaces it
    ]
    kept = adapter._dedupe(core, items)
    assert [(item.address, item.kind, item.confidence) for item, _ in kept] == [(0x10, "direct", 0.95),
                                                                                 (0x48, "direct", 0.95)]


# ---------------------------------------------------------------------------
# syscall-resolver.scan_regions
# ---------------------------------------------------------------------------

def test_scan_regions(registry_for, tmp_path):
    analysis = {"arch": "x86_64", "regions": [
        {"address": "0x180001000", "data_hex": (x64_stub(0xF) + x64_stub(0x18)).hex()},
        {"address": 0x180005000, "data_hex": DYNAMIC_STUB.hex()},
    ]}
    result = registry_for().dispatch(SCAN_REGIONS, {"analysis": analysis, "limit": 10,
                                                    "ssn_table_path": database_file(tmp_path)})
    data = ok(result)
    assert data["arch"] == "x64"
    assert data["regions"] == [{"name": "region[0]", "address": "0x180001000", "size": 64, "file_offset": None},
                               {"name": "region[1]", "address": "0x180005000", "size": 10, "file_offset": None}]
    items = data["findings"]["items"]
    assert [(item["address"], item["name"], item["region"]) for item in items] == [
        ("0x180001000", "NtClose", "region[0]"), ("0x180001020", "NtAllocateVirtualMemory", "region[0]"),
        ("0x180005000", None, "region[1]")]
    assert all(item["file_offset"] is None for item in items)
    assert result["meta"]["analysis_source"] == "caller_supplied"
    assert [item["name"] for item in result["meta"]["inputs"]] == ["ssn_db.json"]  # the table is the only file


def test_scan_regions_rejects_bad_analysis(registry_for):
    registry = registry_for()
    bad = [
        {"arch": "x64", "regions": []},
        {"arch": "x64", "regions": [{"address": 0, "data_hex": ""}]},
        {"arch": "x64", "regions": [{"address": 0, "data_hex": "zz"}]},
        {"arch": "arm64", "regions": [{"address": 0, "data_hex": "c3"}]},
        {"arch": "x64", "regions": [{"address": 0, "data_hex": "c3", "name": "extra"}]},
    ]
    for analysis in bad:
        result = registry.dispatch(SCAN_REGIONS, {"analysis": analysis})
        assert code_of(result) == "invalid_input", analysis
        assert "$.analysis" in result["error"]["message"]
    overflow = {"arch": "x64", "regions": [{"address": "0xfffffffffffffff0", "data_hex": "00" * 32}]}
    result = registry.dispatch(SCAN_REGIONS, {"analysis": overflow})
    assert code_of(result) == "invalid_input" and "analysis.regions[0]" in result["error"]["message"]


def test_scan_regions_honest_empty_answer(registry_for):
    analysis = {"arch": "x86", "regions": [{"address": 0x401000, "data_hex": "5589e5c3"}]}
    result = registry_for().dispatch(SCAN_REGIONS, {"analysis": analysis})
    assert ok(result)["findings"]["total"] == 0
    assert result["warnings"] == ["no system-call stubs were found in the supplied bytes"]


# ---------------------------------------------------------------------------
# syscall-resolver.parse_ssn_table
# ---------------------------------------------------------------------------

def test_parse_ssn_table_of_an_ntdll_like_dll(registry_for, tmp_path):
    syscalls = [("NtAccessCheck", 0), ("NtWorkerFactoryWorkerReady", 1), ("NtAcceptConnectPort", 2),
                ("NtMapUserPhysicalPagesScatter", 3)]
    path = write(tmp_path, "ntdll.dll", ntdll_like(syscalls))
    result = registry_for().dispatch(PARSE, {"path": path, "limit": 3})
    data = ok(result)
    assert data["syscall_table_found"] is True and data["dll_name"] == "ntdll.dll"
    assert data["file_version"] is None and data["build_id"] == "ntdll-00000000-x64"
    assert data["numbering"] == "x64" and data["machine"] == "x64" and data["method"] == "stubs"
    assert data["decoded_stubs"] == 8 and data["stub_kinds"] == {"direct": 8}
    assert data["mismatches"] == {"total": 0, "items": []} and data["conflicts"] == {"total": 0, "items": []}
    assert "bundled_database" not in data  # the plugin bundles no SSN table to compare with
    assert data["ssns"]["items"] == [{"ssn": 0, "name": "NtAccessCheck"},
                                     {"ssn": 1, "name": "NtWorkerFactoryWorkerReady"},
                                     {"ssn": 2, "name": "NtAcceptConnectPort"}]
    assert data["ssns"]["total"] == 4 and result["meta"]["truncated"] is True and result["warnings"] == []


def test_parse_ssn_table_fills_gaps_and_names_the_build(registry_for, tmp_path):
    registry = registry_for()
    version = "10.0.26100.1"
    major, minor, build, revision = (int(part) for part in version.split("."))
    syscalls = [("NtAccessCheck", 0), ("NtWorkerFactoryWorkerReady", 1), ("NtAcceptConnectPort", 2)]
    image = bytearray(ntdll_like(syscalls, extra=version_block(major << 16 | minor, build << 16 | revision)))
    # Replace the third stub with a jump (as x64 NtQuerySystemTime): its SSN comes from the sorted Zw order.
    image[0x400 + 64:0x400 + 96] = b"\xe9" + u32(0x100) + bytes(27)
    dll = write(tmp_path, "ntdll.dll", bytes(image))
    data = ok(registry.dispatch(PARSE, {"path": dll}))
    assert data["file_version"] == version and data["build_id"] == version + "-x64"
    assert data["method"] == "stubs+sorted-zw" and data["filled_from_sorted"] == {
        "total": 1, "items": ["NtAcceptConnectPort"]}
    # the same DLL is an SSN table for the other tools, under that build id
    listed = ok(registry.dispatch(LIST_BUILDS, {"path": dll}))
    assert [item["build_id"] for item in listed["builds"]["items"]] == [version + "-x64"]
    resolved = ok(registry.dispatch(RESOLVE, {"path": dll, "ssns": [2], "build": "26100"}))
    assert resolved["ssns"][0]["name"] == "NtAcceptConnectPort"


def test_parse_ssn_table_reports_disagreements(registry_for, tmp_path):
    registry = registry_for()
    syscalls = [("NtAlpha", 0), ("NtBeta", 1), ("NtGamma", 2)]
    # .text order Gamma, Alpha, Beta: the sorted-Zw numbering contradicts every decoded stub.
    result = registry.dispatch(PARSE, {"path": write(tmp_path, "a.dll", ntdll_like(syscalls, positions=[2, 0, 1]))})
    data = ok(result)
    assert data["method"] == "stubs" and data["mismatches"]["total"] == 3
    assert {"name": "NtGamma", "sorted_ssn": 0, "stub_ssn": 2} in data["mismatches"]["items"]
    assert any("differs from their sorted-Zw position" in item for item in result["warnings"])
    clash = [("NtAlpha", 5), ("NtBeta", 5)]
    data = ok(registry.dispatch(PARSE, {"path": write(tmp_path, "b.dll", ntdll_like(clash, zw=False))}))
    assert data["conflicts"] == {"total": 1, "items": [{"ssn": 5, "kept": "NtAlpha", "dropped": "NtBeta"}]}


def test_parse_ssn_table_without_decodable_stubs(registry_for, tmp_path):
    image = bytearray(ntdll_like(KNOWN))
    for slot in range(len(KNOWN)):  # every stub hooked: only the sorted Zw order is left
        image[0x400 + 32 * slot:0x400 + 32 * slot + 5] = b"\xe9" + u32(0x100)
    result = registry_for().dispatch(PARSE, {"path": write(tmp_path, "hooked.dll", bytes(image))})
    data = ok(result)
    assert data["method"] == "sorted-zw" and data["decoded_stubs"] == 0 and data["ssns"]["total"] == 4
    assert any("address order of the Zw* exports alone" in item for item in result["warnings"])


def test_parse_ssn_table_of_a_wow64_dll(registry_for, tmp_path):
    data = ok(registry_for().dispatch(PARSE, {"path": write(tmp_path, "w.dll", ntdll_like(KNOWN, machine=0x14C))}))
    assert data["numbering"] == "wow64" and data["machine"] == "x86" and data["stub_kinds"] == {"wow64": 8}


def test_parse_ssn_table_of_a_non_syscall_pe(registry_for):
    result = registry_for().dispatch(PARSE, {"path": TINY_PE, "mapped": False})
    data = ok(result)
    assert data["syscall_table_found"] is False and data["method"] == "none" and data["ssns"]["total"] == 0
    assert any("it is not a system-call DLL" in item for item in result["warnings"])


def test_parse_ssn_table_rejects_bad_files(registry_for, tmp_path):
    registry = registry_for()
    corrupt_exports = build_pe(text=x64_stub(0), exports=[("NtAccessCheck", TEXT_RVA)], export_rva_override=0x90000)
    cases = {
        "empty.dll": (b"", "unsupported_binary"),
        "x.elf": (build_elf_header(), "unsupported_binary"),
        "garbage.bin": (bytes(range(256)) * 4, "unsupported_binary"),
        "arm64.dll": (build_pe(machine=0xAA64), "unsupported_binary"),
        "truncated.dll": (ntdll_like(KNOWN)[:0x60], "analysis_failed"),
        "exports.dll": (corrupt_exports, "analysis_failed"),
    }
    for name, (content, code) in cases.items():
        result = registry.dispatch(PARSE, {"path": write(tmp_path, name, content)})
        assert code_of(result) == code, (name, result["error"])
    result = registry.dispatch(PARSE, {"path": write(tmp_path, "e.dll", corrupt_exports)})
    assert "the export directory of e.dll cannot be parsed" in result["error"]["message"]


def test_oversized_pe_is_a_limit(registry_for, tmp_path, monkeypatch):
    registry = registry_for()
    pe_exports = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "pe_exports")
    monkeypatch.setattr(pe_exports, "MAX_PE_BYTES", 0x100)
    result = registry.dispatch(PARSE, {"path": write(tmp_path, "big.dll", ntdll_like(KNOWN))})
    assert code_of(result) == "limit_exceeded"


# ---------------------------------------------------------------------------
# syscall-resolver.resolve_syscalls / list_builds
# ---------------------------------------------------------------------------

def test_resolve_syscalls(registry_for, tmp_path):
    result = registry_for().dispatch(RESOLVE, {"path": database_file(tmp_path),
                                               "ssns": [0xF, "0x18", "24", UNKNOWN_SSN],
                                               "names": ["ZwClose", "NtNotASyscall"]})
    data = ok(result)
    assert data["numbering"] == "x64" and data["file"] == {"name": "ssn_db.json", "format": "raw"}
    assert data["database"]["selected_builds"] == 2 and data["database"]["sources"][0]["kind"] == "file"
    rows = data["ssns"]
    assert [row["name"] for row in rows] == ["NtClose", "NtAllocateVirtualMemory", "NtAllocateVirtualMemory", None]
    assert rows[0]["agreement"] == 1.0 and rows[0]["builds_considered"] == data["database"]["selected_builds"]
    assert rows[0]["names"][0]["build_count"] == rows[0]["builds_considered"]
    assert rows[3]["names"] == [] and rows[3]["names_total"] == 0 and rows[3]["agreement"] == 0.0
    names = data["names"]
    assert names[0]["canonical_name"] == "NtClose" and [item["ssn"] for item in names[0]["ssns"]] == [0xF]
    assert names[0]["ssns_total"] == 1
    assert names[1]["ssns"] == [] and names[1]["ssns_total"] == 0
    assert any("1 SSNs are not defined" in item for item in result["warnings"])
    assert any("1 names are not system calls" in item for item in result["warnings"])


def test_resolve_syscalls_with_filters(registry_for, tmp_path):
    registry = registry_for()
    table = database_file(tmp_path)
    build = ok(registry.dispatch(LIST_BUILDS, {"path": table, "numbering": "wow64"}))["builds"]["items"][0]["build_id"]
    data = ok(registry.dispatch(RESOLVE, {"path": table, "names": ["NtClose"], "numbering": "wow64", "build": build}))
    assert data["database"]["selected_builds"] == 1 and data["names"][0]["ssns"][0]["builds"] == [build]
    result = registry.dispatch(RESOLVE, {"path": table, "ssns": [1], "build": "99999"})
    assert code_of(result) == "invalid_input" and "matches build '99999'" in result["error"]["message"]


def test_resolve_syscalls_rejects_bad_queries(registry_for, tmp_path):
    registry = registry_for()
    table = database_file(tmp_path)
    assert "at least one SSN" in registry.dispatch(RESOLVE, {"path": table})["error"]["message"]
    assert code_of(registry.dispatch(RESOLVE, {"ssns": [1]})) == "invalid_input"  # the table file is required
    result = registry.dispatch(RESOLVE, {"path": table, "ssns": [0x10000]})
    assert code_of(result) == "invalid_input" and "16-bit" in result["error"]["message"]
    assert code_of(registry.dispatch(RESOLVE, {"path": table, "names": ["Nt Close"]})) == "invalid_input"
    assert code_of(registry.dispatch(RESOLVE, {"path": table, "ssns": [True]})) == "invalid_input"
    result = registry.dispatch(RESOLVE, {"path": table, "ssns": [1], "numbering": "x86"})
    assert code_of(result) == "invalid_input" and "no x86 SSN table exists in ssn_db.json" in result["error"]["message"]
    for name, content, code in (("not_syscalls.dll", build_pe(text=b"\xc3"), "invalid_input"),
                                ("table.elf", build_elf_header() + bytes(16), "unsupported_binary"),
                                ("broken.json", b"{broken", "analysis_failed")):
        result = registry.dispatch(RESOLVE, {"path": write(tmp_path, name, content), "ssns": [1]})
        assert code_of(result) == code, name
        assert result["error"]["message"].startswith("path: "), name


def test_resolve_syscalls_caps_the_ssns_of_a_name(registry_for, tmp_path, monkeypatch):
    registry = registry_for()
    builds = {f"10.0.{20000 + index}.1-x64": {"arch": "x64", "ssns": {str(index + 1): "NtMoving"}} for index in range(5)}
    table = database_file(tmp_path, {"format": "syscall-resolver.ssn-db", "version": 1, "builds": builds})
    monkeypatch.setattr(adapter, "MAX_NAMES", 2)
    data = ok(registry.dispatch(RESOLVE, {"path": table, "names": ["ZwMoving"]}))
    row = data["names"][0]
    assert row["ssns_total"] == 5 and [item["ssn"] for item in row["ssns"]] == [1, 2]
    assert row["ssns"][0] == {"ssn": 1, "build_count": 1, "builds": ["10.0.20000.1-x64"]}


def test_list_builds(registry_for, tmp_path):
    registry = registry_for()
    table = database_file(tmp_path)
    data = ok(registry.dispatch(LIST_BUILDS, {"path": table}))
    assert data["numbering"] is None and data["total_builds"] == data["builds"]["total"] == 3
    assert data["ambiguous_ssns"] == {"x64": 1, "wow64": 0, "x86": 0}
    assert data["file"] == {"name": "ssn_db.json", "format": "raw"}
    assert data["source"] == {"kind": "file", "name": "ssn_db.json", "builds": 3, "entries": 14,
                              "detail": "SSN database with 3 builds"}
    first = data["builds"]["items"][0]
    assert set(first) == {"build_id", "numbering", "entries", "source"} and first["entries"] > 0
    assert first["source"] == "synthetic"
    result = registry.dispatch(LIST_BUILDS, {"path": table, "numbering": "x64", "limit": 1})
    data = ok(result)
    assert data["builds"]["returned"] == 1 and data["builds"]["items"][0]["numbering"] == "x64"
    assert list(data["ambiguous_ssns"]) == ["x64"] and result["meta"]["truncated"] is (data["builds"]["total"] > 1)


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1; never on CI)
# ---------------------------------------------------------------------------

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def system_file(name: str) -> str:
    path = os.path.join(SYSTEM32, name)
    if not os.path.isfile(path):
        pytest.skip(f"{path} is not available on this machine")
    return path


@requires_real_binaries
@pytest.mark.real_binaries
def test_real_notepad_has_no_syscall_stubs(registry_for):
    registry = registry_for(SYSTEM32)
    notepad = system_file("notepad.exe")
    result = registry.dispatch(SCAN, {"path": notepad})
    data = ok(result)
    assert data["arch"] == "x64" and data["image"]["machine"] == "x64"
    assert any(region["name"] == ".text" for region in data["regions"])
    assert data["findings"]["total"] == 0
    table = ok(registry.dispatch(PARSE, {"path": notepad}))
    assert table["syscall_table_found"] is False and table["method"] == "none"


@requires_real_binaries
@pytest.mark.real_binaries
def test_real_cmd_has_no_syscall_stubs(registry_for):
    registry = registry_for(SYSTEM32)
    cmd = system_file("cmd.exe")
    result = registry.dispatch(SCAN, {"path": cmd})
    data = ok(result)
    assert data["arch"] == "x64" and data["image"]["image_base"] == "0x140000000"
    text = [region for region in data["regions"] if region["name"] == ".text"]
    assert text and text[0]["size"] > 0x10000 and text[0]["file_offset"] > 0
    assert data["findings"]["total"] == 0 and result["meta"]["truncated"] is False
    table = ok(registry.dispatch(PARSE, {"path": cmd}))
    assert table["syscall_table_found"] is False and table["build_id"].endswith("-x64")


@requires_real_binaries
@pytest.mark.real_binaries
def test_real_ntdll(registry_for):
    registry = registry_for(SYSTEM32)
    ntdll = system_file("ntdll.dll")
    data = ok(registry.dispatch(SCAN, {"path": ntdll, "limit": 5, "ssn_table_path": ntdll}))
    assert data["summary"]["findings"] > 300 and data["summary"]["by_kind"].get("direct", 0) > 300
    assert data["summary"]["resolved"] > 300
    table = ok(registry.dispatch(PARSE, {"path": ntdll, "limit": 1000}))
    assert table["syscall_table_found"] is True and table["dll_name"] == "ntdll.dll"
    names = {row["name"] for row in table["ssns"]["items"]}
    assert {"NtClose", "NtAllocateVirtualMemory", "NtCreateFile"} <= names
