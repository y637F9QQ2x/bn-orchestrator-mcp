"""driver-triage adapter tests (need a driver-triage checkout: BN_EXTENSIONS_PATH or the suite directory).

Every input is synthetic and built here: small PE32/PE32+ kernel-driver images with an import directory, a
``L"KmdfLibrary"`` component string, a ``WDF_BIND_INFO``, a ``{code, handler}`` IOCTL table and ``.pdata``.
Tests that read real system binaries are gated behind BN_ORCH_REAL_BINARIES.

The registry is built from this adapter's own tools (not ``Registry.discover``), so these tests do not
depend on which other adapters exist; ``tests/test_manifest.py`` checks discovery and the manifest.
"""

from __future__ import annotations

import glob
import json
import os
import struct
import sys
import time
from typing import Dict, List, Optional, Sequence, Union

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import driver_triage as dt
from bn_orchestrator.adapters.base import CallContext, StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import load_fragments
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS, TINY_PE
from realbin import requires_real_binaries, system_binaries

TOOL_NAMES = [
    "driver-triage.scan",
    "driver-triage.find_ioctl_tables",
    "driver-triage.decode_ioctl",
    "driver-triage.resolve_dispatch",
    "driver-triage.assess_risk",
]

ImportSpec = Dict[str, Sequence[Union[str, int]]]
DEFAULT_IMPORTS: ImportSpec = {
    "ntoskrnl.exe": ["IoCreateDevice", "MmMapIoSpace", "KeBugCheckEx", 5],
    "WDFLDR.SYS": ["WdfVersionBind"],
}
TABLE_CODES = (0x222003, 0x222007, 0x22200B)


# ---------------------------------------------------------------------------
# synthetic driver images
# ---------------------------------------------------------------------------

def build_driver(
    *,
    pe32_plus: bool = True,
    subsystem: int = 1,
    imports: Optional[ImportSpec] = None,
    kmdf: bool = True,
    table: bool = True,
    pdata: bool = True,
    image_base: Optional[int] = None,
    num_dirs: int = 16,
    import_rva: Optional[int] = None,
    section_count: Optional[int] = None,
) -> bytes:
    """A small, valid kernel-driver PE: .text (code), .rdata (imports, KMDF string, IOCTL table), .data
    (WDF_BIND_INFO), and .pdata (x64 runtime functions) when ``pdata``."""
    ps = 8 if pe32_plus else 4
    base = image_base if image_base is not None else (0x140000000 if pe32_plus else 0x10000)
    imports = DEFAULT_IMPORTS if imports is None else imports
    headers = bytearray(0x400)
    rdata = bytearray(0x600)
    data = bytearray(0x200)
    text = bytearray(0x200)
    pdata_bytes = bytearray(0x200)
    for function in range(4):
        text[0x10 * function] = 0xC3  # ret

    # import directory at .rdata + 0 (RVA 0x2000); thunks at +0x100; names at +0x200; one DLL name in the headers
    thunk_at, name_at = 0x100, 0x200
    descriptors = []
    for index, (dll, entries) in enumerate(imports.items()):
        if index == len(imports) - 1:
            dll_rva = 0x300  # inside the headers: exercises reads below SizeOfHeaders
            headers[0x300:0x300 + len(dll) + 1] = dll.encode() + b"\0"
        else:
            dll_rva = 0x2000 + name_at
            rdata[name_at:name_at + len(dll) + 1] = dll.encode() + b"\0"
            name_at += len(dll) + 1
        first = 0x2000 + thunk_at
        for entry in entries:
            if isinstance(entry, int):
                value = (1 << (8 * ps - 1)) | entry
            else:
                name_at += name_at & 1
                value = 0x2000 + name_at
                rdata[name_at:name_at + 2 + len(entry) + 1] = b"\0\0" + entry.encode() + b"\0"
                name_at += 2 + len(entry) + 1
            rdata[thunk_at:thunk_at + ps] = value.to_bytes(ps, "little")
            thunk_at += ps
        thunk_at += ps  # terminator
        descriptors.append(struct.pack("<IIIII", first, 0, 0, dll_rva, first))
    for index, descriptor in enumerate(descriptors):
        rdata[20 * index:20 * index + 20] = descriptor
    assert thunk_at <= 0x200 and name_at <= 0x400

    component = base + 0x2400
    if kmdf:
        rdata[0x400:0x400 + 24] = "KmdfLibrary\0".encode("utf-16-le")
        func_table = base + 0x3100
        if ps == 8:  # legacy x64 WDF_BIND_INFO (Size 0x30)
            struct.pack_into("<IIQIIIIQQ", data, 0, 0x30, 0, component, 1, 15, 0, 0x1BB, func_table, 0)
        else:  # legacy x86 WDF_BIND_INFO (Size 0x20)
            struct.pack_into("<IIIIIIII", data, 0, 0x20, component & 0xFFFFFFFF, 1, 15, 0, 0x1BB,
                             func_table & 0xFFFFFFFF, 0)
    if table:
        stride = 2 * ps
        for index, code in enumerate(TABLE_CODES):
            at = 0x480 + stride * index
            struct.pack_into("<I", rdata, at, code)
            rdata[at + ps:at + 2 * ps] = (base + 0x1010 + 0x10 * index).to_bytes(ps, "little")
    if pdata:
        for function in range(4):
            struct.pack_into("<III", pdata_bytes, 12 * function, 0x1000 + 0x10 * function, 0x1010 + 0x10 * function,
                             0x4100)

    sections = [
        (b".text", 0x1000, text, 0x60000020),
        (b".rdata", 0x2000, rdata, 0x40000040),
        (b".data", 0x3000, data, 0xC0000040),
    ]
    if pdata:
        sections.append((b".pdata", 0x4000, pdata_bytes, 0x40000040))
    directories = [(0, 0)] * 16
    directories[1] = (import_rva if import_rva is not None else 0x2000, 20 * (len(descriptors) + 1))
    if pdata:
        directories[3] = (0x4000, 48)
    dir_bytes = b"".join(struct.pack("<II", rva, size) for rva, size in directories)
    size_of_image = 0x1000 * (len(sections) + 1)
    if pe32_plus:
        optional = struct.pack(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, 0x200, 0x600, 0, 0x1000, 0x1000, base, 0x1000, 0x200,
            10, 0, 10, 0, 10, 0, 0, size_of_image, 0x400, 0, subsystem, 0x160, 0x40000, 0x1000, 0x100000, 0x1000, 0,
            num_dirs,
        ) + dir_bytes
        machine = 0x8664
    else:
        optional = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 14, 0, 0x200, 0x600, 0, 0x1000, 0x1000, 0x2000, base, 0x1000,
            0x200, 10, 0, 10, 0, 10, 0, 0, size_of_image, 0x400, 0, subsystem, 0x140, 0x40000, 0x1000, 0x100000,
            0x1000, 0, num_dirs,
        ) + dir_bytes
        machine = 0x14C
    coff = struct.pack("<HHIIIHH", machine, section_count if section_count is not None else len(sections), 0, 0, 0,
                       len(optional), 0x22)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x40)
    table_at = 0x40 + 4 + len(coff) + len(optional)
    headers[0x40:table_at] = b"PE\0\0" + coff + optional
    raw = 0x400
    body = b""
    for index, (name, rva, content, characteristics) in enumerate(sections):
        headers[table_at + 40 * index:table_at + 40 * index + 40] = struct.pack(
            "<8sIIIIIIHHI", name, len(content), rva, len(content), raw, 0, 0, 0, 0, characteristics)
        raw += len(content)
        body += bytes(content)
    return bytes(headers) + body


def write(tmp_path, name: str, content: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


# ---------------------------------------------------------------------------
# registries
# ---------------------------------------------------------------------------

@pytest.fixture
def dt_registry(tmp_path):
    """A registry of this adapter's tools whose plugin roots hold driver-triage (skips without it; fails on CI)."""

    def build(*extra_roots: str) -> Registry:
        if plugins.PluginManager(PLUGIN_ROOTS).package_dir(dt.PLUGIN_ID) is None:
            message = "plugin checkout not found: driver-triage (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        config = Config(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)) + extra_roots,
                        include_timing=False)
        plugins.configure(config.extension_paths)
        return Registry(dt.TOOLS, config)

    return build


@pytest.fixture
def reg(dt_registry):
    return dt_registry()


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


# ---------------------------------------------------------------------------
# tool specifications and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    assert [spec.name for spec in dt.TOOLS] == TOOL_NAMES
    requirements = {spec.name: spec.requirement for spec in dt.TOOLS}
    assert requirements == {
        "driver-triage.scan": "raw_bytes",
        "driver-triage.find_ioctl_tables": "raw_bytes",
        "driver-triage.decode_ioctl": "none",
        "driver-triage.resolve_dispatch": "bn_analysis",
        "driver-triage.assess_risk": "bn_analysis",
    }
    for spec in dt.TOOLS:
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object" and spec.data_schema["required"]
        assert spec.input_schema["additionalProperties"] is False
        assert len(spec.name) <= 40
        assert bool(spec.bn_sources) == (spec.requirement == "bn_analysis")
        if spec.requirement == "raw_bytes":
            assert "path" in spec.input_schema["required"]
        if spec.requirement == "bn_analysis":
            analysis = spec.input_schema["properties"]["analysis"]
            assert analysis["additionalProperties"] is False
            for field in analysis["properties"].values():
                assert field["description"]
                if field.get("type") == "array":
                    assert field["maxItems"] <= 20_000


def test_manifest_fragment_matches_the_tools():
    fragment = next(item for item in load_fragments() if item["plugin_id"] == "driver-triage")
    assert fragment["package"] == "driver_triage" and fragment["source"]["ref"] == "1.0.3"
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in dt.TOOLS}
    path = os.path.join(os.path.dirname(dt.__file__), "..", "manifest", "driver-triage.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw and json.loads(raw.decode("utf-8")) == fragment


def test_missing_plugin_still_lists_the_tools(tmp_path):
    registry = Registry(dt.TOOLS, Config(allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False))
    calls = {
        "driver-triage.scan": {"path": TINY_PE},
        "driver-triage.find_ioctl_tables": {"path": TINY_PE},
        "driver-triage.decode_ioctl": {"codes": [0x222003]},
        "driver-triage.resolve_dispatch": {"analysis": {"stores": []}},
        "driver-triage.assess_risk": {"analysis": {}},
    }
    for name, arguments in calls.items():
        assert registry.get(name) is not None
        assert code_of(registry.dispatch(name, arguments)) == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# driver-triage.scan
# ---------------------------------------------------------------------------

def test_scan_recognises_a_kmdf_driver(reg, tmp_path):
    path = write(tmp_path, "kmdf.sys", build_driver())
    result = reg.dispatch("driver-triage.scan", {"path": path})
    data = ok(result)
    assert data["pe"] == {
        "machine": "x64", "machine_id": "0x8664", "pe32_plus": True, "subsystem": "native", "subsystem_id": 1,
        "native_subsystem": True, "pointer_size": 8, "image_base": "0x140000000", "size_of_image": 0x5000,
        "sections": 4, "exception_directory": True,
    }
    assert data["driver"]["model"] == "kmdf" and data["driver"]["kernel"] is True
    kmdf = data["kmdf"]
    assert kmdf["bind_info_address"] == "0x140003000" and kmdf["version"] == "1.15.0"
    assert kmdf["func_count"] == 0x1BB and kmdf["functions_symbol"] == "WdfFunctions_01015"
    assert kmdf["func_table"] == "0x140003100" and kmdf["func_table_rva"] == "0x3100"
    assert kmdf["component"] == "0x140002400" and kmdf["extended"] is False and kmdf["component_strings_found"] == 1
    items = data["imports"]["items"]
    assert [(item["dll"], item["name"], item["ordinal"]) for item in items] == [
        ("ntoskrnl.exe", "IoCreateDevice", None), ("ntoskrnl.exe", "MmMapIoSpace", None),
        ("ntoskrnl.exe", "KeBugCheckEx", None), ("ntoskrnl.exe", None, 5), ("WDFLDR.SYS", "WdfVersionBind", None),
    ]
    assert [item["kernel_only"] for item in items] == [True, True, True, False, True]
    assert data["driver"]["kernel_only_imports"] == 4
    risk = data["import_risk"]
    assert risk["level"] == "medium" and risk["score"] > 0
    assert [(item["title"], item["severity"], item["category"]) for item in risk["findings"]] == [
        ("Imports MmMapIoSpace", "medium", "physical_memory")]
    assert any("driver-triage.resolve_dispatch" in item for item in result["warnings"])
    assert result["meta"]["truncated"] is False and result["meta"]["bytes_read"] == len(build_driver())


def test_scan_recognises_a_wdm_driver(reg, tmp_path):
    imports = {"ntoskrnl.exe": ["IoCreateDevice", "IofCompleteRequest"]}
    path = write(tmp_path, "wdm.sys", build_driver(kmdf=False, imports=imports))
    result = reg.dispatch("driver-triage.scan", {"path": path})
    data = ok(result)
    assert data["driver"]["model"] == "wdm" and data["kmdf"] is None
    assert data["driver"]["reasons"] == ["2 kernel-only import(s) such as IoCreateDevice", "PE subsystem NATIVE"]
    assert data["import_risk"] == {"level": "none", "score": 0, "findings": []}
    assert not any("WdfVersionBind" in item for item in result["warnings"])


def test_scan_wdf_import_without_bind_info(reg, tmp_path):
    result = reg.dispatch("driver-triage.scan", {"path": write(tmp_path, "nobind.sys", build_driver(kmdf=False))})
    data = ok(result)
    assert data["driver"]["model"] == "kmdf" and data["kmdf"] is None  # the core trusts the WdfVersionBind import
    assert any("WdfVersionBind is imported but no WDF_BIND_INFO" in item for item in result["warnings"])


def test_scan_of_a_32_bit_driver(reg, tmp_path):
    imports = {"hal.dll": ["HalGetBusDataByOffset"], "WDFLDR.SYS": ["WdfVersionBind"]}
    data = ok(reg.dispatch("driver-triage.scan", {"path": write(tmp_path, "x86.sys",
                                                                build_driver(pe32_plus=False, imports=imports))}))
    assert data["pe"]["machine"] == "x86" and data["pe"]["pointer_size"] == 4 and data["pe"]["pe32_plus"] is False
    assert data["kmdf"]["func_table"] == "0x13100" and data["driver"]["model"] == "kmdf"
    assert [item["name"] for item in data["imports"]["items"]] == ["HalGetBusDataByOffset", "WdfVersionBind"]


def test_scan_component_out_of_pointer_range_finds_no_binding(reg, tmp_path):
    # PE32 image based so high that the KMDF string lies above 4 GiB: no 32-bit pointer can reference it.
    path = write(tmp_path, "high.sys", build_driver(pe32_plus=False, image_base=0xFFFFF000, table=False))
    result = reg.dispatch("driver-triage.scan", {"path": path})
    data = ok(result)
    assert data["kmdf"] is None and data["pe"]["image_base"] == "0xfffff000"
    assert any("no WDF_BIND_INFO" in item for item in result["warnings"])


def test_scan_of_a_user_mode_image_is_not_a_driver(reg):
    data = ok(reg.dispatch("driver-triage.scan", {"path": TINY_PE}))
    assert data["driver"] == {"model": "unknown", "kernel": False, "reasons": [], "kernel_only_imports": 0}
    assert data["pe"]["subsystem"] == "windows_cui" and data["kmdf"] is None
    assert data["import_risk"] == {"level": "not_assessed", "score": 0, "findings": []}
    assert data["imports"]["total"] == 0


def test_scan_pages_the_imports(reg, tmp_path):
    path = write(tmp_path, "kmdf.sys", build_driver())
    result = reg.dispatch("driver-triage.scan", {"path": path, "offset": 1, "limit": 2})
    page = ok(result)["imports"]
    assert page["returned"] == 2 and page["total"] == 5 and page["next_offset"] == 3
    assert page["items"][0]["name"] == "MmMapIoSpace" and result["meta"]["truncated"] is True


def test_scan_import_list_cap(reg, tmp_path, monkeypatch):
    monkeypatch.setattr(dt, "MAX_IMPORTS", 2)
    result = reg.dispatch("driver-triage.scan", {"path": write(tmp_path, "kmdf.sys", build_driver())})
    assert ok(result)["imports"]["total"] == 2 and result["meta"]["truncated"] is True
    assert any("cut at 2 entries" in item for item in result["warnings"])


def test_scan_kmdf_budget(reg, tmp_path, monkeypatch):
    monkeypatch.setattr(dt, "WDF_TOTAL_BYTES", 0x300)
    result = reg.dispatch("driver-triage.scan", {"path": write(tmp_path, "kmdf.sys", build_driver())})
    assert ok(result)["kmdf"] is None and result["meta"]["truncated"] is True
    assert any("KMDF search stopped" in item for item in result["warnings"])


def test_scan_without_import_directory(reg, tmp_path):
    data = ok(reg.dispatch("driver-triage.scan", {"path": write(tmp_path, "nodirs.sys", build_driver(num_dirs=1))}))
    assert data["imports"]["total"] == 0 and data["pe"]["exception_directory"] is False


def test_scan_import_directory_running_past_the_file(reg, tmp_path):
    result = reg.dispatch("driver-triage.scan", {"path": write(tmp_path, "cut.sys",
                                                               build_driver(import_rva=0x2000 + 0x600 - 10))})
    assert ok(result)["imports"]["total"] == 0
    assert any("import directory runs past the end" in item for item in result["warnings"])


def test_scan_truncated_inside_a_section(reg, tmp_path):
    result = reg.dispatch("driver-triage.scan", {"path": write(tmp_path, "trunc.sys", build_driver()[:0x700])})
    data = ok(result)
    assert data["kmdf"] is None and data["imports"]["total"] == 0
    assert any("file ends inside section(s) .data, .pdata, .rdata" in item for item in result["warnings"])


@pytest.mark.parametrize("tool", ["driver-triage.scan", "driver-triage.find_ioctl_tables"])
@pytest.mark.parametrize(
    "name, content",
    [
        ("empty.sys", b""),
        ("garbage.sys", bytes(range(256)) * 4),
        ("x.elf", b"\x7fELF" + bytes(60)),
        ("dos.exe", b"MZ" + bytes(62)),
    ],
)
def test_wrong_formats_are_unsupported(reg, tmp_path, tool, name, content):
    result = reg.dispatch(tool, {"path": write(tmp_path, name, content)})
    assert code_of(result) == "unsupported_binary"


@pytest.mark.parametrize("tool", ["driver-triage.scan", "driver-triage.find_ioctl_tables"])
def test_damaged_pe_files_fail_analysis(reg, tmp_path, tool):
    bad_magic = bytearray(build_driver()[:0x400])
    bad_magic[0x40 + 24:0x40 + 26] = b"\x99\x99"
    cases = {
        "magic.sys": (bytes(bad_magic), "headers cannot be parsed: unknown optional header magic"),
        "table.sys": (build_driver()[:0x180], "section table is truncated"),
        "many.sys": (build_driver(section_count=3000), "declares 3000 sections"),
    }
    for name, (content, message) in cases.items():
        result = reg.dispatch(tool, {"path": write(tmp_path, name, content)})
        assert code_of(result) == "analysis_failed", name
        assert message in result["error"]["message"], name


def test_missing_file_is_reported(reg, tmp_path):
    result = reg.dispatch("driver-triage.scan", {"path": str(tmp_path / "absent.sys")})
    assert code_of(result) == "file_not_found"


# ---------------------------------------------------------------------------
# driver-triage.find_ioctl_tables
# ---------------------------------------------------------------------------

def test_find_ioctl_tables(reg, tmp_path):
    result = reg.dispatch("driver-triage.find_ioctl_tables", {"path": write(tmp_path, "kmdf.sys", build_driver())})
    data = ok(result)
    assert data["handler_check"] == "pdata" and data["pointer_size"] == 8
    assert data["sections_scanned"] == [".rdata", ".data", ".pdata"]
    table = data["tables"]["items"][0]
    assert data["tables"]["total"] == 1
    assert table["base"] == "0x140002480" and table["section"] == ".rdata" and table["stride"] == 16
    assert table["code_offset"] == 0 and table["device_type"] == "0x0022" and table["entry_count"] == 3
    assert [entry["code"] for entry in table["entries"]] == ["0x00222003", "0x00222007", "0x0022200b"]
    assert [entry["handler"] for entry in table["entries"]] == ["0x140001010", "0x140001020", "0x140001030"]
    assert table["entries"][0]["ctl_code"] == "CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)"
    assert table["entries"][0]["method"] == "METHOD_NEITHER" and table["entries"][0]["sdk_name"] is None
    assert any("medium confidence" in item for item in result["warnings"])


def test_find_ioctl_tables_min_run_and_no_tables(reg, tmp_path):
    path = write(tmp_path, "kmdf.sys", build_driver())
    result = reg.dispatch("driver-triage.find_ioctl_tables", {"path": path, "min_run": 4})
    assert ok(result)["tables"]["total"] == 0 and result["warnings"] == []
    clean = reg.dispatch("driver-triage.find_ioctl_tables", {"path": write(tmp_path, "none.sys",
                                                                            build_driver(table=False))})
    assert ok(clean)["tables"]["items"] == []


def test_find_ioctl_tables_without_pdata(reg, tmp_path):
    result = reg.dispatch("driver-triage.find_ioctl_tables",
                          {"path": write(tmp_path, "x86.sys", build_driver(pe32_plus=False, pdata=False))})
    data = ok(result)
    assert data["handler_check"] == "executable_sections" and data["pointer_size"] == 4
    assert [entry["handler"] for entry in data["tables"]["items"][0]["entries"]] == ["0x11010", "0x11020", "0x11030"]
    assert data["tables"]["items"][0]["stride"] == 8
    assert any("no usable .pdata" in item for item in result["warnings"])


def test_find_ioctl_tables_with_an_empty_pdata(reg, tmp_path):
    image = bytearray(build_driver())
    image[0xE00:0x1000] = bytes(0x200)  # .pdata present but every entry is zero
    result = reg.dispatch("driver-triage.find_ioctl_tables", {"path": write(tmp_path, "zero.sys", bytes(image))})
    assert ok(result)["handler_check"] == "executable_sections"


def test_find_ioctl_tables_budgets(reg, tmp_path, monkeypatch):
    path = write(tmp_path, "kmdf.sys", build_driver())
    monkeypatch.setattr(dt, "TABLE_REGION_BYTES", 0x100)
    result = reg.dispatch("driver-triage.find_ioctl_tables", {"path": path})
    assert ok(result)["tables"]["total"] == 0 and result["meta"]["truncated"] is True
    assert any("only the first 256 bytes of section .rdata" in item for item in result["warnings"])
    monkeypatch.setattr(dt, "TABLE_REGION_BYTES", 0x1000)
    monkeypatch.setattr(dt, "TABLE_TOTAL_BYTES", 0x700)
    result = reg.dispatch("driver-triage.find_ioctl_tables", {"path": path})
    assert ok(result)["sections_scanned"] == [".rdata"] and result["meta"]["truncated"] is True
    monkeypatch.setattr(dt, "TABLE_TOTAL_BYTES", 1 << 24)
    monkeypatch.setattr(dt, "TABLES_PER_SECTION", 1)
    result = reg.dispatch("driver-triage.find_ioctl_tables", {"path": path})
    assert ok(result)["tables"]["total"] == 1 and result["meta"]["truncated"] is True
    assert any("at least 1 candidate tables" in item for item in result["warnings"])


def test_find_ioctl_tables_pages(reg, tmp_path):
    result = reg.dispatch("driver-triage.find_ioctl_tables",
                          {"path": write(tmp_path, "kmdf.sys", build_driver()), "offset": 1})
    page = ok(result)["tables"]
    assert page["items"] == [] and page["total"] == 1 and result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# driver-triage.decode_ioctl
# ---------------------------------------------------------------------------

def test_decode_ioctl(reg):
    codes = [0x222003, "0x70000", "CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS)"]
    data = ok(reg.dispatch("driver-triage.decode_ioctl", {"codes": codes}))
    first, disk, text = data["items"]
    assert first["input"] == "0x00222003" and first["code"] == "0x00222003"
    assert first["device_type"] == 0x22 and first["device_name"] == "FILE_DEVICE_UNKNOWN" and first["function"] == 0x800
    assert first["method"] == 3 and first["method_name"] == "METHOD_NEITHER" and first["access_name"] == "FILE_ANY_ACCESS"
    assert first["vendor_function"] is True and first["confidence"] == "high" and first["symbol"] == "IOCTL_00222003"
    assert disk["input"] == "0x70000" and disk["known_names"] == ["IOCTL_DISK_GET_DRIVE_GEOMETRY"]
    assert disk["standard_range"] is True and disk["symbol"] == "IOCTL_DISK_GET_DRIVE_GEOMETRY"
    assert text["code"] == "0x00226004" and text["access_name"] == "FILE_READ_ACCESS"


def test_decode_ioctl_rejects_bad_codes(reg):
    result = reg.dispatch("driver-triage.decode_ioctl", {"codes": [1, "not a code"]})
    assert code_of(result) == "invalid_input" and "codes[1] is not a control code" in result["error"]["message"]
    assert result["error"]["details"] == {"path": "$.codes[1]"}
    for codes in ([0x100000000], [], ["x"] * 257, [1.5]):
        assert code_of(reg.dispatch("driver-triage.decode_ioctl", {"codes": codes})) == "invalid_input"


# ---------------------------------------------------------------------------
# driver-triage.resolve_dispatch
# ---------------------------------------------------------------------------

STORES = [
    {"member": "MajorFunction[0x0]", "value": "0x140001000", "address": "0x140005000"},
    {"member": "MajorFunction[IRP_MJ_CLOSE]", "value": "0x140001000"},
    {"member": "MajorFunction[ DEVICE_CONTROL ]", "value": 0x140001100},
    {"member": "MajorFunction[15]", "value": "0x140001100"},
    {"offset": 0x68, "value": "0x140001200", "address": "0x140005008"},
    {"member": "AddDevice", "value": "0x140001300"},
    {"member": "DriverUnload", "value": "0x140001210", "address": "0x140005010"},
    {"member": "DriverStartIo", "value": "0x140001400"},
    {"offset": 0x500, "value": "0x140009999"},
    {"offset": 0x10, "via_extension": True, "value": "0x140009998"},
]
FUNCTIONS = [{"address": "0x140001100", "name": "DispatchIoctl"}, {"address": "0x140001000", "name": "sub_140001000"}]


def resolve(reg, **arguments):
    return reg.dispatch("driver-triage.resolve_dispatch", arguments)


def test_resolve_dispatch(reg):
    result = resolve(reg, analysis={"stores": STORES, "functions": FUNCTIONS, "imports": ["IoCreateDevice"]})
    data = ok(result)
    assert [(e["major"], e["handler"], e["function_name"]) for e in data["entries"]] == [
        (0, "0x140001000", "sub_140001000"), (2, "0x140001000", "sub_140001000"),
        (14, "0x140001100", "DispatchIoctl"), (15, "0x140001100", "DispatchIoctl"),
    ]
    assert data["entries"][0]["store_address"] == "0x140005000" and data["entries"][1]["store_address"] is None
    assert [(h["address"], h["suggested_name"], h["majors"]) for h in data["handlers"]] == [
        ("0x140001000", "DispatchCreateClose", [0, 2]),
        ("0x140001100", "DispatchDeviceControlInternalDeviceControl", [14, 15]),
    ]
    assert data["control_handlers"] == [
        {"major": 14, "major_name": "IRP_MJ_DEVICE_CONTROL", "handler": "0x140001100"},
        {"major": 15, "major_name": "IRP_MJ_INTERNAL_DEVICE_CONTROL", "handler": "0x140001100"},
    ]
    assert data["unload"] == "0x140001210" and data["add_device"] == "0x140001300"
    assert data["start_io"] == "0x140001400" and data["fast_io_dispatch"] is None
    assert data["overwritten"]["items"] == [
        {"offset": 0x68, "member": "DriverUnload", "value": "0x140001200", "store_address": "0x140005008"}]
    assert data["stores"] == {"supplied": 10, "unrecognised": 2, "ignored": 2}
    assert data["driver_model"]["model"] == "wdm" and data["driver_model"]["kernel"] is True
    assert any("2 store(s) do not target" in item for item in result["warnings"])
    assert result["meta"]["analysis_source"] == "caller_supplied"


def test_resolve_dispatch_fill_loop_and_x86(reg):
    stores = [{"offset": 0x38, "fill": True, "value": "0x10001500"}, {"member": "MajorFunction[0xe]",
                                                                        "value": "0x10001100"},
              {"member": "DriverExtension->AddDevice", "value": "0x10001600"},
              {"member": "AddDevice", "value": "0x10001700", "address": 0x10002000}]
    result = resolve(reg, analysis={"stores": stores}, pointer_size=4)
    data = ok(result)
    assert data["pointer_size"] == 4 and len(data["entries"]) == 28
    fill = next(h for h in data["handlers"] if h["address"] == "0x10001500")
    assert fill["installed_by_fill"] is True and fill["suggested_name"] == "DispatchDefault"
    assert data["control_handlers"][1]["handler"] == "0x10001100" and data["add_device"] == "0x10001700"
    assert data["overwritten"]["items"][0]["member"] == "AddDevice"
    assert any("No imports were supplied" in item for item in result["warnings"])


def test_resolve_dispatch_empty_and_paging(reg):
    result = resolve(reg, analysis={"stores": []})
    data = ok(result)
    assert data["entries"] == [] and data["driver_model"]["model"] == "unknown"
    assert any("No stores were supplied" in item for item in result["warnings"])
    stores = [{"member": "DriverUnload", "value": 0x1000 + index, "address": 0x9000 + index} for index in range(5)]
    page = ok(resolve(reg, analysis={"stores": stores}, limit=2))["overwritten"]
    assert page["total"] == 4 and page["returned"] == 2 and page["next_offset"] == 2


@pytest.mark.parametrize(
    "store, message",
    [
        ({"value": 1}, "needs exactly one of 'member' and 'offset'"),
        ({"member": "DriverUnload", "offset": 0x68, "value": 1}, "needs exactly one of 'member' and 'offset'"),
        ({"member": "MajorFunction[0x30]", "value": 1}, "is not an IRP_MJ_* index"),
        ({"member": "MajorFunction[FROBNICATE]", "value": 1}, "is not an IRP_MJ_* index"),
        ({"member": "Bogus", "value": 1}, "'Bogus' is not a DRIVER_OBJECT member"),
        ({"member": "DriverUnload", "via_extension": True, "value": 1}, "only DRIVER_EXTENSION member"),
    ],
)
def test_resolve_dispatch_rejects_bad_stores(reg, store, message):
    result = resolve(reg, analysis={"stores": [{"member": "DriverUnload", "value": 2}, store]})
    assert code_of(result) == "invalid_input" and message in result["error"]["message"]
    assert result["error"]["details"]["path"] == "$.analysis.stores[1]"


def test_resolve_dispatch_schema_rejects_undeclared_data(reg):
    result = resolve(reg, analysis={"stores": [], "il": []})
    assert code_of(result) == "invalid_input" and "$.analysis" in result["error"]["message"]
    assert code_of(resolve(reg, analysis={"stores": []}, pointer_size=2)) == "invalid_input"


# ---------------------------------------------------------------------------
# driver-triage.assess_risk
# ---------------------------------------------------------------------------

RISK = {
    "handlers": [{"major": 14, "address": "0x140001100", "name": "DispatchIoctl"}],
    "ioctls": [{"code": "0x222003", "handler": "0x140001100", "major": 14}, {"code": 0x222004}],
    "imports": ["MmMapIoSpace", "ntoskrnl!__imp_ZwOpenProcess", "IoCreateDevice"],
    "intrinsics": [{"address": "0x140001800", "name": "__wrmsr", "function": "sub_140001800"}],
    "runtime_routines": ["MmCopyVirtualMemory"],
}


def assess(reg, analysis, **arguments):
    return reg.dispatch("driver-triage.assess_risk", dict(arguments, analysis=analysis))


def test_assess_risk(reg):
    result = assess(reg, RISK)
    data = ok(result)
    findings = data["findings"]["items"]
    by_category = {}
    for item in findings:
        by_category.setdefault(item["category"], []).append(item)
    neither = by_category["method_neither"][0]
    assert neither["severity"] == "high" and neither["ioctl"] == "0x00222003" and neither["address"] is None
    assert {item["ioctl"] for item in by_category["file_any_access"]} == {"0x00222003", "0x00222004"}
    assert by_category["physical_memory"][0]["title"] == "Imports MmMapIoSpace"
    assert by_category["process_control"][0]["title"] == "Imports ZwOpenProcess"
    assert by_category["process_memory"][0]["title"] == "Resolves MmCopyVirtualMemory at run time"
    assert "cpu_privileged" in by_category
    assert data["level"] == "high" and 0 < data["score"] <= 100
    assert data["ioctls_assessed"] == 2 and data["handlers_assessed"] == 1
    assert sum(data["counts"].values()) == len(findings) == data["findings"]["total"]
    assert any("mitigations in the handlers were not credited" in item for item in result["warnings"])


def test_assess_risk_internal_only_codes_and_paging(reg):
    analysis = {"handlers": [{"major": 15, "address": 0x2000, "framework": "wdm"}],
                "ioctls": [{"code": 0x222003, "handler": 0x2000, "major": 15}]}
    data = ok(assess(reg, analysis))
    internal = [item for item in data["findings"]["items"] if item["category"] == "internal_ioctl"]
    assert internal[0]["severity"] == "info" and internal[0]["ioctl"] == "0x00222003"
    assert "method_neither" not in {item["category"] for item in data["findings"]["items"]}
    result = assess(reg, RISK, limit=1)
    assert ok(result)["findings"]["returned"] == 1 and result["meta"]["truncated"] is True


def test_assess_risk_empty_analysis(reg):
    result = assess(reg, {})
    data = ok(result)
    assert data["level"] == "none" and data["score"] == 0 and data["findings"]["items"] == []
    assert any("supplied analysis is empty" in item for item in result["warnings"])


def test_assess_risk_rejects_inconsistent_data(reg):
    unknown = assess(reg, {"handlers": [], "ioctls": [{"code": 0x222003, "handler": "0x9999"}]})
    assert code_of(unknown) == "invalid_input"
    assert "0x9999 is not one of the supplied handlers" in unknown["error"]["message"]
    assert unknown["error"]["details"] == {"path": "$.analysis.ioctls[0]"}
    wide = assess(reg, {"ioctls": [{"code": "0x100000000"}]})
    assert code_of(wide) == "invalid_input" and "is not a 32-bit control code" in wide["error"]["message"]
    framework = assess(reg, {"handlers": [{"major": 14, "address": 1, "framework": "wdf"}]})
    assert code_of(framework) == "invalid_input"


# ---------------------------------------------------------------------------
# hardening: delay-load imports, mapping precedence, bounded work, pointer runs, store accounting
# ---------------------------------------------------------------------------

OPTIONAL_AT = 0x40 + 4 + 20  # optional header of build_driver images
RDATA_FILE = 0x600  # file offset of .rdata (RVA 0x2000)


def with_delay_imports(image: bytes, *, pe32_plus: bool = True, by_va: bool = False, base: int = 0x140000000,
                       directory_rva: int = 0x2500, low_name: bool = False) -> bytes:
    """``image`` plus a delay-load import directory in the free tail of .rdata: ext.sys!ZwLoadDriver, ordinal 7."""
    ps = 8 if pe32_plus else 4
    out = bytearray(image)
    shift = base if by_va else 0

    def put(rva: int, blob: bytes) -> None:
        out[RDATA_FILE + rva - 0x2000:RDATA_FILE + rva - 0x2000 + len(blob)] = blob

    name_value = (0x2560 + shift) if not low_name else 0x10
    thunks = name_value.to_bytes(ps, "little") + ((1 << (8 * ps - 1)) | 7).to_bytes(ps, "little") + bytes(ps)
    put(0x2540, thunks)
    put(0x2560, b"\0\0ZwLoadDriver\0")
    put(0x2580, b"ext.sys\0")
    put(0x2500, struct.pack("<IIIIIIII", 0 if by_va else 1, 0x2580 + shift, 0, 0x2540 + shift, 0x2540 + shift,
                            0, 0, 0) + bytes(32))
    directories = OPTIONAL_AT + (112 if pe32_plus else 96)
    struct.pack_into("<II", out, directories + 13 * 8, directory_rva, 64)
    return bytes(out)


def test_scan_reads_delay_load_imports(reg, tmp_path):
    imports = {"ntoskrnl.exe": ["IoCreateDevice"]}
    path = write(tmp_path, "delay.sys", with_delay_imports(build_driver(kmdf=False, table=False, imports=imports)))
    result = reg.dispatch("driver-triage.scan", {"path": path})
    data = ok(result)
    rows = [(i["dll"], i["name"], i["ordinal"], i["delay_load"], i["kernel_only"]) for i in data["imports"]["items"]]
    assert rows == [("ntoskrnl.exe", "IoCreateDevice", None, False, True), ("ext.sys", "ZwLoadDriver", None, True, False),
                    ("ext.sys", None, 7, True, False)]
    assert [f["title"] for f in data["import_risk"]["findings"]] == ["Imports ZwLoadDriver"]


def test_scan_reads_version_1_delay_descriptors(reg, tmp_path):
    imports = {"ntoskrnl.exe": ["IoCreateDevice"]}
    image = with_delay_imports(build_driver(pe32_plus=False, kmdf=False, table=False, pdata=False, imports=imports),
                               pe32_plus=False, by_va=True, base=0x10000)
    data = ok(reg.dispatch("driver-triage.scan", {"path": write(tmp_path, "v1.sys", image)}))
    assert [(i["name"], i["ordinal"]) for i in data["imports"]["items"] if i["delay_load"]] == [("ZwLoadDriver", None),
                                                                                                 (None, 7)]
    low = with_delay_imports(build_driver(pe32_plus=False, kmdf=False, table=False, pdata=False, imports=imports),
                             pe32_plus=False, by_va=True, base=0x10000, low_name=True)
    data = ok(reg.dispatch("driver-triage.scan", {"path": write(tmp_path, "low.sys", low)}))
    assert [(i["name"], i["ordinal"]) for i in data["imports"]["items"] if i["delay_load"]] == [(None, None), (None, 7)]


def test_scan_delay_directory_running_past_the_file(reg, tmp_path):
    image = with_delay_imports(build_driver(kmdf=False, table=False), directory_rva=0x2600 - 10)
    result = reg.dispatch("driver-triage.scan", {"path": write(tmp_path, "cutdelay.sys", image)})
    assert not any(item["delay_load"] for item in ok(result)["imports"]["items"])
    assert any("delay-load import directory runs past the end" in item for item in result["warnings"])


def test_sections_take_precedence_over_oversized_headers(reg, tmp_path):
    image = bytearray(build_driver())
    struct.pack_into("<I", image, OPTIONAL_AT + 60, 0x10000)  # SizeOfHeaders spanning every section RVA
    data = ok(reg.dispatch("driver-triage.scan", {"path": write(tmp_path, "hdr.sys", bytes(image))}))
    assert [item["name"] for item in data["imports"]["items"]] == ["IoCreateDevice", "MmMapIoSpace", "KeBugCheckEx",
                                                                   None, "WdfVersionBind"]
    assert data["kmdf"]["bind_info_address"] == "0x140003000"


def test_overlapping_sections_are_looked_up(reg, tmp_path):
    plugins.configure(PLUGIN_ROOTS)
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir(dt.PLUGIN_ID) is None:
        pytest.skip("plugin checkout not found: driver-triage")
    pe = plugins.import_core(dt.PLUGIN_ID, dt.PACKAGE, "pe")
    image = bytearray(build_driver())
    table_at = OPTIONAL_AT + struct.unpack_from("<H", image, 0x40 + 4 + 16)[0]
    struct.pack_into("<I", image, table_at + 8, 0x3000)  # .text VirtualSize now spans .rdata and part of .data
    raw = bytes(image)
    pe_image = dt._PeImage(raw, pe.parse_pe_header(raw), "overlap.sys")
    assert pe_image._section_at(0x2800).name == ".text"  # past .rdata's end: the longer, earlier section holds it
    assert pe_image._section_at(0x2100).name == ".rdata"
    assert pe_image._section_at(0x9000) is None and pe_image.read_rva(-1, 4) == b""
    assert pe_image.read_rva(0x2800, 4) == b""  # inside .text's span but beyond its file bytes
    assert pe_image.read_rva(0x9000, 4) == b"" and pe_image.c_string(0) is None


def test_section_bytes_are_views_of_the_file_not_copies(reg):
    """Sections that all point at one large raw range must not multiply the file in memory (up to 2048 sections):
    each section's bytes are a view of the file, and only the bounded reads become bytes."""
    plugins.configure(PLUGIN_ROOTS)
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir(dt.PLUGIN_ID) is None:
        pytest.skip("plugin checkout not found: driver-triage")
    pe = plugins.import_core(dt.PLUGIN_ID, dt.PACKAGE, "pe")
    raw = build_driver()
    pe_image = dt._PeImage(raw, pe.parse_pe_header(raw), "views.sys")
    assert pe_image.sections and all(isinstance(section.data, memoryview) and section.data.obj is raw
                                     for section in pe_image.sections)
    rdata = next(section for section in pe_image.sections if section.name == ".rdata")
    assert bytes(rdata.data) == raw[rdata.raw_offset:rdata.raw_offset + len(rdata.data)]
    read = pe_image.read_rva(0x2400, 24)
    assert type(read) is bytes and read == "KmdfLibrary\0".encode("utf-16-le")


def test_import_loops_check_the_deadline(reg, tmp_path, monkeypatch):
    monkeypatch.setattr(dt, "CHECK_EVERY", 1)
    data = ok(reg.dispatch("driver-triage.scan", {"path": write(tmp_path, "kmdf.sys", build_driver())}))
    assert data["imports"]["total"] == 5


def test_scan_kmdf_component_cap(reg, tmp_path, monkeypatch):
    monkeypatch.setattr(dt, "MAX_COMPONENTS", 0)
    result = reg.dispatch("driver-triage.scan", {"path": write(tmp_path, "kmdf.sys", build_driver())})
    assert ok(result)["kmdf"] is None and result["meta"]["truncated"] is True
    assert any("only the first 0 were tried" in item for item in result["warnings"])


def test_find_ioctl_tables_discards_pointer_runs_64(reg, tmp_path):
    base = 0x180000000  # pointers 0x18000200x: their low halves 0x8000200x look like vendor IOCTLs
    image = bytearray(build_driver(image_base=base))
    for index in range(3):
        struct.pack_into("<QQ", image, RDATA_FILE + 0x500 + 16 * index, base + 0x2000 + 0x10 * index,
                         base + 0x1010 + 0x10 * index)
    result = reg.dispatch("driver-triage.find_ioctl_tables", {"path": write(tmp_path, "ptr64.sys", bytes(image))})
    data = ok(result)
    assert data["pointer_runs_rejected"] == 1
    assert [t["base"] for t in data["tables"]["items"]] == ["0x180002480"]  # the genuine table survives
    assert any("really pointers into the image" in item for item in result["warnings"])


def test_find_ioctl_tables_discards_pointer_runs_32(reg, tmp_path):
    image = bytearray(build_driver(pe32_plus=False, pdata=False, table=False))
    for index in range(3):
        struct.pack_into("<II", image, RDATA_FILE + 0x500 + 8 * index, 0x11000 + 0x10 * index, 0x11010 + 0x10 * index)
    data = ok(reg.dispatch("driver-triage.find_ioctl_tables", {"path": write(tmp_path, "ptr32.sys", bytes(image))}))
    assert data["pointer_runs_rejected"] == 1 and data["tables"]["total"] == 0
    genuine = ok(reg.dispatch("driver-triage.find_ioctl_tables",
                              {"path": write(tmp_path, "x86.sys", build_driver(pe32_plus=False, pdata=False))}))
    assert genuine["pointer_runs_rejected"] == 0 and genuine["tables"]["total"] == 1


def test_find_ioctl_tables_partial_slot_is_not_a_pointer_run():
    class Entry:
        address = 0x1004

    class Table:
        entries = (Entry(),)

    class Header:
        size_of_image = 0x1000

    image = dt._PeImage.__new__(dt._PeImage)
    image.pointer_size, image.image_base = 8, 0x1000
    assert dt._pointer_run(Table(), b"\0" * 8, 0x1000, image, Header(), lambda value: True) is False


def test_find_ioctl_tables_skips_sections_beyond_the_address_space(reg, tmp_path):
    path = write(tmp_path, "high64.sys", build_driver(image_base=0xFFFFFFFFFFFFF000, kmdf=False, table=False))
    result = reg.dispatch("driver-triage.find_ioctl_tables", {"path": path})
    data = ok(result)
    assert data["sections_scanned"] == [] and data["tables"]["total"] == 0
    assert any("beyond the 64-bit address space" in item for item in result["warnings"])
    assert ok(reg.dispatch("driver-triage.scan", {"path": path}))["kmdf"] is None


def test_resolve_dispatch_fill_at_any_offset_is_used(reg):
    data = ok(resolve(reg, analysis={"stores": [{"offset": 0x500, "fill": True, "value": "0x140001500"}]}))
    assert len(data["entries"]) == 28 and data["stores"] == {"supplied": 1, "unrecognised": 0, "ignored": 0}


def test_resolve_dispatch_counts_stores_the_table_ignores(reg):
    stores = [{"member": "DriverInit", "value": "0x140001000"}, {"member": "MajorFunction[0xe]", "value": 0},
              {"member": "DriverUnload", "value": "0x140001200"}, {"offset": 0x500, "value": "0x140001300"}]
    result = resolve(reg, analysis={"stores": stores})
    data = ok(result)
    assert data["stores"] == {"supplied": 4, "unrecognised": 1, "ignored": 3}
    assert data["entries"] == [] and data["unload"] == "0x140001200"
    assert any("2 store(s) were ignored because they store zero" in item for item in result["warnings"])


@pytest.mark.parametrize("field", ["value", "address"])
def test_resolve_dispatch_rejects_values_wider_than_the_pointer(reg, field):
    store = {"member": "DriverUnload", "value": "0x10001000", field: "0x140001000"}
    result = resolve(reg, analysis={"stores": [store]}, pointer_size=4)
    assert code_of(result) == "invalid_input" and "does not fit a 4-byte pointer" in result["error"]["message"]
    assert result["error"]["details"]["path"] == "$.analysis.stores[0]"


def test_assess_risk_ignores_non_control_handlers(reg):
    result = assess(reg, {"handlers": [{"major": 0, "address": 0x1000}, {"major": 14, "address": 0x2000}]})
    data = ok(result)
    assert data["handlers_assessed"] == 1
    assert any("Handlers of IRP_MJ_CREATE receive no control codes" in item for item in result["warnings"])


def test_handler_deadline_becomes_a_timeout(reg, tmp_path):
    path = write(tmp_path, "kmdf.sys", build_driver())
    result = reg.dispatch("driver-triage.scan", {"path": path}, deadline=time.monotonic() - 1)
    assert code_of(result) == "timeout"


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows system binaries")
def test_real_user_mode_binaries_are_not_drivers(dt_registry):
    binaries = [path for path in system_binaries() if path.lower().endswith(".exe")]
    if not binaries:
        pytest.skip("no Windows executables found")
    registry = dt_registry(*sorted({os.path.dirname(path) for path in binaries}))
    for path in binaries:
        data = ok(registry.dispatch("driver-triage.scan", {"path": path}))
        assert data["pe"]["machine"] in ("x64", "arm64", "x86")
        assert data["driver"]["model"] == "unknown" and data["kmdf"] is None
        assert data["import_risk"]["level"] == "not_assessed" and data["imports"]["total"] > 0
        assert ok(registry.dispatch("driver-triage.find_ioctl_tables", {"path": path}))["handler_check"] == "pdata"


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows system drivers")
def test_real_drivers_are_recognised(dt_registry):
    root = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers")
    drivers = sorted(glob.glob(os.path.join(root, "*.sys")))[:40]
    if not drivers:
        pytest.skip("no system drivers found")
    registry = dt_registry(os.path.realpath(root))
    models: List[str] = []
    for path in drivers:
        result = registry.dispatch("driver-triage.scan", {"path": os.path.realpath(path)})
        if not result["ok"]:  # an access-restricted driver file is not a defect of the adapter
            assert result["error"]["code"] in ("access_denied", "file_not_found"), result["error"]
            continue
        models.append(result["data"]["driver"]["model"])
        tables = registry.dispatch("driver-triage.find_ioctl_tables", {"path": os.path.realpath(path)})
        assert tables["ok"] is True, tables["error"]
    assert models and all(model in ("wdm", "kmdf") for model in models)


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows system binaries")
def test_real_notepad_and_cmd(dt_registry):
    system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    paths = [os.path.realpath(os.path.join(system32, name)) for name in ("notepad.exe", "cmd.exe")]
    paths = [path for path in paths if os.path.isfile(path)]
    if not paths:
        pytest.skip("notepad.exe / cmd.exe not found")
    registry = dt_registry(*sorted({os.path.dirname(path) for path in paths}))
    for path in paths:
        result = registry.dispatch("driver-triage.scan", {"path": path, "limit": 5000})
        data = ok(result)
        assert data["pe"]["subsystem"] in ("windows_gui", "windows_cui") and data["pe"]["native_subsystem"] is False
        assert data["driver"] == {"model": "unknown", "kernel": False, "reasons": [], "kernel_only_imports": 0}
        assert data["kmdf"] is None and data["import_risk"]["level"] == "not_assessed"
        items = data["imports"]["items"]
        assert data["imports"]["total"] == len(items) > 50 and result["meta"]["truncated"] is False
        assert all(item["dll"].lower().endswith((".dll", ".drv")) for item in items)
        assert any(item["delay_load"] for item in items) and any(not item["delay_load"] for item in items)
        assert all(item["name"] or item["ordinal"] is not None for item in items)
        assert not any(item["kernel_only"] for item in items)
        tables = ok(registry.dispatch("driver-triage.find_ioctl_tables", {"path": path}))
        assert tables["handler_check"] == "pdata" and tables["tables"]["total"] == 0
        assert ".rdata" in tables["sections_scanned"] and ".text" not in tables["sections_scanned"]


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows system drivers")
def test_real_driver_tables_are_not_pointer_arrays(dt_registry):
    root = os.path.realpath(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers"))
    drivers = sorted(glob.glob(os.path.join(root, "*.sys")))[:120]
    if not drivers:
        pytest.skip("no system drivers found")
    registry = dt_registry(root)
    for path in drivers:
        result = registry.dispatch("driver-triage.find_ioctl_tables", {"path": path, "limit": 200})
        if not result["ok"]:
            assert result["error"]["code"] in ("access_denied", "file_not_found"), result["error"]
            continue
        data = result["data"]
        assert data["pointer_runs_rejected"] >= 0
        for table in data["tables"]["items"]:
            codes = [int(entry["code"], 16) for entry in table["entries"]]
            assert len(set(codes)) == len(codes) and len({code >> 16 for code in codes}) == 1
            assert all(entry["handler"] is not None for entry in table["entries"])


def test_find_ioctl_tables_honours_cancellation_inside_a_section_scan(reg, tmp_path, monkeypatch):
    """The core's table scan polls the call's deadline/cancel check: one section scan cannot outlive the call."""
    path = write(tmp_path, "kmdf.sys", build_driver())
    tables_core = plugins.import_core(dt.PLUGIN_ID, dt.PACKAGE, "tables")
    real_scan = tables_core.scan_ioctl_tables
    inside = {"scan": False}

    def scan(*args, **kwargs):
        inside["scan"] = True
        try:
            return real_scan(*args, **kwargs)
        finally:
            inside["scan"] = False

    real_check = CallContext.check

    def check(self):
        if inside["scan"]:  # cancelled while the core scans one section
            self.cancel_event.set()
        real_check(self)

    monkeypatch.setattr(tables_core, "scan_ioctl_tables", scan)
    monkeypatch.setattr(CallContext, "check", check)
    assert code_of(reg.dispatch("driver-triage.find_ioctl_tables", {"path": path})) == "cancelled"


def test_scan_passes_the_check_to_the_kmdf_search(reg, tmp_path, monkeypatch):
    path = write(tmp_path, "kmdf.sys", build_driver())
    wdf = plugins.import_core(dt.PLUGIN_ID, dt.PACKAGE, "wdf")
    seen: Dict[str, List[object]] = {"find_utf16_string": [], "scan_wdf_bind_info": []}
    for name in seen:
        real = getattr(wdf, name)

        def spy(*args, _real=real, _name=name, **kwargs):
            seen[_name].append(kwargs.get("check"))
            return _real(*args, **kwargs)

        monkeypatch.setattr(wdf, name, spy)
    assert ok(reg.dispatch("driver-triage.scan", {"path": path}))["kmdf"]["bind_info_address"] == "0x140003000"
    for name, checks in seen.items():
        assert checks and all(callable(item) for item in checks), name


def test_scan_ignores_a_bind_info_beyond_the_address_space(reg, tmp_path):
    """The KMDF string fits the 64-bit address space but the WDF_BIND_INFO lies past 2**64: no internal error."""
    base = (1 << 64) - 0x3100  # .data (RVA 0x3000) starts 0x100 below 2**64; its offset 0x100 is at 2**64
    image = bytearray(build_driver(image_base=base, kmdf=False, table=False))
    image[RDATA_FILE + 0x400:RDATA_FILE + 0x400 + 24] = "KmdfLibrary\0".encode("utf-16-le")
    data_file = RDATA_FILE + 0x600  # file offset of .data (RVA 0x3000)
    struct.pack_into("<IIQIIIIQQ", image, data_file + 0x100, 0x30, 0, base + 0x2400, 1, 15, 0, 0x1BB, base + 0x3000,
                     0)
    result = reg.dispatch("driver-triage.scan", {"path": write(tmp_path, "wrap.sys", bytes(image))})
    data = ok(result)
    assert data["kmdf"] is None and data["pe"]["image_base"] == hex(base)
    assert any("no WDF_BIND_INFO" in item for item in result["warnings"])


def test_find_ioctl_tables_keeps_genuine_tables_of_a_low_based_x64_image(reg, tmp_path):
    """Zero-extended codes of an x64 image based below 4 GiB fall inside the image range: they are not pointers."""
    base = 0x10000
    image = bytearray(build_driver(image_base=base, kmdf=False))
    struct.pack_into("<I", image, OPTIONAL_AT + 56, 0x300000)  # SizeOfImage: the image spans the codes 0x2220xx
    result = reg.dispatch("driver-triage.find_ioctl_tables", {"path": write(tmp_path, "low64.sys", bytes(image))})
    data = ok(result)
    assert data["handler_check"] == "pdata" and data["pointer_runs_rejected"] == 0
    assert [t["base"] for t in data["tables"]["items"]] == ["0x12480"]
    assert [e["code"] for e in data["tables"]["items"][0]["entries"]] == ["0x00222003", "0x00222007", "0x0022200b"]


def test_is_executable_va_matches_the_section_table_without_walking_it(reg, monkeypatch):
    plugins.configure(PLUGIN_ROOTS)
    pe = plugins.import_core(dt.PLUGIN_ID, dt.PACKAGE, "pe")
    image = bytearray(build_driver(pdata=False))
    table_at = OPTIONAL_AT + struct.unpack_from("<H", image, 0x40 + 4 + 16)[0]
    extra = [(0x8000, 0x800, 0x60000020), (0x8400, 0x1000, 0x20000000), (0xA000, 0x100, 0x40000040),
             (0xC000, 0x0, 0x00000020), (0xD000, 0x200, 0x00000020)]
    for index, (rva, size, characteristics) in enumerate(extra, start=3):
        struct.pack_into("<8sIIIIIIHHI", image, table_at + 40 * index, b".x", size, rva, 0, 0, 0, 0, 0, 0,
                         characteristics)
    struct.pack_into("<H", image, 0x40 + 4 + 2, 3 + len(extra))
    raw = bytes(image)
    pe_image = dt._PeImage(raw, pe.parse_pe_header(raw), "spans.sys")
    base = pe_image.image_base
    probes = [base + rva for rva in (-1, 0, 0xFFF, 0x1000, 0x11FF, 0x1200, 0x2000, 0x7FFF, 0x8000, 0x87FF, 0x8800,
                                     0x93FF, 0x9400, 0xA000, 0xC000, 0xD000, 0xD1FF, 0xD200)]
    expected = [any(s.executable and s.contains(va - base) for s in pe_image.sections) for va in probes]
    assert expected == [False, False, False, True, True, False, False, False, True, True, True, True, False, False,
                        False, True, True, False]
    walks = {"count": 0}
    real_contains = dt._Section.contains

    def contains(self, rva):
        walks["count"] += 1
        return real_contains(self, rva)

    monkeypatch.setattr(dt._Section, "contains", contains)
    assert [pe_image.is_executable_va(va) for va in probes] == expected
    assert walks["count"] == 0  # one bisect per call, not a walk over up to MAX_SECTIONS sections


def test_find_ioctl_tables_caps_listed_entries(reg, tmp_path):
    path = write(tmp_path, "kmdf.sys", build_driver())
    result = reg.dispatch("driver-triage.find_ioctl_tables", {"path": path, "max_entries": 2})
    table = ok(result)["tables"]["items"][0]
    assert table["entry_count"] == 3 and len(table["entries"]) == 2 and table["entries_truncated"] is True
    assert result["meta"]["truncated"] is True and any("raise max_entries" in item for item in result["warnings"])
    full = ok(reg.dispatch("driver-triage.find_ioctl_tables", {"path": path}))["tables"]["items"][0]
    assert full["entries_truncated"] is False and len(full["entries"]) == 3
    assert code_of(reg.dispatch("driver-triage.find_ioctl_tables", {"path": path, "max_entries": 0})) == "invalid_input"
