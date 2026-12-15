"""com-guid-resolver adapter tests.

They need a com-guid-resolver checkout (``BN_EXTENSIONS_PATH`` or the suite directory around this repository): a
missing checkout skips them locally and fails them on CI (``BN_ORCH_REQUIRE_PLUGINS``).  The registry holds only
this adapter's tools, so the tests do not depend on which other adapters exist.  Every input is synthetic and built
here; the tests that read real system binaries are gated behind ``BN_ORCH_REAL_BINARIES``.
"""

from __future__ import annotations

import json
import os
import struct
import sys
import uuid

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import com_guid_resolver as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, NONE, RAW_BYTES, CallContext, StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry

from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REPO_ROOT, REQUIRE_PLUGINS
from realbin import requires_real_binaries

TOOLS = {
    "com-guid-resolver.find_guids": RAW_BYTES,
    "com-guid-resolver.resolve_guids": NONE,
    "com-guid-resolver.find_names": NONE,
    "com-guid-resolver.list_methods": NONE,
    "com-guid-resolver.find_string_guids": BN_ANALYSIS,
    "com-guid-resolver.resolve_calls": BN_ANALYSIS,
}

IID_IWBEMLOCATOR = "{DC12A687-737F-11CF-884D-00AA004B2E24}"
CLSID_WBEMLOCATOR = "{4590F811-1D3A-11D0-891F-00AA004B2E24}"
IID_IUNKNOWN = "{00000000-0000-0000-C000-000000000046}"
IID_IDISPATCH = "{00020400-0000-0000-C000-000000000046}"
IID_IWBEMSERVICES = "{9556DC99-828C-11CF-A37E-00AA003240C7}"
FMTID_SUMMARY = "{F29F85E0-4FF9-1068-AB91-08002B27B3D9}"  # PSGUID_SUMMARYINFORMATION; pid 2 is PKEY_Title
CLSID_CMSTPLUA = "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}"
CLSID_WSHSHELL = "{72C24DD5-D70A-438B-8A42-98424B88AFB8}"
UNKNOWN_GUID = "{12345678-9ABC-4DEF-8123-456789ABCDEF}"  # RFC 4122 v4 shape, in no database
MONIKER = "Elevation:Administrator!new:" + CLSID_CMSTPLUA


def le(text: str) -> bytes:
    """The 16 bytes of a GUID in memory order."""
    return uuid.UUID(text).bytes_le


# ---------------------------------------------------------------------------
# synthetic PE builder
# ---------------------------------------------------------------------------

IMAGE_BASE_64 = 0x140000000
IMAGE_BASE_32 = 0x400000
TEXT_RVA = 0x1000
RDATA_RVA = 0x2000
HEADERS = 0x400
TEXT_FLAGS = 0x60000020  # CODE | EXECUTE | READ
RDATA_FLAGS = 0x40000040  # INITIALIZED_DATA | READ

# Offsets inside .rdata of the values the tests look for.
RDATA_IWBEMLOCATOR = 0x00
RDATA_WBEMLOCATOR = 0x10
RDATA_PKEY_TITLE = 0x20  # format ID + property ID 2: 20 bytes
RDATA_IUNKNOWN = 0x34
RDATA_IDISPATCH_UNALIGNED = 0x46  # 2-aligned only: invisible at the default alignment 4
RDATA_IWBEMSERVICES = 0x60
RDATA_MONIKER = 0x100  # ASCII, NUL-terminated
RDATA_PROGID_WIDE = 0x200  # UTF-16LE "WScript.Shell"
HEADER_GUID_OFFSET = 0x300  # IID_IUnknown inside the headers (mapped at rva 0x300)


def rdata_content() -> bytes:
    data = bytearray(0x400)

    def put(offset: int, payload: bytes) -> None:
        data[offset:offset + len(payload)] = payload

    put(RDATA_IWBEMLOCATOR, le(IID_IWBEMLOCATOR))
    put(RDATA_WBEMLOCATOR, le(CLSID_WBEMLOCATOR))
    put(RDATA_PKEY_TITLE, le(FMTID_SUMMARY) + struct.pack("<I", 2))
    put(RDATA_IUNKNOWN, le(IID_IUNKNOWN))
    put(RDATA_IDISPATCH_UNALIGNED, le(IID_IDISPATCH))
    put(RDATA_IWBEMSERVICES, le(IID_IWBEMSERVICES))
    put(RDATA_MONIKER, MONIKER.encode("ascii") + b"\0")
    put(RDATA_PROGID_WIDE, "WScript.Shell".encode("utf-16-le") + b"\0\0")
    return bytes(data)


def build_pe(*, bits: int = 64, sections=None, overlay: bytes = b"", header_guid: bool = True,
             declared_sections=None) -> bytes:
    """A PE image: 0x400 bytes of headers, then the raw data of ``sections`` (name, rva, data, flags)."""
    if sections is None:
        sections = [(b".text", TEXT_RVA, b"\x31\xc0\xc3", TEXT_FLAGS), (b".rdata", RDATA_RVA, rdata_content(),
                                                                        RDATA_FLAGS)]
    headers = bytearray(HEADERS)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x40)
    table = bytearray()
    raw = bytearray()
    raw_offset = HEADERS
    for name, rva, content, flags in sections:
        raw_size = (len(content) + 0x1FF) // 0x200 * 0x200
        table += struct.pack("<8sIIIIIIHHI", name, len(content), rva, raw_size, raw_offset, 0, 0, 0, 0, flags)
        raw += content + bytes(raw_size - len(content))
        raw_offset += raw_size
    count = len(sections) if declared_sections is None else declared_sections
    if bits == 64:
        optional = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, 0x200, 0x200, 0, TEXT_RVA, TEXT_RVA,
                               IMAGE_BASE_64, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x3000, HEADERS, 0, 3, 0x8160,
                               0x100000, 0x1000, 0x100000, 0x1000, 0, 16) + bytes(16 * 8)
        machine = 0x8664
    else:
        optional = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 14, 0, 0x200, 0x200, 0, TEXT_RVA, TEXT_RVA,
                               RDATA_RVA, IMAGE_BASE_32, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x3000, HEADERS, 0, 3,
                               0x8140, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16) + bytes(16 * 8)
        machine = 0x14C
    coff = struct.pack("<HHIIIHH", machine, count, 0, 0, 0, len(optional), 0x0022)
    pe_header = b"PE\0\0" + coff + optional + bytes(table)
    headers[0x40:0x40 + len(pe_header)] = pe_header
    if header_guid:
        headers[HEADER_GUID_OFFSET:HEADER_GUID_OFFSET + 16] = le(IID_IUNKNOWN)
    return bytes(headers) + bytes(raw) + overlay


def rdata_va(offset: int, image_base: int = IMAGE_BASE_64) -> int:
    return image_base + RDATA_RVA + offset


def rdata_file_offset(offset: int) -> int:
    return HEADERS + 0x200 + offset  # headers, then the 0x200 bytes of .text


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------

@pytest.fixture
def cgr_registry(tmp_path):
    """``cgr_registry(**config_overrides)`` -> a registry holding this adapter's tools, with the real plugin core."""

    def build(**overrides) -> Registry:
        if plugins.PluginManager(PLUGIN_ROOTS).package_dir(adapter.PLUGIN_ID) is None:
            message = "plugin checkout not found: com-guid-resolver (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)),
                        include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(adapter.TOOLS, config)

    return build


@pytest.fixture
def write(tmp_path):
    def write_file(name: str, content: bytes) -> str:
        path = tmp_path / name
        path.write_bytes(content)
        return str(path)

    return write_file


def core(module: str):
    return plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, module)


def ok(result):
    assert result["ok"] is True, result["error"]
    assert result["error"] is None
    return result["data"]


def error(result, code: str) -> str:
    assert result["ok"] is False and result["data"] is None, result
    assert result["error"]["code"] == code, result["error"]
    return result["error"]["message"]


def matches_by_symbol(data):
    return {item["symbol"]: item for item in data["matches"]["items"]}


# ---------------------------------------------------------------------------
# the tool specifications
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid_and_match_the_manifest():
    specs = {spec.name: spec for spec in adapter.TOOLS}
    assert {name: spec.requirement for name, spec in specs.items()} == TOOLS
    for spec in specs.values():
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert len(spec.name) <= 40 and len(spec.title) <= 80 and len(spec.description) <= 600
        properties = spec.input_schema["properties"]
        assert all(schema.get("description") for schema in properties.values())
        if spec.requirement == RAW_BYTES:
            assert "path" in spec.input_schema["required"] and "analysis" not in properties
        if spec.requirement == BN_ANALYSIS:
            assert "analysis" in spec.input_schema["required"] and spec.bn_sources
        if spec.requirement == NONE:
            assert "path" not in properties and "analysis" not in properties
    path = os.path.join(REPO_ROOT, "bn_orchestrator", "manifest", "com-guid-resolver.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw and raw.endswith(b"\n")
    fragment = json.loads(raw)
    assert fragment["plugin_id"] == adapter.PLUGIN_ID and fragment["package"] == adapter.PACKAGE
    assert fragment["package"] == plugins.KNOWN_PLUGINS[adapter.PLUGIN_ID]
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert len(fragment["note"]) <= 2000


def test_data_schemas_require_every_documented_key():
    for spec in adapter.TOOLS:
        assert set(spec.data_schema["properties"]) == set(spec.data_schema["required"]), spec.name


def test_missing_plugin_still_lists_the_tools(tmp_path, tiny_pe):
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False))
    calls = {
        "com-guid-resolver.find_guids": {"path": tiny_pe},
        "com-guid-resolver.resolve_guids": {"guids": [IID_IUNKNOWN]},
        "com-guid-resolver.find_names": {"query": "Locator"},
        "com-guid-resolver.list_methods": {"interface": "IUnknown"},
        "com-guid-resolver.find_string_guids": {"analysis": {"strings": [{"address": 1, "value": MONIKER}]}},
        "com-guid-resolver.resolve_calls": {"analysis": {"call_sites": [{"address": 1, "api": "CoCreateInstance",
                                                                         "args": []}]}},
    }
    assert set(calls) == set(TOOLS)
    for name, arguments in calls.items():
        assert registry.get(name) is not None
        error(registry.dispatch(name, arguments), "plugin_unavailable")


def test_schema_rejects_malformed_arguments(cgr_registry, write):
    registry = cgr_registry()
    path = write("x.exe", build_pe())
    message = error(registry.dispatch("com-guid-resolver.find_guids", {"path": path, "alignment": 0}), "invalid_input")
    assert "alignment" in message
    error(registry.dispatch("com-guid-resolver.resolve_calls", {"analysis": {"call_sites": []}}), "invalid_input")
    message = error(registry.dispatch("com-guid-resolver.resolve_calls", {"analysis": {"call_sites": [
        {"address": 1, "api": "CoCreateInstance", "args": [{"kind": "bogus"}]}]}}), "invalid_input")
    assert "$.analysis.call_sites[0].args[0]" in message
    error(registry.dispatch("com-guid-resolver.find_string_guids", {"analysis": {"strings": [{"value": "x"}]}}),
          "invalid_input")
    error(registry.dispatch("com-guid-resolver.resolve_guids", {"raw_hex": ["00"]}), "invalid_input")


# ---------------------------------------------------------------------------
# find_guids (raw_bytes)
# ---------------------------------------------------------------------------

def test_find_guids_happy_path(cgr_registry, write):
    path = write("com.exe", build_pe(overlay=bytes(8) + le(IID_IWBEMLOCATOR)))
    result = cgr_registry().dispatch("com-guid-resolver.find_guids", {"path": path})
    data = ok(result)
    assert data["file"] == {"name": "com.exe", "size": len(build_pe()) + 24, "format": "pe"}
    assert data["pe"] == {"image_base": hex(IMAGE_BASE_64), "sections": 2}
    assert data["alignment"] == 4 and data["database"]["guids"] > 10000 and data["database"]["property_keys"] > 0
    items = data["matches"]["items"]
    assert [item["file_offset"] for item in items] == sorted(item["file_offset"] for item in items)
    locator = [item for item in items if item["symbol"] == "IID_IWbemLocator"]
    assert len(locator) == 2  # .rdata and the overlay
    in_rdata, in_overlay = locator
    assert in_rdata == {
        "file_offset": rdata_file_offset(RDATA_IWBEMLOCATOR), "virtual_address": hex(rdata_va(RDATA_IWBEMLOCATOR)),
        "section": ".rdata", "guid": IID_IWBEMLOCATOR, "symbol": "IID_IWbemLocator", "kind": "iid",
        "type_name": "IID", "size": 16, "names": [{"symbol": "IID_IWbemLocator", "kind": "iid"}], "property_key": None,
    }
    assert in_overlay["virtual_address"] is None and in_overlay["section"] is None
    symbols = matches_by_symbol(data)
    assert symbols["CLSID_WbemLocator"]["kind"] == "clsid" and symbols["CLSID_WbemLocator"]["type_name"] == "CLSID"
    title = symbols["PKEY_Title"]
    assert title["kind"] == "pkey" and title["type_name"] == "PROPERTYKEY" and title["size"] == 20
    assert title["property_key"] == {"pid": 2, "name": "PKEY_Title"} and title["guid"] == FMTID_SUMMARY
    assert title["virtual_address"] == hex(rdata_va(RDATA_PKEY_TITLE))
    unknown = [item for item in items if item["symbol"] == "IID_IUnknown"]
    header = [item for item in unknown if item["file_offset"] == HEADER_GUID_OFFSET]
    assert header and header[0]["virtual_address"] == hex(IMAGE_BASE_64 + HEADER_GUID_OFFSET)
    assert header[0]["section"] is None
    assert "IID_IDispatch" not in symbols  # only 2-aligned
    assert data["counts"]["total"] == len(items) == data["matches"]["total"]
    assert data["counts"]["by_kind"] == {"iid": 5, "clsid": 1, "libid": 0, "guid": 0, "pkey": 1}
    assert result["warnings"] == [] and result["meta"]["truncated"] is False
    assert result["meta"]["inputs"][0]["format"] == "pe" and result["meta"]["bytes_read"] == data["file"]["size"]


def test_find_guids_alignment_reaches_the_core(cgr_registry, write):
    path = write("com.exe", build_pe())
    registry = cgr_registry()
    aligned = ok(registry.dispatch("com-guid-resolver.find_guids", {"path": path, "alignment": 2}))
    dispatch = matches_by_symbol(aligned)["IID_IDispatch"]
    assert dispatch["file_offset"] == rdata_file_offset(RDATA_IDISPATCH_UNALIGNED)
    assert dispatch["virtual_address"] == hex(rdata_va(RDATA_IDISPATCH_UNALIGNED))
    sparse = ok(registry.dispatch("com-guid-resolver.find_guids", {"path": path, "alignment": 4096}))
    assert sparse["counts"]["total"] == 0


def test_find_guids_pages_the_matches(cgr_registry, write):
    path = write("com.exe", build_pe())
    registry = cgr_registry()
    first = registry.dispatch("com-guid-resolver.find_guids", {"path": path, "limit": 2})
    page = ok(first)["matches"]
    assert page["returned"] == 2 and page["next_offset"] == 2 and page["truncated"] is True
    assert first["meta"]["truncated"] is True
    rest = ok(registry.dispatch("com-guid-resolver.find_guids", {"path": path, "offset": 2, "limit": 100}))
    assert rest["matches"]["offset"] == 2 and rest["matches"]["returned"] == page["total"] - 2


def test_find_guids_image_base_and_pe32(cgr_registry, write):
    registry = cgr_registry()
    path = write("com.exe", build_pe())
    rebased = ok(registry.dispatch("com-guid-resolver.find_guids", {"path": path, "image_base": "0x10000000"}))
    assert rebased["pe"]["image_base"] == "0x10000000"
    assert matches_by_symbol(rebased)["CLSID_WbemLocator"]["virtual_address"] == hex(
        rdata_va(RDATA_WBEMLOCATOR, 0x10000000))
    path32 = write("com32.exe", build_pe(bits=32))
    data = ok(registry.dispatch("com-guid-resolver.find_guids", {"path": path32}))
    assert data["pe"]["image_base"] == hex(IMAGE_BASE_32)
    assert matches_by_symbol(data)["IID_IWbemLocator"]["virtual_address"] == hex(
        rdata_va(RDATA_IWBEMLOCATOR, IMAGE_BASE_32))


def test_find_guids_raw_and_foreign_data(cgr_registry, write):
    registry = cgr_registry()
    blob = b"\x7fELF" + bytes(60) + le(IID_IWBEMLOCATOR) + bytes(16)
    result = registry.dispatch("com-guid-resolver.find_guids", {"path": write("x.elf", blob)})
    data = ok(result)
    assert data["pe"] is None and data["file"]["format"] == "elf"
    match = matches_by_symbol(data)["IID_IWbemLocator"]
    assert match["file_offset"] == 64 and match["virtual_address"] is None and match["section"] is None
    assert any("not a Windows PE image" in warning for warning in result["warnings"])
    message = error(registry.dispatch("com-guid-resolver.find_guids", {"path": write("x.elf", blob),
                                                                       "image_base": 0x1000}), "invalid_input")
    assert "image_base applies only to PE files" in message


def test_find_guids_empty_file(cgr_registry, write):
    message = error(cgr_registry().dispatch("com-guid-resolver.find_guids", {"path": write("empty.bin", b"")}),
                    "invalid_input")
    assert "is empty" in message


def test_find_guids_garbage_is_an_honest_empty_answer(cgr_registry, write):
    garbage = bytes((index * 7 + 3) & 0x3F for index in range(4096))  # never the 10xxxxxx/C0 marker of a GUID
    result = cgr_registry().dispatch("com-guid-resolver.find_guids", {"path": write("noise.bin", garbage)})
    data = ok(result)
    assert data["file"]["format"] == "raw" and data["counts"]["total"] == 0 and data["matches"]["items"] == []
    assert any("no GUID of the plugin's database occurs" in warning for warning in result["warnings"])
    assert any("'raw' data" in warning for warning in result["warnings"])


def test_find_guids_truncated_pe(cgr_registry, write):
    registry = cgr_registry()
    image = build_pe()
    # The section table claims five sections, but the headers end after the two real ones' raw data was cut.
    short = write("short.exe", build_pe(declared_sections=5)[:0x40 + 24 + 0xF0 + 40 + 20])
    result = registry.dispatch("com-guid-resolver.find_guids", {"path": short})
    data = ok(result)
    assert data["pe"]["sections"] == 1
    assert any("declares 5 sections but only 1" in warning for warning in result["warnings"])
    # A PE signature without an optional header: still scanned by file offset, with a warning.
    headless = bytearray(image[:0x58])
    struct.pack_into("<H", headless, 0x40 + 20, 0)  # SizeOfOptionalHeader 0
    headless += le(IID_IUNKNOWN)
    result = registry.dispatch("com-guid-resolver.find_guids", {"path": write("headless.exe", bytes(headless))})
    data = ok(result)
    assert data["pe"] is None and matches_by_symbol(data)["IID_IUnknown"]["virtual_address"] is None
    assert any("optional header cannot be read" in warning for warning in result["warnings"])
    # A file cut inside .rdata: what remains is still scanned and mapped.
    cut = write("cut.exe", image[:rdata_file_offset(RDATA_WBEMLOCATOR + 8)])
    data = ok(registry.dispatch("com-guid-resolver.find_guids", {"path": cut}))
    assert set(matches_by_symbol(data)) == {"IID_IWbemLocator", "IID_IUnknown"}


def test_find_guids_chunking_matches_one_pass(cgr_registry, write, monkeypatch):
    path = write("com.exe", build_pe())
    registry = cgr_registry()
    whole = ok(registry.dispatch("com-guid-resolver.find_guids", {"path": path, "alignment": 2}))
    monkeypatch.setattr(adapter, "SCAN_CHUNK", 24)  # boundaries fall inside GUIDs and the PROPERTYKEY
    chunked = ok(registry.dispatch("com-guid-resolver.find_guids", {"path": path, "alignment": 2}))
    assert chunked["matches"] == whole["matches"]
    assert matches_by_symbol(chunked)["PKEY_Title"]["property_key"] == {"pid": 2, "name": "PKEY_Title"}


def test_find_guids_stops_at_the_match_limit(cgr_registry, write, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_MATCHES", 2)
    monkeypatch.setattr(adapter, "SCAN_CHUNK", 64)
    result = cgr_registry().dispatch("com-guid-resolver.find_guids", {"path": write("com.exe", build_pe())})
    data = ok(result)
    assert data["counts"]["total"] == 2 and result["meta"]["truncated"] is True
    assert any("stopped after 2 matches" in warning for warning in result["warnings"])


def test_find_guids_honours_cancellation(cgr_registry, write, monkeypatch):
    registry = cgr_registry()
    path = write("com.exe", build_pe())
    monkeypatch.setattr(adapter, "SCAN_CHUNK", 64)
    calls = {"count": 0}
    real_check = CallContext.check

    def check(self):
        calls["count"] += 1
        if calls["count"] > 3:  # past the contract's own checks: inside the scan loop
            self.cancel_event.set()
        real_check(self)

    monkeypatch.setattr(CallContext, "check", check)
    error(registry.dispatch("com-guid-resolver.find_guids", {"path": path}), "cancelled")


def test_damaged_database_answers_plugin_unavailable(cgr_registry, write, monkeypatch):
    registry = cgr_registry()
    database = core("database")

    def broken():
        raise OSError("guids.json.gz: no such file")

    monkeypatch.setattr(database, "load_bundled", broken)
    message = error(registry.dispatch("com-guid-resolver.find_guids", {"path": write("c.exe", build_pe())}),
                    "plugin_unavailable")
    assert "bundled GUID database cannot be read" in message
    error(registry.dispatch("com-guid-resolver.find_names", {"query": "x"}), "plugin_unavailable")


# ---------------------------------------------------------------------------
# resolve_guids, find_names, list_methods (none)
# ---------------------------------------------------------------------------

def test_resolve_guids(cgr_registry):
    result = cgr_registry().dispatch("com-guid-resolver.resolve_guids", {
        "guids": [IID_IWBEMLOCATOR.lower(), "not a guid", FMTID_SUMMARY, UNKNOWN_GUID],
        "raw_hex": [le(CLSID_WBEMLOCATOR).hex()],
        "progids": ["WScript.Shell", "No.Such.ProgId"],
    })
    data = ok(result)
    locator, bad, summary, unknown, raw = data["guids"]
    assert locator["valid"] and locator["guid"] == IID_IWBEMLOCATOR and locator["known"] is True
    assert locator["names"] == [{"symbol": "IID_IWbemLocator", "kind": "iid"}]
    assert locator["interface"] == {"name": "IWbemLocator", "base": "IUnknown", "methods": 4}
    assert bad == {"query": "not a guid", "valid": False, "error": "not a GUID: 'not a guid'", "guid": None,
                   "known": False, "names": [], "interface": None, "property_keys": []}
    assert {"pid": 2, "name": "PKEY_Title"} in summary["property_keys"] and summary["interface"] is None
    assert unknown["valid"] is True and unknown["known"] is False and unknown["names"] == []
    assert raw["guid"] == CLSID_WBEMLOCATOR and raw["names"][0]["symbol"] == "CLSID_WbemLocator"
    assert data["progids"] == [
        {"progid": "WScript.Shell", "clsid": CLSID_WSHSHELL, "names": [{"symbol": "CLSID_WshShell", "kind": "clsid"}]},
        {"progid": "No.Such.ProgId", "clsid": None, "names": []},
    ]
    assert data["database"]["progids"] > 0
    assert any("1 of the guids are not GUID text" in warning for warning in result["warnings"])


def test_resolve_guids_valid_only_has_no_warning(cgr_registry):
    result = cgr_registry().dispatch("com-guid-resolver.resolve_guids", {"guids": [IID_IUNKNOWN]})
    assert ok(result)["guids"][0]["names"][0]["symbol"] == "IID_IUnknown" and result["warnings"] == []


def test_resolve_guids_needs_a_query(cgr_registry):
    message = error(cgr_registry().dispatch("com-guid-resolver.resolve_guids", {}), "invalid_input")
    assert "at least one of guids, raw_hex or progids" in message


def test_find_names(cgr_registry):
    registry = cgr_registry()
    result = registry.dispatch("com-guid-resolver.find_names", {"query": "WbemLocator", "limit": 2})
    data = ok(result)
    assert data["total_matches"] == 4 and data["matches"]["returned"] == 2 and data["matches"]["next_offset"] == 2
    assert data["matches"]["items"][0] == {"guid": IID_IWBEMLOCATOR, "symbol": "IID_IWbemLocator",
                                           "name": "IWbemLocator", "kind": "iid"}
    assert result["meta"]["truncated"] is True
    by_guid = ok(registry.dispatch("com-guid-resolver.find_names", {"query": CLSID_WBEMLOCATOR}))
    assert [item["symbol"] for item in by_guid["matches"]["items"]] == ["CLSID_WbemLocator"]
    keys = ok(registry.dispatch("com-guid-resolver.find_names", {"query": "PKEY_Title"}))
    assert {"format_id": FMTID_SUMMARY, "pid": 2, "name": "PKEY_Title"} in keys["property_keys"]


def test_find_names_limits_and_empty_answers(cgr_registry):
    registry = cgr_registry()
    broad = registry.dispatch("com-guid-resolver.find_names", {"query": "I", "limit": 5})
    data = ok(broad)
    assert data["total_matches"] > adapter.MAX_SEARCH_RESULTS and data["matches"]["total"] == 1000
    assert any("only the first 1000" in warning for warning in broad["warnings"])
    pkeys = registry.dispatch("com-guid-resolver.find_names", {"query": "PKEY_", "limit": 1})
    assert len(ok(pkeys)["property_keys"]) == adapter.MAX_PROPERTY_KEYS
    assert any("more than 100 property keys match" in warning for warning in pkeys["warnings"])
    none = registry.dispatch("com-guid-resolver.find_names", {"query": "zzqqxxjj"})
    assert ok(none)["total_matches"] == 0 and any("nothing in the bundled database" in w for w in none["warnings"])
    error(registry.dispatch("com-guid-resolver.find_names", {"query": "   "}), "invalid_input")


def test_list_methods(cgr_registry):
    registry = cgr_registry()
    data = ok(registry.dispatch("com-guid-resolver.list_methods", {"interface": "IWbemLocator"}))
    assert data["interface"] == "IWbemLocator" and data["iid"] == IID_IWBEMLOCATOR and data["base"] == "IUnknown"
    assert data["inheritance"] == ["IWbemLocator", "IUnknown"] and data["method_count"] == 4
    methods = data["methods"]["items"]
    assert [(m["index"], m["name"], m["offset"]) for m in methods] == [
        (0, "QueryInterface", 0), (1, "AddRef", 8), (2, "Release", 16), (3, "ConnectServer", 24)]
    assert methods[0]["guid_arguments"] == [{"role": "iid", "position": 1, "argument_name": "arg 1"}]
    assert methods[0]["outputs"] == [{"position": 2, "argument_name": "arg 2", "interface": None,
                                      "iid_position": 1}]
    connect = methods[3]
    assert connect["parameters"][-1] == {"position": 8, "type": "IWbemServices**", "name": "ppNamespace"}
    assert connect["outputs"][0]["interface"] == "IWbemServices" and connect["outputs"][0]["position"] == 8
    assert methods[1]["guid_arguments"] == [] and methods[1]["outputs"] == []
    small = ok(registry.dispatch("com-guid-resolver.list_methods", {"interface": IID_IWBEMLOCATOR,
                                                                    "pointer_size": 4, "offset": 3, "limit": 1}))
    assert small["methods"]["items"][0]["offset"] == 12 and small["methods"]["returned"] == 1
    chain = ok(registry.dispatch("com-guid-resolver.list_methods", {"interface": "ITaskService", "limit": 1}))
    assert chain["inheritance"] == ["ITaskService", "IDispatch", "IUnknown"] and chain["method_count"] > 7


def test_list_methods_unknown_interfaces(cgr_registry):
    registry = cgr_registry()
    message = error(registry.dispatch("com-guid-resolver.list_methods", {"interface": "INoSuchThing"}),
                    "invalid_input")
    assert "not an interface of the bundled catalog" in message
    message = error(registry.dispatch("com-guid-resolver.list_methods", {"interface": CLSID_WBEMLOCATOR}),
                    "invalid_input")
    assert "has the IID" in message and "database names it" not in message  # a CLSID is no IID name
    message = error(registry.dispatch("com-guid-resolver.list_methods", {"interface": UNKNOWN_GUID}),
                    "invalid_input")
    assert UNKNOWN_GUID in message


def test_list_methods_hints_at_a_known_iid_without_vtable(cgr_registry, monkeypatch):
    registry = cgr_registry()
    catalog = core("vtable").KNOWN_VTABLES
    real = type(catalog).name_for_iid
    monkeypatch.setattr(type(catalog), "name_for_iid",
                        lambda self, iid: None if str(iid) == IID_IWBEMLOCATOR else real(self, iid))
    message = error(registry.dispatch("com-guid-resolver.list_methods", {"interface": IID_IWBEMLOCATOR}),
                    "invalid_input")
    assert "(the database names it IID_IWbemLocator)" in message


def test_damaged_catalogs_are_reported(cgr_registry, monkeypatch):
    registry = cgr_registry()
    monkeypatch.setattr(type(core("comcalls").API_SPECS), "error", property(lambda self: "apis.json.gz damaged"))
    monkeypatch.setattr(type(core("vtable").KNOWN_VTABLES), "error", property(lambda self: "interfaces damaged"))
    result = registry.dispatch("com-guid-resolver.list_methods", {"interface": "IUnknown"})
    ok(result)
    assert any("API table could not be loaded (apis.json.gz damaged)" in w for w in result["warnings"])
    assert any("interface catalog could not be loaded (interfaces damaged)" in w for w in result["warnings"])


# ---------------------------------------------------------------------------
# find_string_guids (bn_analysis)
# ---------------------------------------------------------------------------

def test_find_string_guids(cgr_registry):
    strings = [
        {"address": "0x140003000", "value": MONIKER, "encoding": "ascii"},
        {"address": 0x140003100, "value": "Software\\Classes\\CLSID\\" + CLSID_WBEMLOCATOR + "\\InprocServer32"},
        {"address": "5368721920", "value": "id=" + UNKNOWN_GUID[1:-1].lower() + " and more text here"},
        {"address": "0x140003300", "value": "short"},
        {"address": "0x140003400", "value": "a long string with - dashes - but - no - guid at all"},
    ]
    result = cgr_registry().dispatch("com-guid-resolver.find_string_guids", {"analysis": {"strings": strings}})
    data = ok(result)
    assert data["strings_examined"] == 5 and data["strings_with_guids"] == 3
    moniker, registry_path, unknown = data["hits"]["items"]
    assert moniker == {"address": "0x140003000", "char_offset": MONIKER.index("{"), "guid": CLSID_CMSTPLUA,
                       "known": True, "symbol": "CLSID_CMSTPLUA",
                       "names": [{"symbol": "CLSID_CMSTPLUA", "kind": "clsid"}], "string": MONIKER}
    assert registry_path["symbol"] == "CLSID_WbemLocator" and registry_path["address"] == "0x140003100"
    assert unknown["known"] is False and unknown["symbol"] is None and unknown["guid"] == UNKNOWN_GUID
    assert unknown["address"] == hex(5368721920)
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["warnings"] == []


def test_find_string_guids_limits(cgr_registry, monkeypatch):
    registry = cgr_registry()
    crowded = " ".join([UNKNOWN_GUID] * 40)
    long_text = MONIKER + " " + "x" * 400
    result = registry.dispatch("com-guid-resolver.find_string_guids", {"analysis": {"strings": [
        {"address": 1, "value": crowded}, {"address": 2, "value": long_text}]}, "limit": 5})
    data = ok(result)
    assert data["hits"]["total"] == adapter.MAX_GUIDS_PER_TEXT + 1 and data["hits"]["returned"] == 5
    assert any("holds 32 or more GUIDs" in warning for warning in result["warnings"])
    assert data["hits"]["items"][0]["string"].endswith("...") and len(data["hits"]["items"][0]["string"]) == 203
    monkeypatch.setattr(adapter, "MAX_STRING_GUIDS", 3)
    capped = registry.dispatch("com-guid-resolver.find_string_guids", {"analysis": {"strings": [
        {"address": 1, "value": crowded}, {"address": 2, "value": long_text}]}})
    assert ok(capped)["hits"]["total"] == 3 and capped["meta"]["truncated"] is True
    assert any("stopped after 3 GUIDs" in warning for warning in capped["warnings"])


def test_find_string_guids_empty_and_garbage(cgr_registry):
    registry = cgr_registry()
    for strings in ([], [{"address": 1, "value": "\x00\xff garbage ----- ^^^ " * 3}]):
        result = registry.dispatch("com-guid-resolver.find_string_guids", {"analysis": {"strings": strings}})
        assert ok(result)["hits"]["items"] == []
        assert any("no GUID text was found" in warning for warning in result["warnings"])


# ---------------------------------------------------------------------------
# resolve_calls (bn_analysis)
# ---------------------------------------------------------------------------

def site(address, api, *args, **extra):
    return dict({"address": address, "api": api, "args": list(args)}, **extra)


def const(address):
    return {"kind": "const", "value": hex(address) if isinstance(address, int) else address}


def local(var, **extra):
    return dict({"kind": "address_of", "var": var}, **extra)


OTHER = {"kind": "other"}
MEMORY = [
    {"address": "0x180010000", "data_hex": (le(CLSID_WBEMLOCATOR) + le(IID_IWBEMLOCATOR)).hex()},
    {"address": "0x180010020", "data_hex": le(IID_IUNKNOWN).hex()},
]


def resolve(registry, call_sites, **arguments):
    analysis = arguments.pop("analysis", {})
    analysis["call_sites"] = call_sites
    return registry.dispatch("com-guid-resolver.resolve_calls", dict(arguments, analysis=analysis))


def test_resolve_calls_with_supplied_memory(cgr_registry):
    result = resolve(cgr_registry(), [
        site("0x180001000", "__imp_CoCreateInstance", const(0x180010000), OTHER, OTHER, const(0x180010010),
             local("var_18"), function="sub_180001000"),
    ], analysis={"memory": MEMORY})
    data = ok(result)
    (call,) = data["calls"]["items"]
    assert call["address"] == "0x180001000" and call["function"] == "sub_180001000"
    assert call["api"] == "CoCreateInstance" and call["kind"] == "call" and call["module"] == "ole32.dll"
    clsid, iid = call["guids"]
    assert clsid == {"role": "clsid", "position": 0, "argument_name": "arg 0", "address": "0x180010000",
                     "guid": CLSID_WBEMLOCATOR, "symbol": "CLSID_WbemLocator", "known": True, "null_guid": False,
                     "text": None, "progid": None, "local": None, "element": None}
    assert iid["symbol"] == "IID_IWbemLocator" and iid["address"] == "0x180010010"
    assert call["interface"] == "IWbemLocator"
    assert call["outputs"] == [{"position": 4, "argument_name": "arg 4", "interface": "IWbemLocator",
                                "primary": True, "target": {"kind": "address_of", "value": 0, "var": "var_18"},
                                "suggested_variable": "pWbemLocator"}]
    assert call["comment"] == "[com-guid] CoCreateInstance(CLSID_WbemLocator, IID_IWbemLocator) -> IWbemLocator"
    assert data["annotations"] == [
        {"address": "0x180010000", "guid": CLSID_WBEMLOCATOR, "kind": "clsid", "symbol": "CLSID_WbemLocator",
         "type_name": "CLSID", "known": True, "sources": ["call"]},
        {"address": "0x180010010", "guid": IID_IWBEMLOCATOR, "kind": "iid", "symbol": "IID_IWbemLocator",
         "type_name": "IID", "known": True, "sources": ["call"]},
    ]
    assert data["stats"] == {"call_sites": 1, "resolved": 1, "unresolved": 0, "guid_arguments_unread": 0}
    assert data["guid_source"] == "memory" and data["unresolved"] == []
    assert result["warnings"] == [] and result["meta"]["analysis_source"] == "caller_supplied"


def test_resolve_calls_reads_guids_and_strings_from_the_pe(cgr_registry, write):
    path = write("com.exe", build_pe())
    result = resolve(cgr_registry(), [
        site(0x140001000, "CoCreateInstance", const(rdata_va(RDATA_WBEMLOCATOR)), OTHER, OTHER,
             const(rdata_va(RDATA_IWBEMLOCATOR)), local("pLoc")),
        site(0x140001010, "ole32.dll!CoGetObject", const(rdata_va(RDATA_MONIKER)), OTHER,
             const(rdata_va(RDATA_IUNKNOWN)), local("pObj")),
        site(0x140001020, "CLSIDFromProgID", const(rdata_va(RDATA_PROGID_WIDE)), local("clsid")),
        site(0x140001030, "CoCreateInstance", const(IMAGE_BASE_64 + HEADER_GUID_OFFSET), OTHER, OTHER,
             const(rdata_va(RDATA_IUNKNOWN)), local("p")),
    ], path=path)
    data = ok(result)
    locator, moniker, progid, header = data["calls"]["items"]
    assert locator["interface"] == "IWbemLocator" and locator["guids"][0]["symbol"] == "CLSID_WbemLocator"
    clsid = moniker["guids"][0]
    assert clsid["guid"] == CLSID_CMSTPLUA and clsid["symbol"] == "CLSID_CMSTPLUA" and clsid["text"] == MONIKER
    assert clsid["address"] is None and moniker["interface"] == "IUnknown"
    produced = progid["produced"]
    assert produced["role"] == "clsid" and produced["guid"] == CLSID_WSHSHELL and produced["progid"] == "WScript.Shell"
    assert produced["local"] == "clsid" and produced["symbol"] == "CLSID_WshShell"
    assert progid["comment"].endswith("-> CLSID_WshShell")
    assert header["guids"][0]["guid"] == IID_IUNKNOWN and header["guids"][0]["known"] is False  # no CLSID name
    assert data["guid_source"] == "file" and result["meta"]["bytes_read"] == os.path.getsize(path)
    rebased = ok(resolve(cgr_registry(), [
        site(0x10001000, "CoCreateInstance", const(rdata_va(RDATA_WBEMLOCATOR, 0x10000000)), OTHER, OTHER,
             const(rdata_va(RDATA_IWBEMLOCATOR, 0x10000000)), local("pLoc"))], path=path, image_base="0x10000000"))
    assert rebased["calls"]["items"][0]["guids"][1]["symbol"] == "IID_IWbemLocator"


def test_resolve_calls_interface_methods(cgr_registry):
    memory = {"memory": [{"address": "0x5000", "data_hex": le(IID_IWBEMSERVICES).hex()}]}
    registry = cgr_registry()
    data = ok(resolve(registry, [
        site(0x1000, "IWbemLocator::ConnectServer", {"kind": "param", "value": 0, "var": "this"}, *([OTHER] * 7),
             {"kind": "field", "var": "rbx", "value": "0x20"}),
        site(0x1010, "IWbemLocator", OTHER, *([OTHER] * 7), local("pSvc"), vtable_offset=0x18),
        site(0x1020, "IUnknown", OTHER, *([OTHER] * 7), local("pSvc"), vtable_offset=0x0C),
        site(0x1030, "IUnknown::QueryInterface", OTHER, const(0x5000), local("pServices")),
    ], analysis=memory))
    connect, by_offset, query = data["calls"]["items"]
    assert connect["api"] == "IWbemLocator::ConnectServer" and connect["kind"] == "method"
    assert connect["module"] is None and connect["guids"] == []
    assert connect["outputs"][0]["interface"] == "IWbemServices"
    assert connect["outputs"][0]["argument_name"] == "ppNamespace"
    assert connect["outputs"][0]["target"] == {"kind": "field", "value": 32, "var": "rbx"}
    assert by_offset["api"] == "IWbemLocator::ConnectServer" and by_offset["outputs"][0]["target"]["var"] == "pSvc"
    assert query["interface"] == "IWbemServices" and query["guids"][0]["symbol"] == "IID_IWbemServices"
    assert data["unresolved"] == [{"address": "0x1020", "api": "IUnknown",
                                   "reason": "0xc is not a slot of the 3-method IUnknown vtable with 8-byte pointers"}]
    small = ok(resolve(registry, [site(0x1020, "IUnknown", OTHER, vtable_offset=0x08)],
                       pointer_size=4))
    assert small["unresolved"][0]["reason"].startswith("IUnknown::Release has neither GUID parameters")


def test_resolve_calls_unresolved_reasons(cgr_registry):
    result = resolve(cgr_registry(), [
        site(0x1000, "printf"),
        site(0x1010, "INoSuch::Method"),
        site(0x1020, "IUnknown::NoSuchMethod"),
        site(0x1030, "IUnknown::AddRef", OTHER),
        site(0x1040, "IUnknown::QueryInterface", OTHER, const(0x9000), local("p")),
        site(0x1050, "SHGetKnownFolderPath", const(0x9000), OTHER, OTHER, local("path")),
    ])
    data = ok(result)
    reasons = {item["address"]: item["reason"] for item in data["unresolved"]}
    assert reasons["0x1000"].startswith("printf is not one of the") and "COM APIs the plugin models" in reasons["0x1000"]
    assert reasons["0x1010"].startswith("INoSuch is not an interface of the bundled catalog")
    assert reasons["0x1020"] == "IUnknown has no method NoSuchMethod"
    assert reasons["0x1030"] == "IUnknown::AddRef has neither GUID parameters nor interface out-parameters"
    assert "keeps QueryInterface calls only when their IID can be read" in reasons["0x1040"]
    assert reasons["0x1050"] == "the call only reads plain GUIDs and none of them could be read"
    assert data["calls"]["items"] == [] and data["stats"]["resolved"] == 0 and data["guid_source"] == "none"
    assert any("none of the supplied call sites was resolved" in warning for warning in result["warnings"])


def test_resolve_calls_local_guids_multi_qi_and_results(cgr_registry):
    result = resolve(cgr_registry(), [
        site(0x2000, "CoCreateInstance", local("var_40", guid=CLSID_WBEMLOCATOR.lower()), OTHER, OTHER,
             local("var_50", guid=IID_IWBEMLOCATOR), local("var_18")),
        site(0x2010, "CoCreateInstanceEx", const(0x180010000), OTHER, OTHER, OTHER, OTHER, local("mqi"),
             multi_qi=[const(0x180010010), const(0x180010020), const(0x7000)]),
        site(0x2020, "SHCreateMemStream", OTHER, OTHER, result="pStream"),
        site(0x2030, "CoCreateInstance", local("var_60", progid="WScript.Shell", text="WScript.Shell"), OTHER, OTHER,
             const(0x180010020), local("pShell")),
        site(0x2040, "DllGetClassObject", local("unknown_clsid", guid=UNKNOWN_GUID), local("iid"), local("ppv")),
        site(0x2000, "CoCreateInstance", OTHER, OTHER, OTHER, OTHER, OTHER),  # same address and API: deduplicated
    ], analysis={"memory": MEMORY})
    data = ok(result)
    stack, multi, stream, by_progid, server = data["calls"]["items"]
    assert stack["guids"][0]["local"] == "var_40" and stack["guids"][0]["symbol"] == "CLSID_WbemLocator"
    assert stack["guids"][0]["address"] is None and stack["interface"] == "IWbemLocator"
    assert [arg["symbol"] for arg in multi["multi_qi"]] == ["IID_IWbemLocator", "IID_IUnknown", None]
    assert [arg["element"] for arg in multi["multi_qi"]] == [0, 1, 2]
    assert multi["comment"].count("MULTI_QI[3]") == 1
    assert stream["interface"] == "IStream" and stream["outputs"] == [
        {"position": None, "argument_name": "return value", "interface": "IStream", "primary": True,
         "target": {"kind": "result", "value": None, "var": "pStream"}, "suggested_variable": "pStream"}]
    assert by_progid["guids"][0]["progid"] == "WScript.Shell" and by_progid["guids"][0]["guid"] == CLSID_WSHSHELL
    assert server["module"] is None and server["guids"][0]["known"] is False
    assert server["guids"][0]["symbol"] == "CLSID_" + UNKNOWN_GUID[1:-1].replace("-", "_")
    assert data["stats"] == {"call_sites": 6, "resolved": 5, "unresolved": 0, "guid_arguments_unread": 1}
    assert any("neither in analysis.memory nor mapped from the file" in warning for warning in result["warnings"])
    assert data["annotations"][-1]["address"] == "0x180010020" and data["annotations"][-1]["sources"] == ["call"]


def test_resolve_calls_without_guid_bytes_says_how_to_get_them(cgr_registry):
    result = resolve(cgr_registry(), [
        site(0x1000, "CoCreateInstance", const(0x9000), OTHER, OTHER, const(0x9010), local("p"))])
    data = ok(result)
    assert data["calls"]["items"][0]["guids"][0]["guid"] is None
    assert data["calls"]["items"][0]["comment"] == "[com-guid] CoCreateInstance(CLSID ?, IID ?)"
    assert data["stats"]["guid_arguments_unread"] == 2 and data["annotations"] == []
    assert any("bn_bytes_at" in warning for warning in result["warnings"])


def test_resolve_calls_memory_blocks(cgr_registry):
    registry = cgr_registry()
    payload = le(CLSID_WBEMLOCATOR) + le(IID_IWBEMLOCATOR)
    overlapping = [{"address": "0x8000", "data_hex": payload[:20].hex()},
                   {"address": "0x8010", "data_hex": payload[16:].hex()},
                   {"address": "0x8020", "data_hex": "00"}]
    data = ok(resolve(registry, [
        site(0x1000, "CoCreateInstance", const(0x8000), OTHER, OTHER, const(0x8010), const(0x140005000)),
        site(0x1010, "CoCreateInstance", const(0x8030), OTHER, OTHER, const(0x7FF8), local("p")),
    ], analysis={"memory": overlapping}))
    merged, gaps = data["calls"]["items"]
    assert [arg["symbol"] for arg in merged["guids"]] == ["CLSID_WbemLocator", "IID_IWbemLocator"]
    assert merged["outputs"][0]["target"] == {"kind": "const", "value": "0x140005000", "var": None}
    assert [arg["guid"] for arg in gaps["guids"]] == [None, None]  # after the merged block, and straddling its start
    conflict = [{"address": "0x8000", "data_hex": payload.hex()}, {"address": "0x8010", "data_hex": "ff" * 16}]
    message = error(resolve(registry, [site(1, "CoCreateInstance")], analysis={"memory": conflict}), "invalid_input")
    assert "$.analysis.memory[1] disagrees with another memory block" in message
    message = error(resolve(registry, [site(1, "CoCreateInstance")],
                            analysis={"memory": [{"address": 1, "data_hex": ""}]}), "invalid_input")
    assert "data_hex is empty" in message
    message = error(resolve(registry, [site(1, "CoCreateInstance")],
                            analysis={"memory": [{"address": "0xffffffffffffffff", "data_hex": "0000"}]}),
                    "invalid_input")
    assert "past the end of the 64-bit address space" in message


def test_resolve_calls_strings_take_precedence(cgr_registry):
    result = resolve(cgr_registry(), [
        site(0x1000, "CoGetObject", const(0x6000), OTHER, const(0x180010020), local("p")),
        site(0x1010, "CLSIDFromString", const(0x6100), local("clsid")),
        site(0x1020, "CLSIDFromString", const(0x6200), local("clsid2")),
    ], analysis={"memory": MEMORY + [{"address": "0x6200", "data_hex": (MONIKER.encode() + b"\0").hex()}],
                 "strings": [{"address": "0x6000", "value": MONIKER},
                             {"address": "0x6100", "value": "not a guid at all"}]})
    data = ok(result)
    moniker, no_guid, from_memory = data["calls"]["items"]
    assert moniker["guids"][0]["symbol"] == "CLSID_CMSTPLUA" and moniker["guids"][0]["text"] == MONIKER
    assert no_guid["guids"][0]["guid"] is None and no_guid["guids"][0]["text"] == "not a guid at all"
    assert from_memory["produced"]["guid"] == CLSID_CMSTPLUA
    assert data["guid_source"] == "memory"


def test_resolve_calls_argument_errors(cgr_registry):
    registry = cgr_registry()
    cases = [
        (site(1, "CoCreateInstance", {"kind": "const"}), "$.analysis.call_sites[0].args[0] (a const argument) needs a value"),
        (site(1, "CoCreateInstance", {"kind": "param", "value": 64}), "a parameter number must be below 64"),
        (site(1, "CoCreateInstance", {"kind": "field", "var": "x", "value": "0x100000000"}), "below 2**32"),
        (site(1, "CoCreateInstance", local("v", guid="{nope}")), "$.analysis.call_sites[0].args[0].guid"),
        (site(1, "CoCreateInstance", OTHER, multi_qi=[{"kind": "param"}]), "multi_qi[0] (a param argument)"),
    ]
    for call_site, fragment in cases:
        message = error(resolve(registry, [call_site]), "invalid_input")
        assert fragment in message, message


def test_resolve_calls_file_errors(cgr_registry, write):
    registry = cgr_registry()
    message = error(resolve(registry, [site(1, "CoCreateInstance")], image_base="0x1000"), "invalid_input")
    assert "image_base applies only together with path" in message
    elf = write("x.elf", b"\x7fELF" + bytes(60))
    error(resolve(registry, [site(1, "CoCreateInstance")], path=elf), "unsupported_binary")
    headless = bytearray(build_pe()[:0x58])
    struct.pack_into("<H", headless, 0x40 + 20, 0)
    message = error(resolve(registry, [site(1, "CoCreateInstance")], path=write("h.exe", bytes(headless))),
                    "analysis_failed")
    assert "optional header cannot be read" in message
    error(resolve(registry, [site(1, "CoCreateInstance")], path=write("e.bin", b"")), "unsupported_binary")


def test_resolve_calls_caps_long_lists(cgr_registry, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_ANNOTATIONS", 1)
    monkeypatch.setattr(adapter, "MAX_UNRESOLVED", 1)
    result = resolve(cgr_registry(), [
        site(0x1000, "CoCreateInstance", const(0x180010000), OTHER, OTHER, const(0x180010010), local("p")),
        site(0x1010, "printf"), site(0x1020, "puts"),
    ], analysis={"memory": MEMORY}, limit=1)
    data = ok(result)
    assert len(data["annotations"]) == 1 and len(data["unresolved"]) == 1 and data["stats"]["unresolved"] == 2
    assert result["meta"]["truncated"] is True
    assert any("2 GUID annotations were planned" in warning for warning in result["warnings"])
    assert any("2 call sites were not resolved" in warning for warning in result["warnings"])


def test_resolve_calls_pages_the_calls(cgr_registry):
    sites = [site(0x1000 + 16 * index, "CoCreateInstance", const(0x180010000), OTHER, OTHER, const(0x180010010),
                  local(f"p{index}")) for index in range(5)]
    result = resolve(cgr_registry(), sites, analysis={"memory": MEMORY}, offset=3, limit=1)
    page = ok(result)["calls"]
    assert page["total"] == 5 and page["returned"] == 1 and page["items"][0]["address"] == hex(0x1030)
    assert page["next_offset"] == 4 and result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# response size: lists that the schemas allow are shortened instead of failing with limit_exceeded
# ---------------------------------------------------------------------------

SMALL_RESPONSE = 64 * 1024  # the smallest BN_ORCH_MAX_RESPONSE_BYTES the configuration accepts


def test_find_guids_page_fits_the_response_limit(cgr_registry, write):
    registry = cgr_registry(max_response_bytes=SMALL_RESPONSE)
    path = write("many.exe", build_pe(overlay=le(IID_IUNKNOWN) * 600))
    result = registry.dispatch("com-guid-resolver.find_guids", {"path": path, "limit": 1000})
    page = ok(result)["matches"]
    assert page["total"] > 600 and 1 <= page["returned"] < page["total"]
    assert page["truncated"] is True and page["next_offset"] == page["returned"] and page["limit"] == 1000
    assert result["meta"]["truncated"] is True
    assert any("shortened to" in warning and "matches" in warning for warning in result["warnings"])
    rest = ok(registry.dispatch("com-guid-resolver.find_guids",
                                {"path": path, "offset": page["next_offset"], "limit": 1000}))["matches"]
    assert rest["offset"] == page["returned"] and rest["items"][0] != page["items"][-1]


def test_resolve_calls_page_and_annotations_fit_the_response_limit(cgr_registry):
    registry = cgr_registry(max_response_bytes=SMALL_RESPONSE)
    memory, sites = [], []
    for index in range(300):
        clsid = uuid.UUID(int=(index << 64) | 0x8000_0000_0000_0001)
        iid = uuid.UUID(int=(index << 64) | 0x8000_0000_0000_0002)
        memory.append({"address": hex(0x10000 + 32 * index), "data_hex": (clsid.bytes_le + iid.bytes_le).hex()})
        sites.append(site(0x1000 + 16 * index, "CoCreateInstanceEx", const(0x10000 + 32 * index), OTHER, OTHER, OTHER,
                          {"kind": "const", "value": 1}, local("mqi"), function="f" * 1024,
                          multi_qi=[const(0x10000 + 32 * index + 16)]))
    result = resolve(registry, sites, analysis={"memory": memory}, limit=500)
    data = ok(result)
    page = data["calls"]
    assert page["total"] == 300 and 1 <= page["returned"] < 300 and page["next_offset"] == page["returned"]
    assert 1 <= len(data["annotations"]) < 600 and data["stats"]["resolved"] == 300
    assert result["meta"]["truncated"] is True
    assert any("shortened to" in warning and "calls" in warning for warning in result["warnings"])
    assert any("600 GUID annotations were planned" in warning and "response size limit" in warning
               for warning in result["warnings"])


def test_resolve_calls_unresolved_list_fits_the_response_limit(cgr_registry):
    # Control characters become 6-byte JSON escapes; 200 unresolved sites with 512 of them in api (echoed in api
    # and in reason) used to exceed the limit and fail the whole call with limit_exceeded.
    registry = cgr_registry(max_response_bytes=SMALL_RESPONSE)
    api = "\x01" * 512
    sites = [site(0x1000 + index, api, vtable_offset=0) for index in range(adapter.MAX_UNRESOLVED)]
    result = resolve(registry, sites)
    data = ok(result)
    assert data["stats"]["unresolved"] == adapter.MAX_UNRESOLVED
    assert 1 <= len(data["unresolved"]) < adapter.MAX_UNRESOLVED
    for item in data["unresolved"]:
        assert item["api"] == "\x01" * adapter.MAX_SHOWN_TEXT + "..."
        assert len(item["reason"]) < adapter.MAX_SHOWN_TEXT + 100 and "is not an interface" in item["reason"]
    assert result["meta"]["truncated"] is True
    assert any(f"{adapter.MAX_UNRESOLVED} call sites were not resolved" in warning and "response size limit" in warning
               for warning in result["warnings"])
    plain = ok(resolve(cgr_registry(), [site(0x1000, "x" * 512)]))["unresolved"][0]
    assert plain["api"] == "x" * adapter.MAX_SHOWN_TEXT + "..."
    assert plain["reason"].startswith("x" * adapter.MAX_SHOWN_TEXT + "... is not one of the")


def test_resolve_calls_single_call_fits_the_response_limit(cgr_registry):
    # One call with 16 MULTI_QI elements whose texts, ProgIDs and variables are all control characters used to be
    # larger than the whole smallest response limit (a page always keeps its first item).
    registry = cgr_registry(max_response_bytes=SMALL_RESPONSE)
    element = local("\x01" * 128, progid="\x01" * 128, text="\x01" * 1024)
    call_site = site(0x9000, "CoCreateInstanceEx", const(0x5000), *([OTHER] * 5), function="\x01" * 1024,
                     multi_qi=[element] * adapter.MAX_MULTI_QI)
    data = ok(resolve(registry, [call_site]))
    (call,) = data["calls"]["items"]
    assert call["function"] == "\x01" * adapter.MAX_SHOWN_TEXT + "..."
    assert len(call["multi_qi"]) == adapter.MAX_MULTI_QI
    for arg in call["multi_qi"]:
        assert arg["text"] == "\x01" * adapter.MAX_SHOWN_TEXT + "..."
        assert arg["local"] == "\x01" * 128 and arg["progid"] == "\x01" * 128


def test_resolve_guids_answers_fit_the_response_limit(cgr_registry):
    registry = cgr_registry(max_response_bytes=SMALL_RESPONSE)
    many_keys = "{64440492-4C8B-11D1-8B70-080036B11A03}"  # a format ID with dozens of property keys
    result = registry.dispatch("com-guid-resolver.resolve_guids", {"guids": [many_keys] * 1000,
                                                                   "progids": ["WScript.Shell"]})
    data = ok(result)
    assert 1 <= len(data["guids"]) < 1000 and data["progids"] == []
    assert all(entry["guid"] == many_keys and entry["property_keys"] for entry in data["guids"])
    assert result["meta"]["truncated"] is True
    assert any(f"only {len(data['guids'])} of the 1000 GUIDs and 0 of the 1 ProgIDs" in warning
               for warning in result["warnings"])
    small = ok(registry.dispatch("com-guid-resolver.resolve_guids", {"guids": [many_keys], "progids": ["WScript.Shell"]}))
    assert len(small["guids"]) == 1 and small["progids"][0]["clsid"] == CLSID_WSHSHELL
    progids = registry.dispatch("com-guid-resolver.resolve_guids", {"guids": [IID_IUNKNOWN],
                                                                    "progids": ["WScript.Shell"] * 1000})
    answered = ok(progids)["progids"]
    assert 1 <= len(answered) < 1000 and len(ok(progids)["guids"]) == 1
    assert any(f"only 1 of the 1 GUIDs and {len(answered)} of the 1000 ProgIDs" in w for w in progids["warnings"])


def test_find_guids_overlapping_matches_keep_the_first(cgr_registry, write, monkeypatch):
    # PKEY_Title (format ID + property ID 2) is 20 bytes; IID_IMalloc {00000002-...} starts with the same 02 00 00 00,
    # 16 bytes in: the property key wins and the overlapping IID is not reported (as a run plans them), also when a
    # later chunk sees the IID without the format ID before it.
    blob = bytes(16) + le(FMTID_SUMMARY) + le("{00000002-0000-0000-C000-000000000046}") + bytes(16)
    registry = cgr_registry()
    path = write("o.bin", blob)
    for chunk in (adapter.SCAN_CHUNK, 24):
        monkeypatch.setattr(adapter, "SCAN_CHUNK", chunk)
        data = ok(registry.dispatch("com-guid-resolver.find_guids", {"path": path}))
        assert [(item["file_offset"], item["symbol"], item["size"]) for item in data["matches"]["items"]] == [
            (16, "PKEY_Title", 20)]


def test_find_string_guids_reports_crowded_strings_once(cgr_registry):
    crowded = " ".join([UNKNOWN_GUID] * 40)
    result = cgr_registry().dispatch("com-guid-resolver.find_string_guids", {"analysis": {"strings": [
        {"address": address, "value": crowded} for address in range(1, 6)]}})
    ok(result)
    crowded_warnings = [warning for warning in result["warnings"] if "32 or more GUIDs" in warning]
    assert crowded_warnings == ["5 strings (the first at 0x1) hold 32 or more GUIDs; only the first 32 of each are "
                                "reported (the plugin's limit per string)"]
    assert result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# the PE layout helper (bounds checks on hostile headers)
# ---------------------------------------------------------------------------

def test_pe_layout_rejects_damaged_headers():
    image = bytearray(build_pe())
    assert adapter._pe_layout(b"MZ") is None
    bad_lfanew = bytearray(image)
    struct.pack_into("<I", bad_lfanew, 0x3C, 0xFFFFFF)
    assert adapter._pe_layout(bytes(bad_lfanew)) is None
    bad_magic = bytearray(image)
    struct.pack_into("<H", bad_magic, 0x40 + 24, 0x107)
    assert adapter._pe_layout(bytes(bad_magic)) is None
    short_optional = bytearray(image)
    struct.pack_into("<H", short_optional, 0x40 + 20, 32)
    assert adapter._pe_layout(bytes(short_optional)) is None
    assert adapter._pe_layout(bytes(image[:0x40 + 24 + 40])) is None  # optional header cut before SizeOfHeaders


def test_pe_layout_mapping():
    beyond = build_pe(sections=[(b".data", 0x1000, b"\x01" * 0x10, RDATA_FLAGS),
                                (b".bss", 0x2000, b"", RDATA_FLAGS)])
    data = beyond[:0x400 + 8]  # .data's raw bytes are cut after 8 bytes
    layout = adapter._pe_layout(data)
    assert [section.size for section in layout.sections] == [8, 0]
    assert layout.sections[0].executable is False
    assert layout.to_virtual(0x400 + 4) == (IMAGE_BASE_64 + 0x1004, ".data")
    assert layout.to_virtual(0x10) == (IMAGE_BASE_64 + 0x10, None)
    assert layout.read(data, IMAGE_BASE_64 + 0x1000, 8) == b"\x01" * 8
    assert layout.read(data, IMAGE_BASE_64 + 0x1000, 16) is None
    assert layout.read(data, IMAGE_BASE_64 + 0x1004, 16, partial=True) == b"\x01" * 4
    assert layout.read(data, IMAGE_BASE_64 - 1, 1) is None and layout.read(data, IMAGE_BASE_64 + 0x5000, 1) is None
    top = layout.rebased((1 << 64) - 0x20)
    assert top.to_virtual(0x400 + 4) == (None, ".data")  # past the 64-bit address space: no address
    full = adapter._pe_layout(build_pe())
    assert full.to_virtual(len(build_pe()) + 5) == (None, None)
    assert [section.executable for section in full.sections] == [True, False]


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def _system_binary(name: str) -> str:
    path = os.path.join(SYSTEM32, name)
    if sys.platform != "win32" or not os.path.isfile(path):
        pytest.skip(f"{path} is not available on this machine")
    return path


@requires_real_binaries
@pytest.mark.real_binaries
def test_real_notepad(cgr_registry):
    path = _system_binary("notepad.exe")
    registry = cgr_registry(allowed_roots=(SYSTEM32,))
    result = registry.dispatch("com-guid-resolver.find_guids", {"path": path, "limit": 1000})
    data = ok(result)
    assert data["file"]["format"] == "pe" and data["pe"]["image_base"] == "0x140000000"
    assert data["counts"]["total"] >= 10 and data["counts"]["by_kind"]["iid"] >= 3
    symbols = matches_by_symbol(data)
    assert "IID_IUnknown" in symbols
    assert all(item["virtual_address"] is not None for item in data["matches"]["items"])
    assert {item["section"] for item in data["matches"]["items"]} <= {".rdata", ".data", ".rsrc", ".text", None}
    assert result["warnings"] == []
    clsids = [item for item in data["matches"]["items"] if item["kind"] == "clsid"]
    iid = symbols["IID_IUnknown"]
    if clsids:  # resolve a CoCreateInstance at those addresses, reading the GUIDs from the file itself
        call = ok(resolve(registry, [site(0x140001000, "CoCreateInstance", const(clsids[0]["virtual_address"]), OTHER,
                                          OTHER, const(iid["virtual_address"]), local("p"))], path=path))
        resolved = call["calls"]["items"][0]
        assert resolved["guids"][0]["symbol"] == clsids[0]["symbol"]
        assert resolved["guids"][1]["symbol"] == "IID_IUnknown" and resolved["interface"] == "IUnknown"


@requires_real_binaries
@pytest.mark.real_binaries
def test_real_cmd(cgr_registry):
    path = _system_binary("cmd.exe")
    data = ok(cgr_registry(allowed_roots=(SYSTEM32,)).dispatch("com-guid-resolver.find_guids", {"path": path}))
    assert data["file"]["format"] == "pe" and data["counts"]["total"] >= 1
    assert "IID_IUnknown" in {item["symbol"] for item in data["matches"]["items"]}
