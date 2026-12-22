"""cortexm-bringup adapter tests (need a cortexm-bringup checkout: see conftest.PLUGIN_ROOTS).

The firmware images are bundled below as zlib-compressed, base64-encoded constants.  They are synthetic
(no compiler output, no third-party code) and were built with the cortexm-bringup test builder
``tests/fwgen.py`` of the plugin repository:

* ``BASIC``: a 1 KiB little-endian image mapped at 0x08000000 with one standard ARMv7-M vector table
  (16 system entries and 8 interrupts) and Thumb handler stubs
  (``Firmware(FLASH, 0x400)`` + ``standard_table(fw, 0, irqs=8)``).
* ``SECURE``: a 2 KiB image mapped at 0x10000000 with a standard table and one TrustZone-M secure gateway
  veneer, so pass 1 resolves the profile to armv8-m.main and estimates a Non-secure Callable region.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import zlib
from types import SimpleNamespace

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import cortexm_bringup as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

BASIC_SHA256 = "9c0ed5811a80fdadf3a75cd3e37a58dd9af97faf718cb0016994137c603293ec"
BASIC_LOAD = "0x8000000"
BASIC = zlib.decompress(base64.b64decode(
    "eNpjYGBSSGRg4EgF4kwgzgXiQiAuBWIGNFAJFKuFijcC6VYg7gTiXiCeiAP/e17gTipmGAWjYBTQBQAAW7ArmQ=="
))
SECURE_SHA256 = "06088043e4e5c56a8bdc7ba3a6fada051a85993a73593d97c3221c379fd28080"
SECURE_LOAD = "0x10000000"
SECURE = zlib.decompress(base64.b64decode(
    "eNpjaGAwCGRgEAgF4kggjgXiRCBOBWIGNJAJFMuFihcC6VIgrgTiWiBuhOJ/zwvcScUMo2AUDBCof1n/kuFDzY6R6v/R/DcKRsHIBQC3zDDj"
))

ANALYZE = "cortexm-bringup.analyze"
PARSE_SVD = "cortexm-bringup.parse_svd"
DECODE = "cortexm-bringup.decode_register_writes"

#: The SVD <cpu> page documents interrupt 37 of USART1; parse_svd and an SVD-driven analyze read it.
SVD_XML = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<device schemaVersion="1.3"><name>TESTDEV</name><cpu><name>CM4</name><revision>r0p1</revision>'
    "<endian>little</endian><mpuPresent>true</mpuPresent><fpuPresent>1</fpuPresent>"
    "<vtorPresent>true</vtorPresent><nvicPrioBits>4</nvicPrioBits></cpu><peripherals><peripheral>"
    "<name>USART1</name><baseAddress>0x40011000</baseAddress><interrupt><name>USART1</name>"
    "<description>usart</description><value>37</value></interrupt><registers/></peripheral>"
    "</peripherals></device>\n"
).encode("utf-8")

# The System Control Space register writes a function performs, as the caller reads them from the MLIL.
_FUNC = 0x08000400
STORE_EVENTS = [
    {"function": _FUNC, "site": _FUNC + 0x10, "address": "0xe000ed08", "width": 4, "value": BASIC_LOAD},
    {"function": _FUNC, "site": _FUNC + 0x12, "address": "0xe000ed98", "width": 4, "value": 0},
    {"function": _FUNC, "site": _FUNC + 0x14, "address": "0xe000ed9c", "width": 4, "value": BASIC_LOAD},
    {"function": _FUNC, "site": _FUNC + 0x16, "address": "0xe000eda0", "width": 4, "value": "0x0803ffe1"},
    {"function": _FUNC, "site": _FUNC + 0x18, "address": "0xe000ed94", "width": 4, "value": None},
]
BITBAND_REFS = [{"function": _FUNC, "site": _FUNC + 0x20, "alias": "0x22000084"}]


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def cortexm_registry(tmp_path):
    """A registry of exactly the cortexm-bringup tools over the real checkout (skips without one, fails on CI)."""

    def build(*extra_roots: str, **overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir("cortexm-bringup") is None:
            message = "plugin checkout not found: cortexm-bringup (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path), *extra_roots),
                        include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(adapter.TOOLS, config)

    return build


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


@pytest.fixture
def basic(tmp_path) -> str:
    assert hashlib.sha256(BASIC).hexdigest() == BASIC_SHA256
    return write(tmp_path, "firmware.bin", BASIC)


@pytest.fixture
def secure(tmp_path) -> str:
    assert hashlib.sha256(SECURE).hexdigest() == SECURE_SHA256
    return write(tmp_path, "secure.bin", SECURE)


def ok(result, spec_name: str) -> dict:
    assert result["ok"] is True, result["error"]
    spec = next(spec for spec in adapter.TOOLS if spec.name == spec_name)
    StrictValidator(spec.data_schema).validate(result["data"])  # the registry enforces this; assert it here too
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


def stand_in_bringup(monkeypatch, analyze):
    """Replace core.bringup.analyze (the rest of the core stays real) to reach the cancellation branch."""
    real_import = plugins.import_core
    real = real_import("cortexm-bringup", "cortexm_bringup", "bringup")

    def fake(plugin_id, pkg, module=""):
        if module == "bringup":
            return SimpleNamespace(BringupOptions=real.BringupOptions, analyze=analyze, finish=real.finish,
                                   not_decoded=real.not_decoded)
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    return real


# ---------------------------------------------------------------------------
# the specs and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    names = [spec.name for spec in adapter.TOOLS]
    assert names == [ANALYZE, PARSE_SVD, DECODE]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "cortexm-bringup" and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) <= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        expected = BN_ANALYSIS if spec.name == DECODE else RAW_BYTES
        assert spec.requirement == expected
        assert bool(spec.bn_sources) is (expected == BN_ANALYSIS)
        if expected == RAW_BYTES:
            assert "path" in spec.input_schema["required"]
        else:
            assert {"analysis", "path"} <= set(spec.input_schema["required"])
    assert adapter.PLUGIN_ID == "cortexm-bringup" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["cortexm-bringup"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "cortexm-bringup.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "cortexm-bringup.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/cortexm-bringup", "ref": "1.0.2"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "firmware.bin", BASIC)
    svd = write(tmp_path, "device.svd", SVD_XML)
    assert code(registry.dispatch(ANALYZE, {"path": path, "load_address": BASIC_LOAD})) == "plugin_unavailable"
    assert code(registry.dispatch(PARSE_SVD, {"path": svd})) == "plugin_unavailable"
    result = registry.dispatch(DECODE, {"path": path, "load_address": BASIC_LOAD,
                                        "analysis": {"store_events": []}})
    assert code(result) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# cortexm-bringup.analyze (raw_bytes, pass 1)
# ---------------------------------------------------------------------------


def test_analyze_a_basic_image(cortexm_registry, basic):
    result = cortexm_registry().dispatch(ANALYZE, {"path": basic, "load_address": BASIC_LOAD})
    data = ok(result, ANALYZE)
    assert data["format"] == "cortexm-bringup" and data["version"] == 1
    assert data["profile"] == "armv7-m" and data["profile_source"] == "evidence"
    assert data["applied"] is True and data["decoded"] is False
    assert len(data["tables"]) == 1
    table = data["tables"][0]
    assert table["status"] == "APPLY" and table["primary"] is True and "suggested_base" not in table
    assert data["handlers"] and all(h["name"] for h in data["handlers"])
    assert "SCB" in data["blocks"] and data["vtor"] == []
    assert data["mpu_regions"] == 0 and data["sau_regions"] == 0 and data["unresolved"] == 0
    assert "sram" in data and data["sram"][0] == 0x20000000 and "nsc" not in data
    assert result["meta"]["bytes_read"] == len(BASIC)
    assert result["meta"]["inputs"][0]["sha256"] == BASIC_SHA256


def test_analyze_a_secure_image_finds_veneers(cortexm_registry, secure):
    data = ok(cortexm_registry().dispatch(ANALYZE, {"path": secure, "load_address": SECURE_LOAD}), ANALYZE)
    assert data["profile"] == "armv8-m.main"
    assert data["veneers"] == [[0x10000300, 0x10000400]]
    assert "nsc" in data and data["nsc"] == [0x10000300, 0x10000320]
    assert "SAU" in data["blocks"]


def test_analyze_with_an_svd_takes_the_profile_from_the_cpu(cortexm_registry, basic, tmp_path):
    svd = write(tmp_path, "device.svd", SVD_XML)
    data = ok(cortexm_registry().dispatch(ANALYZE, {"path": basic, "load_address": BASIC_LOAD, "svd_path": svd}),
              ANALYZE)
    # the SVD <cpu>CM4 resolves the profile; the SVD is read without reaching any live Binary Ninja state
    assert data["profile"] == "armv7-m" and data["profile_source"] == "SVD"
    assert data["applied"] is True and data["tables"][0]["status"] == "APPLY"


def test_analyze_reports_a_base_mismatch(cortexm_registry, basic):
    # the table entries encode 0x0800xxxx addresses; mapped at 0 they fit no handler, so nothing is applied
    result = cortexm_registry().dispatch(ANALYZE, {"path": basic, "load_address": "0x0"})
    data = ok(result, ANALYZE)
    assert data["applied"] is False and data["tables"][0]["status"] == "BASE_MISMATCH"
    assert data["tables"][0]["suggested_base"] == 0x08000000 and data["handlers"] == []
    assert any("load address" in warning for warning in result["warnings"])


def test_decode_on_a_base_mismatch_does_not_check_vtor(cortexm_registry, basic):
    result = cortexm_registry().dispatch(DECODE, {"path": basic, "load_address": "0x0",
                                                  "analysis": {"store_events": STORE_EVENTS[:1]}})
    data = ok(result, DECODE)
    assert data["applied"] is False and data["decoded"] is True
    assert "not checked" in data["vtor"][0]["outcome"]
    assert any("load address" in warning for warning in result["warnings"])


def test_analyze_with_an_oversized_svd_is_limit_exceeded(cortexm_registry, basic, tmp_path):
    # a run of more than 65536 bytes with no tag trips the SVD parser's MAX_RUN cap
    svd = write(tmp_path, "huge.svd", b"<device><name>" + b"A" * 70000 + b"</name></device>")
    result = cortexm_registry().dispatch(ANALYZE, {"path": basic, "load_address": BASIC_LOAD, "svd_path": svd})
    assert code(result) == "limit_exceeded"


def test_analyze_without_core_peripherals_or_sram(cortexm_registry, basic):
    data = ok(cortexm_registry().dispatch(ANALYZE, {"path": basic, "load_address": BASIC_LOAD,
                                                    "map_core_peripherals": False, "max_sram_size": 0}), ANALYZE)
    assert data["blocks"] == [] and "sram" not in data


def test_analyze_rejects_a_non_32_bit_load_address(cortexm_registry, basic):
    result = cortexm_registry().dispatch(ANALYZE, {"path": basic, "load_address": "0x100000000"})
    assert code(result) == "invalid_input" and "32-bit" in result["error"]["message"]


def test_analyze_needs_a_load_address(cortexm_registry, basic):
    assert code(cortexm_registry().dispatch(ANALYZE, {"path": basic})) == "invalid_input"


def test_analyze_rejects_a_bad_profile(cortexm_registry, basic):
    result = cortexm_registry().dispatch(ANALYZE, {"path": basic, "load_address": BASIC_LOAD, "profile": "armv9"})
    assert code(result) == "invalid_input"


def test_empty_image_is_unsupported(cortexm_registry, tmp_path):
    path = write(tmp_path, "empty.bin", b"")
    for arguments in ({"path": path, "load_address": BASIC_LOAD},
                      {"path": path, "load_address": BASIC_LOAD, "analysis": {"store_events": []}}):
        name = DECODE if "analysis" in arguments else ANALYZE
        result = cortexm_registry().dispatch(name, arguments)
        assert code(result) == "unsupported_binary" and "is empty" in result["error"]["message"]


# ---------------------------------------------------------------------------
# cortexm-bringup.parse_svd (raw_bytes)
# ---------------------------------------------------------------------------


def test_parse_svd(cortexm_registry, tmp_path):
    path = write(tmp_path, "device.svd", SVD_XML)
    data = ok(cortexm_registry().dispatch(PARSE_SVD, {"path": path}), PARSE_SVD)
    assert data["device_name"] == "TESTDEV" and data["cpu_name"] == "CM4" and data["profile_hint"] == "armv7-m"
    assert data["mpu_present"] is True and data["fpu_present"] is True and data["vtor_present"] is True
    assert data["nvic_prio_bits"] == 4 and data["num_interrupts"] is None and data["irq_count"] == 38
    assert data["interrupts"]["total"] == 1
    assert data["interrupts"]["items"][0] == {"value": 37, "name": "USART1", "description": "usart",
                                              "peripheral": "USART1"}


def test_parse_svd_pages_interrupts(cortexm_registry, tmp_path):
    interrupts = "".join(f"<interrupt><name>IRQ{n}</name><value>{n}</value></interrupt>" for n in range(5))
    xml = (b'<?xml version="1.0"?>\n<device><name>D</name><peripherals><peripheral><name>P</name>'
           + interrupts.encode("utf-8") + b"</peripheral></peripherals></device>\n")
    path = write(tmp_path, "many.svd", xml)
    page = ok(cortexm_registry().dispatch(PARSE_SVD, {"path": path, "limit": 2}), PARSE_SVD)["interrupts"]
    assert page["total"] == 5 and page["returned"] == 2 and page["next_offset"] == 2


def test_parse_svd_not_a_device_is_analysis_failed(cortexm_registry, tmp_path):
    path = write(tmp_path, "other.xml", b"<?xml version='1.0'?>\n<root><a/></root>\n")
    result = cortexm_registry().dispatch(PARSE_SVD, {"path": path})
    assert code(result) == "analysis_failed" and "not a CMSIS-SVD file" in result["error"]["message"]


def test_parse_svd_malformed_is_analysis_failed(cortexm_registry, tmp_path):
    path = write(tmp_path, "broken.svd", b"<device><name>oops")
    assert code(cortexm_registry().dispatch(PARSE_SVD, {"path": path})) == "analysis_failed"


def test_parse_svd_limit_is_limit_exceeded(cortexm_registry, tmp_path):
    # a run of more than 65536 bytes with no tag trips the SVD parser's MAX_RUN cap
    xml = b"<device><name>" + b"A" * 70000 + b"</name></device>"
    path = write(tmp_path, "huge.svd", xml)
    assert code(cortexm_registry().dispatch(PARSE_SVD, {"path": path})) == "limit_exceeded"


def test_parse_svd_empty_is_unsupported(cortexm_registry, tmp_path):
    path = write(tmp_path, "empty.svd", b"")
    assert code(cortexm_registry().dispatch(PARSE_SVD, {"path": path})) == "unsupported_binary"


# ---------------------------------------------------------------------------
# cortexm-bringup.decode_register_writes (bn_analysis, pass 2)
# ---------------------------------------------------------------------------


def test_decode_register_writes(cortexm_registry, basic):
    result = cortexm_registry().dispatch(DECODE, {"path": basic, "load_address": BASIC_LOAD,
                                                  "analysis": {"store_events": STORE_EVENTS,
                                                               "bitband_refs": BITBAND_REFS}})
    data = ok(result, DECODE)
    assert data["decoded"] is True and data["profile"] == "armv7-m"
    assert len(data["vtor"]) == 1 and "primary vector table" in data["vtor"][0]["outcome"]
    assert data["mpu_regions"] == 1 and data["sau_regions"] == 0 and data["unresolved"] == 1
    assert result["meta"]["analysis_source"] == "caller_supplied"


def test_decode_with_no_store_events_runs(cortexm_registry, basic):
    data = ok(cortexm_registry().dispatch(DECODE, {"path": basic, "load_address": BASIC_LOAD,
                                                   "analysis": {"store_events": []}}), DECODE)
    assert data["decoded"] is True and data["vtor"] == [] and data["mpu_regions"] == 0


def test_decode_rejects_bad_analysis(cortexm_registry, basic):
    registry = cortexm_registry()
    missing = registry.dispatch(DECODE, {"path": basic, "load_address": BASIC_LOAD, "analysis": {}})
    assert code(missing) == "invalid_input"
    extra = registry.dispatch(DECODE, {"path": basic, "load_address": BASIC_LOAD,
                                       "analysis": {"store_events": [], "other": []}})
    assert code(extra) == "invalid_input"
    bad_item = registry.dispatch(DECODE, {"path": basic, "load_address": BASIC_LOAD,
                                          "analysis": {"store_events": [{"function": 0, "site": 0, "address": 0}]}})
    assert code(bad_item) == "invalid_input" and "$.analysis.store_events[0]" in bad_item["error"]["message"]


def test_decode_needs_a_load_address(cortexm_registry, basic):
    result = cortexm_registry().dispatch(DECODE, {"path": basic, "analysis": {"store_events": []}})
    assert code(result) == "invalid_input"


# ---------------------------------------------------------------------------
# the optional SVD file in analyze/decode
# ---------------------------------------------------------------------------


def test_bad_svd_file_is_reported(cortexm_registry, basic, tmp_path):
    bad = write(tmp_path, "bad.svd", b"<root/>")
    result = cortexm_registry().dispatch(ANALYZE, {"path": basic, "load_address": BASIC_LOAD, "svd_path": bad})
    assert code(result) == "analysis_failed" and "could not be parsed" in result["error"]["message"]
    empty = write(tmp_path, "empty.svd", b"")
    result = cortexm_registry().dispatch(ANALYZE, {"path": basic, "load_address": BASIC_LOAD, "svd_path": empty})
    assert code(result) == "invalid_input" and "is empty" in result["error"]["message"]


# ---------------------------------------------------------------------------
# cancellation (stand-in core)
# ---------------------------------------------------------------------------


def test_core_cancellation_becomes_a_timeout(cortexm_registry, basic, monkeypatch):
    registry = cortexm_registry()
    errors = plugins.import_core("cortexm-bringup", "cortexm_bringup", "errors")

    def analyze(image, svd=None, options=None, existing=None, tick=None, progress=None):
        while True:
            if tick is not None:
                tick()
            time.sleep(0.01)

    stand_in_bringup(monkeypatch, analyze)
    result = registry.dispatch(ANALYZE, {"path": basic, "load_address": BASIC_LOAD},
                               deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"
    assert errors.AnalysisCancelled is not None  # the real errors module is still importable
