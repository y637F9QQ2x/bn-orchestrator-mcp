"""ob-handle-accessmode-confusion adapter tests (need a checkout: see the plugin_registry fixture).

The plugin core consumes Binary Ninja facts (the handle backward slice and the AccessMode operand of each
object-manager handle-dereference call site) and never reads a file, so the single tool is bn_analysis. All
inputs here are synthetic fact tables built in the tests.
"""

from __future__ import annotations

import time
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import ob_handle_accessmode_confusion as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, StrictValidator, ToolSpec
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS

PLUGIN_ID = "ob-handle-accessmode-confusion"
SCAN = "ob-handle-accessmode-confusion.scan"

#: A driver with one real confusion (attacker-origin handle + forced KernelMode), a requestor-mode-guarded
#: site, a driver-origin site, an unknown-AccessMode site, and one call to an unmodeled routine (skipped).
DRIVER = {
    "ob_call_sites": [
        {"func": "IoctlHandler", "callee": "ObReferenceObjectByHandle",
         "handle_sources": ["Irp->AssociatedIrp.SystemBuffer"], "access_mode_const": 0, "addr": "0x1000"},
        {"func": "IoctlHandler", "callee": "ObReferenceObjectByHandleWithTag",
         "handle_sources": ["(char *)SystemBuffer + 8"], "access_mode_const": 0,
         "access_mode_sources": ["Irp->RequestorMode"], "addr": 4100},
        {"func": "OpenDeviceObject", "callee": "ObOpenObjectByPointer",
         "handle_sources": ["ZwCreateFile_result"], "access_mode_const": 0},
        {"func": "Unknown", "callee": "ObReferenceObjectByHandle", "handle_sources": ["foo"]},
        {"func": "Helper", "callee": "memcpy"},
    ],
}


@pytest.fixture
def plugin_registry(tmp_path):
    """The conftest factory, but over the built-in tools and this adapter's tools only (contract section 15)."""

    def build(*plugin_ids: str, **overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        missing = [plugin_id for plugin_id in plugin_ids if manager.package_dir(plugin_id) is None]
        if missing:
            message = f"plugin checkout not found: {', '.join(missing)} (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)),
                        include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(list(builtin_tools()) + list(adapter.TOOLS), config)

    return build


@pytest.fixture
def registry(config):
    """No plugin roots: every scan call must answer plugin_unavailable."""
    return Registry(list(builtin_tools()) + list(adapter.TOOLS), config)


def scan(plugin_registry, analysis, **arguments):
    arguments["analysis"] = analysis
    return plugin_registry(PLUGIN_ID).dispatch(SCAN, arguments)


# ---------------------------------------------------------------------------
# tool specification
# ---------------------------------------------------------------------------


def test_tool_spec_is_valid_and_matches_the_manifest():
    assert [spec.name for spec in adapter.TOOLS] == [SCAN]
    (spec,) = adapter.TOOLS
    assert isinstance(spec, ToolSpec)
    assert spec.requirement == BN_ANALYSIS
    assert spec.bn_sources == ("bn_functions", "bn_callees", "bn_backward_slice", "decompile_function")
    StrictValidator.check_schema(spec.input_schema)
    StrictValidator.check_schema(spec.data_schema)
    assert spec.data_schema["type"] == "object"
    assert spec.input_schema["additionalProperties"] is False
    assert "path" not in spec.input_schema["properties"]
    assert "analysis" in spec.input_schema["properties"]
    for name, schema in spec.input_schema["properties"].items():
        assert schema["description"].strip(), name


def test_title_is_one_line():
    (spec,) = adapter.TOOLS
    assert "\n" not in spec.title and 1 <= len(spec.title) <= 80
    assert len(spec.name) <= 63


def test_example_arguments_validate():
    (spec,) = adapter.TOOLS
    args = spec.validate({"analysis": DRIVER})
    assert args["offset"] == 0 and args["limit"] == 50


def test_missing_plugin_still_lists_the_tool(registry):
    assert registry.get(SCAN) is not None
    assert registry.dispatch(SCAN, {"analysis": DRIVER})["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------


def test_scan_finds_the_confusion(plugin_registry):
    result = scan(plugin_registry, DRIVER)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["site_count"] == 4 and data["confusion_count"] == 1
    assert data["truncated"] is False and data["capped"] is False
    assert "1 AccessMode KernelMode confusion" in data["summary"]
    rows = data["findings"]["items"]
    assert data["findings"]["total"] == 4
    first = rows[0]  # confusions are ordered first
    assert first["confused"] is True and first["func"] == "IoctlHandler"
    assert first["callee"] == "ObReferenceObjectByHandle" and first["addr"] == "0x1000"
    assert first["handle_origin"]["attacker_origin"] is True
    assert "SystemBuffer" in first["handle_origin"]["matched"]
    assert first["access_mode"]["kind"] == "kernel_const" and first["access_mode"]["const"] == "0x0"
    assert all(row["confused"] is False for row in rows[1:])
    # the requestor-mode site is safe; the driver-origin and unknown-mode sites are not confusions
    by_callee = {row["callee"]: row for row in rows}
    assert by_callee["ObReferenceObjectByHandleWithTag"]["access_mode"]["kind"] == "requestor_mode"
    assert by_callee["ObReferenceObjectByHandleWithTag"]["access_mode"]["matched_sources"] == ["RequestorMode"]
    unknown = [row for row in rows if row["func"] == "Unknown"][0]
    assert unknown["access_mode"]["kind"] == "unknown" and unknown["access_mode"]["const"] is None
    assert unknown["addr"] is None
    assert any("outside the modeled" in warning for warning in result["warnings"])
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False


def test_scan_empty_is_an_honest_clean_answer(plugin_registry):
    result = scan(plugin_registry, {"ob_call_sites": []})
    data = result["data"]
    assert data["site_count"] == 0 and data["confusion_count"] == 0
    assert data["findings"]["total"] == 0 and data["findings"]["items"] == []
    assert "0 AccessMode KernelMode confusion" in data["summary"]
    assert any("can hide one" in warning for warning in result["warnings"])


def test_scan_pages_the_findings(plugin_registry):
    result = scan(plugin_registry, DRIVER, limit=1)
    page = result["data"]["findings"]
    assert page["returned"] == 1 and page["total"] == 4 and page["next_offset"] == 1
    assert page["items"][0]["confused"] is True  # the confusion still surfaces on the first page
    assert result["meta"]["truncated"] is True


def test_scan_marks_truncated_when_the_core_drops_a_label(plugin_registry):
    analysis = {"ob_call_sites": [
        {"func": "H", "callee": "ObReferenceObjectByHandle", "handle_sources": ["ok", "bad\nlabel"]},
    ]}
    result = scan(plugin_registry, analysis)
    assert result["ok"] is True, result["error"]
    assert result["data"]["truncated"] is True and result["meta"]["truncated"] is True
    assert any("control character" in warning for warning in result["warnings"])
    assert result["data"]["findings"]["items"][0]["handle_origin"]["sources"] == ["ok"]


def test_scan_accepts_hex_and_integer_addresses(plugin_registry):
    analysis = {"ob_call_sites": [
        {"func": "H", "callee": "ObReferenceObjectByHandle", "handle_sources": ["SystemBuffer"],
         "access_mode_const": "0x0", "addr": "0xfffff80000001234"},
    ]}
    data = scan(plugin_registry, analysis)["data"]
    assert data["confusion_count"] == 1
    assert data["findings"]["items"][0]["addr"] == "0xfffff80000001234"


def test_scan_rejects_bad_arguments(plugin_registry):
    bad = [
        ({"analysis": {}}, "$.analysis"),
        ({"analysis": {"ob_call_sites": [{"callee": "ObReferenceObjectByHandle"}]}},
         "$.analysis.ob_call_sites[0]"),
        ({"analysis": {"ob_call_sites": [{"func": "H", "callee": "ObReferenceObjectByHandle",
                                          "access_mode_const": "0xZZ"}]}},
         "$.analysis.ob_call_sites[0].access_mode_const"),
        ({"analysis": {"ob_call_sites": "x"}}, "$.analysis.ob_call_sites"),
        ({"analysis": DRIVER, "path": "C:/x"}, "$"),
    ]
    registry = plugin_registry(PLUGIN_ID)
    for arguments, location in bad:
        result = registry.dispatch(SCAN, arguments)
        assert result["error"]["code"] == "invalid_input" and location in result["error"]["message"], arguments


def test_deadline_before_the_core_runs(plugin_registry):
    registry = plugin_registry(PLUGIN_ID)
    result = registry.dispatch(SCAN, {"analysis": DRIVER}, deadline=time.monotonic() - 1)
    assert result["error"]["code"] == "timeout"


# ---------------------------------------------------------------------------
# error translation and cancellation (stand-in core)
# ---------------------------------------------------------------------------


class StandInCore:
    """A stand-in for the core package whose ``analyze`` reaches the adapter's defensive branches."""

    def __init__(self, analyze_impl: Any) -> None:
        self.analyze = analyze_impl


def with_stand_in(monkeypatch, analyze_impl):
    """Replace only the core package's ``analyze``; the errors and report modules stay real."""
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    real_errors = manager.import_core(PLUGIN_ID, adapter.PACKAGE, "errors")

    def fake_import(plugin_id, pkg, module=""):
        if module == "":
            return StandInCore(analyze_impl)
        return manager.import_core(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake_import)
    return real_errors


def test_core_parse_error_becomes_input_error(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN_ID)

    def analyze_impl(data, should_cancel=None):
        raise errs.ParseError("boom", "ob_call_sites")

    errs = with_stand_in(monkeypatch, analyze_impl)
    result = registry.dispatch(SCAN, {"analysis": DRIVER})
    assert result["error"]["code"] == "invalid_input"
    assert "malformed" in result["error"]["message"] and "boom" in result["error"]["message"]


def test_core_limit_error_becomes_limit_exceeded(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN_ID)

    def analyze_impl(data, should_cancel=None):
        raise errs.LimitError("too big")

    errs = with_stand_in(monkeypatch, analyze_impl)
    result = registry.dispatch(SCAN, {"analysis": DRIVER})
    assert result["error"]["code"] == "limit_exceeded" and "too big" in result["error"]["message"]


def test_core_cancellation_becomes_a_timeout(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN_ID)

    def analyze_impl(data, should_cancel=None):
        while not should_cancel():
            time.sleep(0.01)
        return None  # the adapter's ctx.check() raises before the result is read

    with_stand_in(monkeypatch, analyze_impl)
    result = registry.dispatch(SCAN, {"analysis": DRIVER}, deadline=time.monotonic() + 0.2)
    assert result["error"]["code"] == "timeout"
