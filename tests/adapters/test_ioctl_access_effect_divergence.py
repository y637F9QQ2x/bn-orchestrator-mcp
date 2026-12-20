"""ioctl-access-effect-divergence adapter tests (need a checkout: see the plugin_registry fixture).

The plugin core joins a caller-supplied IOCTL dispatch table, privileged effect sinks, call graph and device
SDDL into a per-opcode declared-access vs handler-effect divergence verdict. It never reads a file, so the
only tool is bn_analysis. Every input here is a synthetic fact table built in the tests.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import ioctl_access_effect_divergence as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, StrictValidator, ToolSpec
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS

PLUGIN_ID = "ioctl-access-effect-divergence"
PACKAGE = "ioctl_access_effect_divergence"
SCAN = "ioctl-access-effect-divergence.scan"

# Control codes (CTL_CODE): FILE_DEVICE_UNKNOWN (0x22), METHOD_BUFFERED (0), chosen access tier.
ANY_WRITE = "0x222000"   # FILE_ANY_ACCESS, function 0x800
ANY_WRITE2 = "0x223000"  # FILE_ANY_ACCESS, function 0xc00
WRITE_OK = "0x22a000"    # FILE_WRITE_ACCESS, function 0x800
#: A DACL that grants Everyone (WD) generic-all: a standard user can open the device.
WORLD_SDDL = "D:(A;;GA;;;WD)"

#: One FILE_ANY_ACCESS opcode whose handler writes a file (a write under a no-access code), on a world device.
ONE_DIVERGENCE: Dict[str, Any] = {
    "ioctls": [{"code": ANY_WRITE, "handler": "HandlerWrite", "name": "IOCTL_WRITE"}],
    "effects": [{"func": "HandlerWrite", "sink": "ZwWriteFile"}],
    "device_sddl": WORLD_SDDL,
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
    assert spec.bn_sources == ("bn_functions", "bn_callees", "decompile_function", "bn_strings")
    StrictValidator.check_schema(spec.input_schema)
    StrictValidator.check_schema(spec.data_schema)
    assert spec.data_schema["type"] == "object"
    assert spec.input_schema["additionalProperties"] is False
    assert "analysis" in spec.input_schema["required"]
    assert "path" not in spec.input_schema["properties"]
    for name, schema in spec.input_schema["properties"].items():
        assert schema["description"].strip(), name


def test_title_is_one_line():
    (spec,) = adapter.TOOLS
    assert "\n" not in spec.title and 1 <= len(spec.title) <= 80


def test_example_arguments_validate():
    (spec,) = adapter.TOOLS
    args = spec.validate({"analysis": {"ioctls": [{"code": "0x1", "handler": "h"}]}})
    assert args["offset"] == 0 and args["limit"] == 50


def test_missing_plugin_still_lists_the_tool(registry):
    assert registry.get(SCAN) is not None
    result = registry.dispatch(SCAN, {"analysis": ONE_DIVERGENCE})
    assert result["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# ioctl-access-effect-divergence.scan
# ---------------------------------------------------------------------------


def test_scan_flags_a_world_reachable_divergence(plugin_registry):
    result = scan(plugin_registry, ONE_DIVERGENCE)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["counts"] == {"decoded_opcodes": 1, "divergent_opcodes": 1,
                              "by_severity": {"high": 1, "medium": 0, "low": 0, "info": 0}}
    page = data["findings"]
    assert page["total"] == 1
    (finding,) = page["items"]
    assert finding["code"] == "0x222000" and finding["declared_access"] == "FILE_ANY_ACCESS"
    assert finding["device_type"] == "FILE_DEVICE_UNKNOWN" and finding["function"] == 0x800
    assert finding["method"] == "METHOD_BUFFERED" and finding["is_any_access"] is True
    assert finding["is_method_neither"] is False
    assert finding["handler"] == "HandlerWrite" and finding["name"] == "IOCTL_WRITE"
    assert finding["effect"]["key"] == "file_write" and finding["effect"]["demands_write"] is True
    assert finding["gap_rights"] == ["write"] and finding["reachability"] == "standard-user"
    assert finding["severity"] == "high"
    assert finding["evidence"] == [{"func": "HandlerWrite", "sink": "ZwWriteFile"}]
    exposure = data["device_exposure"]
    assert exposure["level"] == "world" and exposure["reachable"] is True
    assert exposure["std_user_write"] is True and exposure["granted_sids"] == ["WD"]
    assert isinstance(data["summary"], str) and "divergence" in data["summary"]
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False


def test_scan_attributes_an_effect_through_the_call_graph(plugin_registry):
    analysis = {
        "ioctls": [{"code": ANY_WRITE, "handler": "Dispatch"}],
        "effects": [{"func": "DoWork", "sink": "ZwWriteFile"}],
        "call_graph": [{"caller": "Dispatch", "callee": "DoWork"}],
        "device_sddl": WORLD_SDDL,
    }
    data = scan(plugin_registry, analysis)["data"]
    (finding,) = data["findings"]["items"]
    assert finding["handler"] == "Dispatch" and finding["severity"] == "high"
    assert finding["evidence"] == [{"func": "DoWork", "sink": "ZwWriteFile"}]


def test_scan_without_sddl_is_conservative_and_warns(plugin_registry):
    analysis = {"ioctls": [{"code": ANY_WRITE, "handler": "H"}], "effects": [{"func": "H", "sink": "ZwWriteFile"}]}
    result = scan(plugin_registry, analysis)
    data = result["data"]
    (finding,) = data["findings"]["items"]
    assert finding["reachability"] == "unknown" and finding["severity"] == "medium"
    assert data["device_exposure"]["level"] == "unknown" and data["device_exposure"]["reachable"] is None
    assert any("no device SDDL was supplied" in item for item in result["warnings"])


def test_scan_unparseable_sddl_is_unknown_and_warns(plugin_registry):
    # An SDDL with no DACL (D:) component parses to an unknown exposure with a note.
    analysis = {"ioctls": [{"code": ANY_WRITE, "handler": "H"}], "effects": [{"func": "H", "sink": "ZwWriteFile"}],
                "device_sddl": "O:BAG:BA"}
    result = scan(plugin_registry, analysis)
    data = result["data"]
    assert data["device_exposure"]["level"] == "unknown" and data["device_exposure"]["reachable"] is None
    assert data["device_exposure"]["notes"]
    assert any("could not be parsed" in item for item in result["warnings"])


def test_scan_no_divergence_is_an_honest_empty_answer(plugin_registry):
    analysis = {"ioctls": [{"code": WRITE_OK, "handler": "H"}], "effects": [{"func": "H", "sink": "ZwWriteFile"}],
                "device_sddl": WORLD_SDDL}
    result = scan(plugin_registry, analysis)
    data = result["data"]
    assert data["counts"]["decoded_opcodes"] == 1 and data["counts"]["divergent_opcodes"] == 0
    assert data["findings"]["items"] == []
    assert any("no declared-access vs handler-effect divergence was found" in item for item in result["warnings"])


def test_scan_pages_the_findings(plugin_registry):
    analysis = {
        "ioctls": [{"code": ANY_WRITE, "handler": "H1"}, {"code": ANY_WRITE2, "handler": "H2"}],
        "effects": [{"func": "H1", "sink": "ZwWriteFile"}, {"func": "H2", "sink": "ZwWriteFile"}],
    }
    result = scan(plugin_registry, analysis, limit=1)
    page = result["data"]["findings"]
    assert page["returned"] == 1 and page["total"] == 2 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_scan_skips_an_out_of_range_code_with_a_warning(plugin_registry):
    result = scan(plugin_registry, {"ioctls": [{"code": "0x100000000", "handler": "H"}]})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["counts"]["decoded_opcodes"] == 0 and data["truncated"] is True
    assert result["meta"]["truncated"] is True
    assert any("0..2**32-1" in item or "0..2^32-1" in item for item in result["warnings"])


def test_scan_empty_dispatch_table(plugin_registry):
    result = scan(plugin_registry, {"ioctls": []})
    assert result["ok"] is True, result["error"]
    assert result["data"]["counts"] == {"decoded_opcodes": 0, "divergent_opcodes": 0,
                                        "by_severity": {"high": 0, "medium": 0, "low": 0, "info": 0}}
    assert any("no IOCTL opcodes were supplied" in item for item in result["warnings"])


def test_scan_rejects_bad_arguments(plugin_registry):
    bad = [
        ({"analysis": {}}, "$.analysis"),
        ({"analysis": {"ioctls": [{"code": "0x1"}]}}, "$.analysis.ioctls[0]"),
        ({"analysis": {"ioctls": [{"code": "0xZZ", "handler": "h"}]}}, "$.analysis.ioctls[0].code"),
        ({"analysis": {"ioctls": "x"}}, "$.analysis.ioctls"),
        ({"analysis": ONE_DIVERGENCE, "path": "C:/x"}, "$"),
    ]
    registry = plugin_registry(PLUGIN_ID)
    for arguments, location in bad:
        result = registry.dispatch(SCAN, arguments)
        assert result["error"]["code"] == "invalid_input" and location in result["error"]["message"], arguments


# ---------------------------------------------------------------------------
# core error translation (stand-in core)
# ---------------------------------------------------------------------------


class _StandInDiverge:
    """The real diverge module with ``analyze`` replaced, to reach the error-translation branches."""

    def __init__(self, real: Any, analyze_impl: Any) -> None:
        self._real = real
        self.analyze = analyze_impl

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


def _raiser(exc):
    def analyze_impl(document, limits=None, should_cancel=None):
        raise exc
    return analyze_impl


def _install_stand_in(monkeypatch, make_analyze):
    """Replace ``analyze`` in the diverge module the adapter imports, sharing one PluginManager so the
    core exception classes the stand-in raises are the ones the adapter catches."""
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    errs = manager.import_core(PLUGIN_ID, PACKAGE, "errors")
    analyze_impl = make_analyze(errs)

    def fake_import(plugin_id, pkg, module=""):
        loaded = manager.import_core(plugin_id, pkg, module)
        return _StandInDiverge(loaded, analyze_impl) if module == "diverge" else loaded

    monkeypatch.setattr(plugins, "import_core", fake_import)


def test_core_parse_error_becomes_input_error(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN_ID)
    _install_stand_in(monkeypatch, lambda errs: _raiser(errs.ParseError("boom", "ioctls")))
    result = registry.dispatch(SCAN, {"analysis": ONE_DIVERGENCE})
    assert result["error"]["code"] == "invalid_input" and "boom" in result["error"]["message"]


def test_core_limit_error_becomes_limit_exceeded(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN_ID)
    _install_stand_in(monkeypatch, lambda errs: _raiser(errs.LimitError("too big")))
    result = registry.dispatch(SCAN, {"analysis": ONE_DIVERGENCE})
    assert result["error"]["code"] == "limit_exceeded" and "too big" in result["error"]["message"]
