"""trust-boundary-provenance adapter tests (need a checkout: see the plugin_registry fixture).

The plugin core composes Binary Ninja facts (per handler: the input sources with their provenance signals
and the forward-reach of each source to a consuming operation) into a per-handler trust-tier and
boundary-read map, and never reads a file, so the single tool is bn_analysis. All inputs here are synthetic
fact tables built in the tests.
"""

from __future__ import annotations

import time
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import trust_boundary_provenance as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, StrictValidator, ToolSpec
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS

PLUGIN_ID = "trust-boundary-provenance"
SCAN = "trust-boundary-provenance.scan"

#: A component with one wire boundary read, one revalidated authenticated-caller read, an unresolved wire
#: source, a trusted-only handler (no name / address), an authenticated-caller boundary read, and an empty
#: handler (no source).
COMPONENT = {
    "name": "IFoo",
    "binary": "foo.dll",
    "handlers": [
        {
            "name": "RpcOpen",
            "address": "0x1000",
            "sources": [
                {"name": "pBuf", "origin": "wire receive buffer", "kind": "conformant_string"},
                {"name": "mode", "value": 3},
            ],
            "reaches": [
                {"source": "pBuf", "operation": "memcpy"},
                {"source": "pBuf", "operation": "index", "revalidated": True},
                {"source": "mode", "operation": "cmp"},
            ],
        },
        {
            "name": "RpcClose",
            "sources": [{"name": "token", "origin": "authenticated caller token"}],
            "reaches": [{"source": "token", "operation": "index", "guards": ["SeAccessCheck"]}],
        },
        {
            "sources": [{"name": "x", "origin": "local computation"}],
            "reaches": [],
        },
        {
            "name": "RpcUnresolved",
            "sources": [{"name": "y", "origin": "wire request"}],
            "reaches": [],
        },
        {
            "name": "RpcCallerUnval",
            "sources": [{"name": "sid", "origin": "caller identity"}],
            "reaches": [{"source": "sid", "operation": "index"}],
        },
        {"name": "RpcEmpty"},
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
    assert spec.bn_sources == ("bn_functions", "bn_backward_slice", "bn_forward_reach", "bn_guards")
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
    args = spec.validate({"analysis": COMPONENT})
    assert args["offset"] == 0 and args["limit"] == 50 and args["treat_unknown_as_untrusted"] is True


def test_missing_plugin_still_lists_the_tool(registry):
    assert registry.get(SCAN) is not None
    assert registry.dispatch(SCAN, {"analysis": COMPONENT})["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------


def test_scan_builds_the_provenance_map(plugin_registry):
    result = scan(plugin_registry, COMPONENT)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["component"] == "IFoo" and data["binary"] == "foo.dll"
    assert data["handlers_seen"] == 6 and data["handlers_analyzed"] == 6
    assert data["exposure_counts"]["unvalidated-wire"] == 1
    assert data["exposure_counts"]["unvalidated-caller"] == 1
    assert data["exposure_counts"]["revalidated"] == 1
    assert data["exposure_counts"]["unresolved"] == 1
    assert data["exposure_counts"]["trusted-only"] == 1
    assert data["exposure_counts"]["no-source"] == 1
    assert data["tier_counts"]["wire-untrusted"] == 2  # pBuf and y
    assert set(data["exposed_handlers"]) == {"RpcOpen", "RpcCallerUnval"}
    rows = {row["name"]: row for row in data["rows"]["items"]}
    assert data["rows"]["total"] == 6

    wire = rows["RpcOpen"]
    assert wire["address"] == "0x1000" and wire["exposure"] == "unvalidated-wire"
    assert wire["score"] == 90 and wire["is_exposed"] is True and wire["worst_tier"] == "wire-untrusted"
    pbuf = [s for s in wire["sources"] if s["name"] == "pBuf"][0]
    assert pbuf["tier"] == "wire-untrusted" and pbuf["is_boundary"] is True
    assert pbuf["origin"] == "wire receive buffer" and pbuf["kind"] == "conformant_string"
    assert pbuf["reasons"]  # a non-empty explanation
    mode = [s for s in wire["sources"] if s["name"] == "mode"][0]
    assert mode["tier"] == "constant" and mode["kind"] is None and mode["origin"] is None
    memcpy = [e for e in wire["boundary_reads"] if e["operation"] == "memcpy"][0]
    assert memcpy["op_kind"] == "copy" and memcpy["is_boundary_read"] is True and memcpy["revalidation"] is None
    reval = wire["revalidated_reads"][0]
    assert reval["operation"] == "index" and reval["revalidated"] is True and reval["revalidation"] is None
    assert [e["operation"] for e in wire["trusted_reads"]] == ["cmp"]

    guarded = rows["RpcClose"]
    assert guarded["exposure"] == "revalidated" and guarded["score"] == 15 and guarded["is_exposed"] is False
    edge = guarded["revalidated_reads"][0]
    assert edge["revalidated"] is True and edge["revalidation"] == "SeAccessCheck"
    assert edge["is_boundary_read"] is False and edge["tier"] == "authenticated-caller"

    caller = rows["RpcCallerUnval"]
    assert caller["exposure"] == "unvalidated-caller" and caller["score"] == 60
    assert caller["worst_tier"] == "authenticated-caller"

    unresolved = rows["RpcUnresolved"]
    assert unresolved["exposure"] == "unresolved" and unresolved["unresolved_sources"] == ["y"]

    empty = rows["RpcEmpty"]
    assert empty["exposure"] == "no-source" and empty["sources"] == [] and empty["worst_tier"] == "constant"

    # the trusted-only handler carries no name and no address
    trusted = [row for row in data["rows"]["items"] if row["name"] is None][0]
    assert trusted["address"] is None and trusted["exposure"] == "trusted-only" and trusted["score"] == 5
    assert trusted["sources"][0]["tier"] == "locally-derived"

    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False


def test_scan_empty_component_is_an_honest_answer(plugin_registry):
    result = scan(plugin_registry, {"handlers": []})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["component"] is None and data["binary"] is None
    assert data["handlers_seen"] == 0 and data["rows"]["total"] == 0 and data["rows"]["items"] == []
    assert data["exposed_handlers"] == [] and data["tier_counts"] == {}
    assert data["exposure_counts"]["no-source"] == 0


def test_scan_pages_the_rows(plugin_registry):
    result = scan(plugin_registry, COMPONENT, limit=2)
    page = result["data"]["rows"]
    assert page["returned"] == 2 and page["total"] == 6 and page["next_offset"] == 2
    assert result["meta"]["truncated"] is True


def test_scan_treat_unknown_as_trusted_changes_the_verdict(plugin_registry):
    analysis = {"handlers": [{
        "name": "H",
        "sources": [{"name": "m"}],  # no provenance signal: tier unknown
        "reaches": [{"source": "m", "operation": "memcpy"}],
    }]}
    conservative = scan(plugin_registry, analysis)["data"]["rows"]["items"][0]
    assert conservative["exposure"] == "unvalidated-wire" and conservative["worst_tier"] == "unknown"
    relaxed = scan(plugin_registry, analysis, treat_unknown_as_untrusted=False)["data"]["rows"]["items"][0]
    assert relaxed["exposure"] == "trusted-only"


def test_scan_accepts_hex_and_integer_addresses(plugin_registry):
    analysis = {"handlers": [
        {"name": "Kern", "address": "0xfffff80000001234", "sources": [{"name": "a", "origin": "wire"}],
         "reaches": [{"source": "a", "operation": "memcpy"}]},
        {"name": "Dec", "address": 4096, "sources": []},
    ]}
    rows = {row["name"]: row for row in scan(plugin_registry, analysis)["data"]["rows"]["items"]}
    assert rows["Kern"]["address"] == "0xfffff80000001234"
    assert rows["Dec"]["address"] == "0x1000"


def test_scan_rejects_bad_arguments(plugin_registry):
    bad = [
        ({"analysis": {}}, "$.analysis"),
        ({"analysis": {"handlers": [{"sources": [{"kind": "x"}]}]}}, "$.analysis.handlers[0].sources[0]"),
        ({"analysis": {"handlers": [{"reaches": [{"source": "a"}]}]}}, "$.analysis.handlers[0].reaches[0]"),
        ({"analysis": {"handlers": [{"address": "0xZZ"}]}}, "$.analysis.handlers[0].address"),
        ({"analysis": {"handlers": "x"}}, "$.analysis.handlers"),
        ({"analysis": COMPONENT, "path": "C:/x"}, "$"),
    ]
    registry = plugin_registry(PLUGIN_ID)
    for arguments, location in bad:
        result = registry.dispatch(SCAN, arguments)
        assert result["error"]["code"] == "invalid_input" and location in result["error"]["message"], arguments


def test_deadline_before_the_core_runs(plugin_registry):
    registry = plugin_registry(PLUGIN_ID)
    result = registry.dispatch(SCAN, {"analysis": COMPONENT}, deadline=time.monotonic() - 1)
    assert result["error"]["code"] == "timeout"


# ---------------------------------------------------------------------------
# error translation, truncation and cancellation (stand-in core)
# ---------------------------------------------------------------------------


class StandInCore:
    """A stand-in for the core package whose ``build_provenance_map`` reaches the adapter's defensive branches."""

    def __init__(self, real: Any, build_impl: Any) -> None:
        self.ParseError = real.ParseError
        self.LimitError = real.LimitError
        self.build_provenance_map = build_impl


def with_stand_in(monkeypatch, build_impl):
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    real = manager.import_core(PLUGIN_ID, adapter.PACKAGE)

    def fake_import(plugin_id, pkg, module=""):
        loaded = manager.import_core(plugin_id, pkg, module)
        return StandInCore(real, build_impl) if module == "" else loaded

    monkeypatch.setattr(plugins, "import_core", fake_import)
    return real


def test_core_parse_error_becomes_input_error(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN_ID)

    def build_impl(component, *, treat_unknown_as_untrusted=True):
        raise real.ParseError("boom", "handler 0")

    real = with_stand_in(monkeypatch, build_impl)
    result = registry.dispatch(SCAN, {"analysis": COMPONENT})
    assert result["error"]["code"] == "invalid_input"
    assert "malformed" in result["error"]["message"] and "boom" in result["error"]["message"]


def test_core_limit_error_becomes_limit_exceeded(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN_ID)

    def build_impl(component, *, treat_unknown_as_untrusted=True):
        raise real.LimitError("too much aggregate work")

    real = with_stand_in(monkeypatch, build_impl)
    result = registry.dispatch(SCAN, {"analysis": COMPONENT})
    assert result["error"]["code"] == "limit_exceeded" and "too much aggregate work" in result["error"]["message"]


def test_core_truncation_is_surfaced(plugin_registry, monkeypatch):
    registry = plugin_registry(PLUGIN_ID)

    def build_impl(component, *, treat_unknown_as_untrusted=True):
        return {
            "component": "C", "binary": "", "handlers_seen": 99999, "handlers_analyzed": 0,
            "truncated": True, "warnings": ["input lists at least 99999 handlers"],
            "exposure_counts": {exposure: 0 for exposure in adapter.EXPOSURES}, "tier_counts": {},
            "exposed_handlers": [], "rows": [],
        }

    with_stand_in(monkeypatch, build_impl)
    result = registry.dispatch(SCAN, {"analysis": COMPONENT})
    assert result["ok"] is True, result["error"]
    assert result["meta"]["truncated"] is True
    assert any("at least 99999 handlers were present" in warning for warning in result["warnings"])
    assert any("input lists at least 99999 handlers" in warning for warning in result["warnings"])
