"""wire-identity-trust adapter tests (need a wire-identity-trust checkout: see the plugin_registry fixture).

The plugin core consumes Binary Ninja facts (a backward slice and the impersonation sites on the deciding
path) and never reads a file, so every tool is bn_analysis or none.  All inputs here are synthetic fact
tables built in the tests.
"""

from __future__ import annotations

import time
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import wire_identity_trust as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, NONE, StrictValidator, ToolSpec
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS

FLAG = "wire-identity-trust.flag"
CALLS = "wire-identity-trust.classify_calls"
SOURCES = "wire-identity-trust.classify_sources"
KINDS = "wire-identity-trust.list_source_kinds"

#: A slice whose operand traces to a wire-supplied [in] SID (severity 5) and a server-side local value.
WIRE_SLICE = {
    "authz_slice": [
        {"node": "decide", "source_kind": "comparison", "addr": "0x1000", "decision": True},
        {"node": "pSid", "source_kind": "in_sid", "addr": "0x1010"},
        {"node": "ownSid", "source_kind": "server_identity", "addr": 4128},
    ],
    "handler": "RpcHandler",
    "handler_addr": "0x1000",
}
#: A slice with only local sources: the decision does not trace to the wire.
LOCAL_SLICE = {
    "authz_slice": [
        {"node": "tok", "source_kind": "impersonation_token", "addr": "0x2000"},
        {"node": "k", "source_kind": "constant"},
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
    """No plugin roots: every wire-identity-trust call must answer plugin_unavailable."""
    return Registry(list(builtin_tools()) + list(adapter.TOOLS), config)


def flag(plugin_registry, analysis, **arguments):
    arguments["analysis"] = analysis
    return plugin_registry("wire-identity-trust").dispatch(FLAG, arguments)


def classify_calls(plugin_registry, calls, **arguments):
    arguments["analysis"] = {"calls": calls, **arguments.pop("extra", {})}
    return plugin_registry("wire-identity-trust").dispatch(CALLS, arguments)


# ---------------------------------------------------------------------------
# tool specifications
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_match_the_manifest():
    assert [spec.name for spec in adapter.TOOLS] == [FLAG, CALLS, SOURCES, KINDS]
    assert [spec.requirement for spec in adapter.TOOLS] == [BN_ANALYSIS, BN_ANALYSIS, NONE, NONE]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec)
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert spec.input_schema["additionalProperties"] is False
        for name, schema in spec.input_schema["properties"].items():
            assert schema["description"].strip(), name
    flag_spec, calls_spec, sources_spec, kinds_spec = adapter.TOOLS
    assert flag_spec.bn_sources == ("bn_backward_slice", "bn_callees", "bn_call_paths")
    assert calls_spec.bn_sources == ("bn_callees", "bn_functions")
    assert sources_spec.bn_sources == () and kinds_spec.bn_sources == ()
    assert "path" not in flag_spec.input_schema["properties"]
    assert "analysis" not in sources_spec.input_schema["properties"]


def test_titles_are_distinct_and_one_line():
    titles = [spec.title for spec in adapter.TOOLS]
    assert len(set(titles)) == len(titles)
    for title in titles:
        assert "\n" not in title and 1 <= len(title) <= 80


def test_example_arguments_validate():
    flag_spec, calls_spec, sources_spec, kinds_spec = adapter.TOOLS
    args = flag_spec.validate({"analysis": WIRE_SLICE})
    assert args["offset"] == 0 and args["limit"] == 100
    args = sources_spec.validate({"kinds": ["in_pid"]})
    assert args["offset"] == 0 and args["limit"] == 100
    assert kinds_spec.validate({})["category"] == "all"


def test_missing_plugin_still_lists_the_tools(registry):
    calls = (
        (FLAG, {"analysis": WIRE_SLICE}),
        (CALLS, {"analysis": {"calls": [{"name": "x"}]}}),
        (SOURCES, {"kinds": ["in_pid"]}),
        (KINDS, {}),
    )
    for name, arguments in calls:
        assert registry.get(name) is not None
        assert registry.dispatch(name, arguments)["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# wire-identity-trust.flag
# ---------------------------------------------------------------------------


def test_flag_wire_identity_trusted(plugin_registry):
    result = flag(plugin_registry, WIRE_SLICE)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["verdict"] == "wire-identity-trusted" and data["flagged"] is True
    assert data["confidence"] == "high" and data["cwe"] == ["CWE-807", "CWE-290", "CWE-441"]
    source = data["wire_identity_source"]
    assert source["kind"] == "in_sid" and source["category"] == "wire" and source["severity"] == 5
    assert source["addr"] == "0x1010" and source["is_wire"] is True
    assert data["handler"] == "RpcHandler" and data["handler_addr"] == "0x1000"
    assert data["authz_decision_site"] == {"node": "decide", "addr": "0x1000"}
    assert data["impersonation_present"] is False and data["impersonation_present_anywhere"] is False
    assert data["slice"] == {"total_nodes": 3, "classified_nodes": 3, "wire_count": 1, "local_count": 1,
                             "unknown_count": 1, "truncated": False}
    page = data["wire_sources"]
    assert page["total"] == 1 and page["items"][0]["kind"] == "in_sid"
    assert data["impersonation_sites"] == []
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False


def test_flag_impersonation_guarded(plugin_registry):
    analysis = dict(WIRE_SLICE, impersonation_sites=[{"api": "RpcImpersonateClient", "addr": "0x1200",
                                                      "on_path": True}])
    data = flag(plugin_registry, analysis)["data"]
    assert data["verdict"] == "impersonation-guarded" and data["flagged"] is False
    assert data["impersonation_present"] is True and data["impersonation_present_anywhere"] is True
    assert data["cwe"] == []
    assert data["impersonation_sites"] == [{"api": "RpcImpersonateClient", "addr": "0x1200", "on_path": True}]


def test_flag_off_path_impersonation_still_fires(plugin_registry):
    analysis = dict(WIRE_SLICE, impersonation_sites=[{"api": "CoImpersonateClient"}])
    result = flag(plugin_registry, analysis)
    data = result["data"]
    assert data["verdict"] == "wire-identity-trusted"
    assert data["impersonation_present"] is False and data["impersonation_present_anywhere"] is True
    assert data["impersonation_sites"] == [{"api": "CoImpersonateClient", "addr": None, "on_path": False}]
    assert any("none lies on the deciding path" in item for item in result["warnings"])


def test_flag_no_wire_identity_and_empty_slice(plugin_registry):
    data = flag(plugin_registry, LOCAL_SLICE)["data"]
    assert data["verdict"] == "no-wire-identity" and data["flagged"] is False
    assert data["wire_identity_source"] is None and data["confidence"] == "n/a"
    assert data["authz_decision_site"] == {"node": "tok", "addr": "0x2000"}
    empty = flag(plugin_registry, {"authz_slice": []})["data"]
    assert empty["verdict"] == "no-wire-identity" and empty["authz_decision_site"] is None
    assert empty["handler"] == "handler" and empty["handler_addr"] is None


def test_flag_pages_the_wire_sources(plugin_registry):
    analysis = {"authz_slice": [{"node": f"p{i}", "source_kind": "in_pid"} for i in range(5)]}
    result = flag(plugin_registry, analysis, limit=2)
    page = result["data"]["wire_sources"]
    assert page["returned"] == 2 and page["total"] == 5 and page["next_offset"] == 2
    assert result["data"]["verdict"] == "wire-identity-trusted"
    assert result["meta"]["truncated"] is True


def test_flag_rejects_bad_arguments(plugin_registry):
    bad = [
        ({"analysis": {}}, "$.analysis"),
        ({"analysis": {"authz_slice": [{"source_kind": "in_pid"}]}}, "$.analysis.authz_slice[0]"),
        ({"analysis": {"authz_slice": [{"node": "x", "source_kind": "in_pid", "addr": "0xZZ"}]}},
         "$.analysis.authz_slice[0].addr"),
        ({"analysis": {"authz_slice": "x"}}, "$.analysis.authz_slice"),
        ({"analysis": WIRE_SLICE, "path": "C:/x"}, "$"),
    ]
    registry = plugin_registry("wire-identity-trust")
    for arguments, location in bad:
        result = registry.dispatch(FLAG, arguments)
        assert result["error"]["code"] == "invalid_input" and location in result["error"]["message"], arguments


# ---------------------------------------------------------------------------
# wire-identity-trust.classify_calls
# ---------------------------------------------------------------------------


def test_classify_calls_flags_a_wire_source(plugin_registry):
    calls = [{"name": "RpcServerInqCallAttributes", "address": "0x1000"}, {"name": "memcpy"}]
    result = classify_calls(plugin_registry, calls, extra={"handler": "H", "handler_addr": "0x900"})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["screen_verdict"] == "wire-identity-trusted" and data["flagged"] is True
    assert data["handler"] == "H" and data["handler_addr"] == "0x900"
    wire = data["wire_source_calls"]["items"]
    assert wire == [{"name": "RpcServerInqCallAttributes", "source_kind": "client_pid", "addr": "0x1000"}]
    assert data["impersonation_calls"] == []
    assert any("coarse in-view screen" in item for item in result["warnings"])


def test_classify_calls_guarded_and_dedup(plugin_registry):
    calls = [
        {"name": "__imp_GetNamedPipeClientProcessId@4", "address": 8192},
        {"name": "GetNamedPipeClientProcessId"},  # same normalized name: deduplicated
        {"name": "RpcImpersonateClient", "address": "0x4000"},
        {"name": "@"},  # normalizes to empty: skipped
    ]
    data = classify_calls(plugin_registry, calls)["data"]
    assert data["screen_verdict"] == "impersonation-guarded"
    assert [c["name"] for c in data["wire_source_calls"]["items"]] == ["__imp_GetNamedPipeClientProcessId@4"]
    assert data["wire_source_calls"]["items"][0]["addr"] == "0x2000"
    assert data["impersonation_calls"] == [{"name": "RpcImpersonateClient", "addr": "0x4000"}]
    assert data["impersonation_present"] is True


def test_classify_calls_no_wire_source(plugin_registry):
    result = classify_calls(plugin_registry, [{"name": "strcpy"}, {"name": "LocalAlloc"}])
    data = result["data"]
    assert data["screen_verdict"] == "no-wire-identity" and data["flagged"] is False
    assert data["wire_source_calls"]["items"] == [] and data["handler"] == "handler"
    assert any("no wire-source API call was found" in item for item in result["warnings"])


def test_classify_calls_pages(plugin_registry):
    calls = [{"name": "RpcServerInqCallAttributes"}, {"name": "GetNamedPipeClientProcessId"}]
    page = classify_calls(plugin_registry, calls, limit=1)["data"]["wire_source_calls"]
    assert page["returned"] == 1 and page["total"] == 2 and page["next_offset"] == 1


def test_classify_calls_rejects_bad_arguments(plugin_registry):
    registry = plugin_registry("wire-identity-trust")
    for arguments, location in (({"analysis": {}}, "$.analysis"),
                                ({"analysis": {"calls": [{"address": "0x1"}]}}, "$.analysis.calls[0]")):
        result = registry.dispatch(CALLS, arguments)
        assert result["error"]["code"] == "invalid_input" and location in result["error"]["message"]


# ---------------------------------------------------------------------------
# wire-identity-trust.classify_sources
# ---------------------------------------------------------------------------


def test_classify_sources(plugin_registry):
    result = plugin_registry("wire-identity-trust").dispatch(
        SOURCES, {"kinds": ["in_pid", "ClientPID", "impersonation_token", "constant", "mystery_value"]})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["wire_count"] == 2 and data["local_count"] == 2 and data["unknown_count"] == 1
    items = data["classified"]["items"]
    by_input = {item["input"]: item for item in items}
    assert by_input["in_pid"]["category"] == "wire" and by_input["in_pid"]["severity"] == 4
    assert by_input["ClientPID"]["kind"] == "client_pid" and by_input["ClientPID"]["is_wire"] is True
    assert by_input["impersonation_token"]["category"] == "local" and by_input["impersonation_token"]["severity"] == 0
    assert by_input["mystery_value"]["category"] == "unknown" and by_input["mystery_value"]["is_wire"] is False


def test_classify_sources_pages(plugin_registry):
    result = plugin_registry("wire-identity-trust").dispatch(SOURCES, {"kinds": ["in_pid", "in_sid"], "limit": 1})
    page = result["data"]["classified"]
    assert page["returned"] == 1 and page["total"] == 2 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_classify_sources_rejects_bad_arguments(plugin_registry):
    result = plugin_registry("wire-identity-trust").dispatch(SOURCES, {"kinds": [""]})
    assert result["error"]["code"] == "invalid_input" and "$.kinds[0]" in result["error"]["message"]


# ---------------------------------------------------------------------------
# wire-identity-trust.list_source_kinds
# ---------------------------------------------------------------------------


def test_list_source_kinds_all_wire_local(plugin_registry):
    registry = plugin_registry("wire-identity-trust")
    everything = registry.dispatch(KINDS, {})["data"]
    assert everything["category"] == "all" and everything["count"] == len(everything["kinds"])
    categories = {row["category"] for row in everything["kinds"]}
    assert categories == {"wire", "local"}
    wire = registry.dispatch(KINDS, {"category": "wire"})["data"]
    assert wire["count"] > 0 and all(row["is_wire"] for row in wire["kinds"])
    assert wire["kinds"][0]["severity"] >= wire["kinds"][-1]["severity"]  # strongest tell first
    local = registry.dispatch(KINDS, {"category": "local"})["data"]
    assert local["count"] > 0 and all(not row["is_wire"] for row in local["kinds"])
    assert wire["count"] + local["count"] == everything["count"]


def test_list_source_kinds_rejects_bad_category(plugin_registry):
    result = plugin_registry("wire-identity-trust").dispatch(KINDS, {"category": "nope"})
    assert result["error"]["code"] == "invalid_input" and "$.category" in result["error"]["message"]


# ---------------------------------------------------------------------------
# cancellation and error translation (stand-in core)
# ---------------------------------------------------------------------------


class StandInVerdict:
    """The real verdict module with ``flag`` replaced, to reach the error-translation branches."""

    def __init__(self, real: Any, flag_impl: Any) -> None:
        self._real = real
        self.flag = flag_impl

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


def with_stand_in(monkeypatch, flag_impl):
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    real = manager.import_core("wire-identity-trust", "wire_identity_trust", "verdict")

    def fake_import(plugin_id, pkg, module=""):
        loaded = manager.import_core(plugin_id, pkg, module)
        return StandInVerdict(loaded, flag_impl) if module == "verdict" else loaded

    monkeypatch.setattr(plugins, "import_core", fake_import)
    return real


def test_core_parse_error_becomes_input_error(plugin_registry, monkeypatch):
    registry = plugin_registry("wire-identity-trust")

    def flag_impl(data, should_cancel=None):
        raise real.ParseError("boom")

    real = with_stand_in(monkeypatch, flag_impl)
    result = registry.dispatch(FLAG, {"analysis": WIRE_SLICE})
    assert result["error"]["code"] == "invalid_input" and "boom" in result["error"]["message"]


def test_core_cancellation_becomes_a_timeout(plugin_registry, monkeypatch):
    registry = plugin_registry("wire-identity-trust")

    def flag_impl(data, should_cancel=None):
        while not should_cancel():
            time.sleep(0.01)
        raise real.AnalysisCancelled("cancelled")

    real = with_stand_in(monkeypatch, flag_impl)
    result = registry.dispatch(FLAG, {"analysis": WIRE_SLICE}, deadline=time.monotonic() + 0.2)
    assert result["error"]["code"] == "timeout"


def test_unrequested_core_cancellation_is_a_defect(plugin_registry, monkeypatch):
    registry = plugin_registry("wire-identity-trust")

    def flag_impl(data, should_cancel=None):
        raise real.AnalysisCancelled("cancelled")

    real = with_stand_in(monkeypatch, flag_impl)
    result = registry.dispatch(FLAG, {"analysis": WIRE_SLICE})
    assert result["ok"] is False and result["error"]["code"] == "internal_error"


def test_deadline_before_the_core_runs(plugin_registry):
    registry = plugin_registry("wire-identity-trust")
    result = registry.dispatch(FLAG, {"analysis": WIRE_SLICE}, deadline=time.monotonic() - 1)
    assert result["error"]["code"] == "timeout"
