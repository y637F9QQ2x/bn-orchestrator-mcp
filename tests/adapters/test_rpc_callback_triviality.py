"""rpc-callback-triviality adapter tests (need a rpc-callback-triviality checkout: see the plugin_registry
fixture).

The plugin core classifies each RPC interface registration's security callback from Binary Ninja facts (the
resolved callback address, the return-site value-sets, the callee inventory and the branch facts) and never
reads a file, so the single tool is bn_analysis. All inputs here are synthetic fact tables built in the
tests.
"""

from __future__ import annotations

import time
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import rpc_callback_triviality as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, StrictValidator, ToolSpec
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS

CLASSIFY = "rpc-callback-triviality.classify"

#: One registration per strength class, plus the two no-callback shapes.
ALWAYS_ALLOW = {
    "interface": "11111111-1111-1111-1111-111111111111",
    "callback_address": "0x1000",
    "callback_name": "SecCb_AlwaysAllow",
    "callback": {"returns": [{"address": "0x1010", "values": ["RPC_S_OK"]}, {"value": 0}]},
}
ATTRIBUTE_BLIND = {
    "interface": "22222222-2222-2222-2222-222222222222",
    "callback_address": 8192,  # 0x2000 as a plain integer
    "callback": {"returns": [{"address": "0x2010", "values": [5]}]},
}
REAL_CHECK_CALLEE = {
    "callback_address": "0x3000",
    "callback": {
        "returns": [{"value": 5}],
        "callees": ["RpcServerInqCallAttributes", "memcpy"],
        "attribute_reads": [{"name": "RPC_CALL_ATTRIBUTES", "address": "0x3020"}],
    },
}
REAL_CHECK_BRANCH = {
    "callback_address": "0x4000",
    "callback": {
        "returns": [{"value": 5}],
        "branches": [{"operand": "opnum", "address": "0x4010"}, {"operand": "flags"}],
    },
}
NO_CALLBACK = {"interface": "55555555-5555-5555-5555-555555555555"}
NO_CALLBACK_NO_AUTH = {
    "interface": "66666666-6666-6666-6666-666666666666",
    "flags": ["RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH"],
}

ALL_REGS = [ALWAYS_ALLOW, ATTRIBUTE_BLIND, REAL_CHECK_CALLEE, REAL_CHECK_BRANCH, NO_CALLBACK, NO_CALLBACK_NO_AUTH]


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
    """No plugin roots: every rpc-callback-triviality call must answer plugin_unavailable."""
    return Registry(list(builtin_tools()) + list(adapter.TOOLS), config)


def classify(plugin_registry, registrations, **arguments):
    arguments["analysis"] = {"registrations": registrations}
    return plugin_registry("rpc-callback-triviality").dispatch(CLASSIFY, arguments)


# ---------------------------------------------------------------------------
# tool specification
# ---------------------------------------------------------------------------


def test_tool_spec_is_valid_and_matches_the_manifest():
    assert [spec.name for spec in adapter.TOOLS] == [CLASSIFY]
    spec = adapter.TOOLS[0]
    assert isinstance(spec, ToolSpec)
    assert spec.requirement == BN_ANALYSIS
    assert spec.bn_sources == ("bn_resolve_dispatch", "bn_possible_values", "bn_callees", "bn_guards",
                               "bn_functions")
    StrictValidator.check_schema(spec.input_schema)
    StrictValidator.check_schema(spec.data_schema)
    assert spec.data_schema["type"] == "object"
    assert spec.input_schema["additionalProperties"] is False
    for name, schema in spec.input_schema["properties"].items():
        assert schema["description"].strip(), name
    assert "path" not in spec.input_schema["properties"]
    assert "analysis" in spec.input_schema["properties"]


def test_title_is_one_line():
    title = adapter.TOOLS[0].title
    assert "\n" not in title and 1 <= len(title) <= 80


def test_example_arguments_validate():
    spec = adapter.TOOLS[0]
    args = spec.validate({"analysis": {"registrations": [ALWAYS_ALLOW]}})
    assert args["offset"] == 0 and args["limit"] == 50 and args["findings_only"] is False


def test_missing_plugin_still_lists_the_tool(registry):
    assert registry.get(CLASSIFY) is not None
    result = registry.dispatch(CLASSIFY, {"analysis": {"registrations": [NO_CALLBACK]}})
    assert result["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# rpc-callback-triviality.classify
# ---------------------------------------------------------------------------


def test_classify_every_class(plugin_registry):
    result = classify(plugin_registry, ALL_REGS)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["registration_count"] == 6
    assert data["counts"] == {"always-allow": 1, "attribute-blind": 1, "real-check": 2, "no-callback": 2}
    assert data["trivial_count"] == 2 and data["finding_count"] == 3
    assert data["findings_only"] is False
    rows = {row["callback_address"]: row for row in data["verdicts"]["items"]}
    assert data["verdicts"]["total"] == 6

    always = rows["0x1000"]
    assert always["verdict"] == "always-allow" and always["is_trivial"] is True and always["is_finding"] is True
    assert always["all_returns_allow"] is True and always["reads_attributes"] is False
    assert always["deciding_return_count"] == 2
    assert always["deciding_returns"][0] == {"address": "0x1010", "values": [0], "resolved": True}
    assert always["deciding_returns"][1]["address"] is None  # the value-only site

    blind = rows["0x2000"]
    assert blind["verdict"] == "attribute-blind" and blind["is_trivial"] is True
    assert blind["interface"] == "22222222-2222-2222-2222-222222222222"

    callee = rows["0x3000"]
    assert callee["verdict"] == "real-check" and callee["reads_attributes"] is True
    kinds = {read["kind"] for read in callee["attribute_reads"]}
    assert "call_attributes" in kinds
    assert any(read["address"] == "0x3020" for read in callee["attribute_reads"])

    branch = rows["0x4000"]
    assert branch["verdict"] == "real-check"
    assert [b["category"] for b in branch["authorization_branches"]] == ["procnum"]
    assert branch["authorization_branches"][0]["address"] == "0x4010"

    nocb = [row for row in data["verdicts"]["items"] if row["callback_address"] is None]
    assert {row["verdict"] for row in nocb} == {"no-callback"}
    by_finding = {row["is_finding"] for row in nocb}
    assert by_finding == {True, False}
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False


def test_findings_only_filters_and_keeps_counts(plugin_registry):
    result = classify(plugin_registry, ALL_REGS, findings_only=True)
    data = result["data"]
    assert data["findings_only"] is True
    assert data["registration_count"] == 6 and data["finding_count"] == 3
    verdicts = [row["verdict"] for row in data["verdicts"]["items"]]
    assert all(row["is_finding"] for row in data["verdicts"]["items"])
    assert sorted(verdicts) == ["always-allow", "attribute-blind", "no-callback"]


def test_findings_only_empty_warns(plugin_registry):
    result = classify(plugin_registry, [REAL_CHECK_BRANCH, NO_CALLBACK], findings_only=True)
    data = result["data"]
    assert data["finding_count"] == 0 and data["verdicts"]["items"] == []
    assert any("no trivial" in item for item in result["warnings"])


def test_classify_pages_the_verdicts(plugin_registry):
    result = classify(plugin_registry, ALL_REGS, limit=1)
    page = result["data"]["verdicts"]
    assert page["returned"] == 1 and page["total"] == 6 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_single_registration_object_through_list(plugin_registry):
    result = classify(plugin_registry, [ALWAYS_ALLOW])
    assert result["ok"] is True, result["error"]
    assert result["data"]["registration_count"] == 1


def test_callback_body_without_returns(plugin_registry):
    # A body with only a callee inventory (no returns): exercises the no-returns normalize path and yields
    # real-check from the attribute read alone.
    reg = {"callback_address": "0x7000", "callback": {"callees": ["RpcServerInqCallAttributes"]}}
    result = classify(plugin_registry, [reg])
    assert result["ok"] is True, result["error"]
    row = result["data"]["verdicts"]["items"][0]
    assert row["verdict"] == "real-check" and row["reads_attributes"] is True
    assert row["return_count"] == 0 and row["deciding_returns"] == []


def test_core_parse_error_becomes_input_error(plugin_registry):
    bad = {"callback_address": "0x1", "callback": {"returns": [{"value": "1-000"}]}}
    result = classify(plugin_registry, [bad])
    assert result["error"]["code"] == "invalid_input"
    assert "malformed" in result["error"]["message"] and "unknown return status" in result["error"]["message"]


def test_classify_rejects_bad_arguments(plugin_registry):
    registry = plugin_registry("rpc-callback-triviality")
    bad = [
        ({"analysis": {}}, "$.analysis"),
        ({"analysis": {"registrations": "x"}}, "$.analysis.registrations"),
        ({"analysis": {"registrations": [{"callback_address": "0xZZ"}]}},
         "$.analysis.registrations[0].callback_address"),
        ({"analysis": {"registrations": [ALWAYS_ALLOW]}, "path": "C:/x"}, "$"),
    ]
    for arguments, location in bad:
        result = registry.dispatch(CLASSIFY, arguments)
        assert result["error"]["code"] == "invalid_input" and location in result["error"]["message"], arguments


def test_bad_return_address_is_rejected(plugin_registry):
    registry = plugin_registry("rpc-callback-triviality")
    bad = {"callback_address": "0x1", "callback": {"returns": [{"address": "nope", "value": 0}]}}
    result = registry.dispatch(CLASSIFY, {"analysis": {"registrations": [bad]}})
    assert result["error"]["code"] == "invalid_input"
    assert "registrations[0].callback.returns[0].address" in result["error"]["message"]


def test_deadline_before_the_core_runs(plugin_registry):
    registry = plugin_registry("rpc-callback-triviality")
    result = registry.dispatch(CLASSIFY, {"analysis": {"registrations": [ALWAYS_ALLOW]}},
                               deadline=time.monotonic() - 1)
    assert result["error"]["code"] == "timeout"
