"""ioctl-amm-pairing adapter tests (need an ioctl-amm-pairing checkout: see the ``amm`` fixture).

ioctl-amm-pairing is local-only and not yet in ``plugins.KNOWN_PLUGINS`` (a later serial step adds that
entry together with the README and registry counts). Until it is, importing the adapter module and
importing its core both refuse an unknown plugin id, so this module registers the id on
``plugins.KNOWN_PLUGINS`` before importing the adapter -- exactly the state the serial step makes
permanent. Every input is synthetic and built here, shaped like the facts a caller reads from a Binary
Ninja MCP server (call-site flag constants, previous-mode reads, guards, a call graph and reachability
edges).
"""

from __future__ import annotations

import json
import os
import sys
import time
import types

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REPO_ROOT, REQUIRE_PLUGINS

from bn_orchestrator import plugins

PLUGIN_ID = "ioctl-amm-pairing"
PACKAGE = "ioctl_amm_pairing"
TOOL = "ioctl-amm-pairing.find_pairings"

# Register the local-only plugin id before importing the adapter: ToolSpec construction (and import_core)
# refuse an unknown plugin id, and the serial step adds this entry permanently.
if PLUGIN_ID not in plugins.KNOWN_PLUGINS:
    plugins.KNOWN_PLUGINS = {**plugins.KNOWN_PLUGINS, PLUGIN_ID: PACKAGE}

from bn_orchestrator.adapters import ioctl_amm_pairing as adapter  # noqa: E402
from bn_orchestrator.adapters.base import TOOL_NAME_PATTERN, StrictValidator  # noqa: E402
from bn_orchestrator.config import Config  # noqa: E402
from bn_orchestrator.registry import Registry  # noqa: E402

# A forced-access-check open (OpenHelper -> IoCreateFileEx, IO_FORCE_ACCESS_CHECK only) that reaches an
# unguarded previous-mode handler (DispatchCreate). OpenObj opens with OBJ_FORCE_ACCESS_CHECK too, so it is
# not an Initiator. flag_args mixes an integer and a 0x string on purpose.
BASE = {
    "call_sites": [
        {"func": "OpenHelper", "callee": "IoCreateFileEx", "flag_args": [1]},
        {"func": "OpenObj", "callee": "ZwCreateFile", "flag_args": [1, "0x400"]},
    ],
    "prev_mode_refs": [{"func": "DispatchCreate", "addr": "0x1000"}],
    "guards": [],
    "call_graph": {"OpenHelper": ["DispatchCreate"]},
    "reachability": [],
}


@pytest.fixture
def amm(tmp_path):
    """Factory: a registry holding exactly the ioctl-amm-pairing tools, with the test run's plugin roots.

    A missing checkout skips the test -- or fails it under BN_ORCH_REQUIRE_PLUGINS (CI).
    """

    def build(**overrides) -> Registry:
        if plugins.PluginManager(PLUGIN_ROOTS).package_dir(PLUGIN_ID) is None:
            message = f"plugin checkout not found: {PLUGIN_ID} (set BN_EXTENSIONS_PATH)"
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


def find(amm, analysis=None, **arguments):
    arguments["analysis"] = BASE if analysis is None else analysis
    return amm().dispatch(TOOL, arguments)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def error_code(result):
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


# ---------------------------------------------------------------------------
# specs and manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid():
    assert [spec.name for spec in adapter.TOOLS] == [TOOL]
    spec = adapter.TOOLS[0]
    assert TOOL_NAME_PATTERN.match(spec.name) and len(spec.name) <= 40
    StrictValidator.check_schema(spec.input_schema)
    StrictValidator.check_schema(spec.data_schema)
    assert spec.data_schema["type"] == "object"
    assert spec.requirement == "bn_analysis" and spec.bn_sources
    assert "analysis" in spec.input_schema["required"]
    analysis = spec.input_schema["properties"]["analysis"]
    assert analysis["additionalProperties"] is False
    assert analysis["properties"]["call_sites"]["maxItems"] == adapter.MAX_CALL_SITES


def test_manifest_lists_exactly_the_tools():
    path = os.path.join(REPO_ROOT, "bn_orchestrator", "manifest", "ioctl-amm-pairing.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    document = json.loads(raw.decode("utf-8"))
    assert document["plugin_id"] == adapter.PLUGIN_ID and document["package"] == adapter.PACKAGE
    assert document["source"] == {"repo": "y637F9QQ2x/ioctl-amm-pairing", "ref": "main"}
    assert "local-only, unpublished" in document["note"]
    listed = [(item["name"], item["requirement"], tuple(item["bn_sources"])) for item in document["tools"]]
    assert listed == [(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS]


def test_adapter_module_does_not_import_the_core_at_import_time():
    assert not [name for name in sys.modules if name.endswith("ioctl_amm_pairing.core")
                and not name.startswith("_bn_orchestrator_plugins_")]


# ---------------------------------------------------------------------------
# find_pairings
# ---------------------------------------------------------------------------


def test_find_pairings_direct(amm):
    result = find(amm)
    data = ok(result)
    assert data["summary"] == {"pairings": 1, "initiators": 1, "receivers": 1, "vulnerable_receivers": 1,
                               "reachable_functions": 3, "truncated": False}
    page = data["pairings"]
    assert page["total"] == 1 and page["returned"] == 1 and page["truncated"] is False
    pairing = page["items"][0]
    assert pairing["initiator"] == {"func": "OpenHelper", "callee": "IoCreateFileEx", "mask": "0x1"}
    assert pairing["receiver"] == {"func": "DispatchCreate"}
    assert pairing["direct"] is True and pairing["missing_guard"] == "SL_FORCE_ACCESS_CHECK"
    assert data["initiators"] == [{"func": "OpenHelper", "callee": "IoCreateFileEx", "mask": "0x1",
                                   "forces_access_check": True, "has_obj_force": False}]
    assert data["receivers"] == [{"func": "DispatchCreate", "prev_mode_addrs": ["0x1000"], "tested_bits": [],
                                  "guarded": False, "missing_guard": "SL_FORCE_ACCESS_CHECK"}]
    assert result["meta"] == {"bytes_read": 0, "truncated": False, "analysis_source": "caller_supplied"}
    assert result["warnings"] == []


def test_find_pairings_indirect_when_no_edge_connects_them(amm):
    analysis = {
        "call_sites": [{"func": "OpenHelper", "callee": "IoCreateFileEx", "flag_args": [1]}],
        "prev_mode_refs": [{"func": "DispatchCreate", "addr": 0x2000}],
        "call_graph": {"OpenHelper": ["Unrelated"]},
    }
    data = ok(find(amm, analysis))
    # No reachability edges: every supplied function is a root, so the pair still forms, but no directed path.
    assert data["summary"]["pairings"] == 1
    assert data["pairings"]["items"][0]["direct"] is False


def test_guarded_receiver_is_excluded_from_pairings(amm):
    analysis = dict(BASE, guards=[{"func": "DispatchCreate", "bit_tested": 1}])
    result = find(amm, analysis)
    data = ok(result)
    assert data["summary"]["pairings"] == 0 and data["summary"]["vulnerable_receivers"] == 0
    assert data["pairings"]["items"] == []
    assert data["receivers"] == [{"func": "DispatchCreate", "prev_mode_addrs": ["0x1000"], "tested_bits": ["0x1"],
                                  "guarded": True, "missing_guard": None}]
    assert any("No unguarded previous-mode" in item for item in result["warnings"])


def test_no_initiators_is_an_honest_warning(amm):
    # Only a previous-mode handler, no call sites, no addr, no graph: every optional key absent in _to_core.
    result = find(amm, {"prev_mode_refs": [{"func": "DispatchCreate"}]})
    data = ok(result)
    assert data["summary"] == {"pairings": 0, "initiators": 0, "receivers": 1, "vulnerable_receivers": 1,
                               "reachable_functions": 1, "truncated": False}
    assert data["receivers"][0]["prev_mode_addrs"] == []
    assert any("No forced-access-check (Initiator)" in item for item in result["warnings"])


def test_both_exist_but_no_path_warns(amm):
    analysis = {
        "call_sites": [{"func": "OpenHelper", "callee": "IoCreateFileEx", "flag_args": [1]}],
        "prev_mode_refs": [{"func": "DispatchCreate"}],
        "reachability": [{"from": "A", "to": "B"}],
    }
    result = find(amm, analysis)
    data = ok(result)
    assert data["summary"]["initiators"] == 1 and data["summary"]["vulnerable_receivers"] == 1
    assert data["summary"]["pairings"] == 0 and data["summary"]["reachable_functions"] == 2
    assert any("none are connected in the supplied call graph" in item for item in result["warnings"])


def test_find_pairings_pages(amm):
    analysis = {
        "call_sites": [{"func": "OpenA", "callee": "IoCreateFileEx", "flag_args": [1]},
                       {"func": "OpenB", "callee": "ZwCreateFile", "flag_args": [1]}],
        "prev_mode_refs": [{"func": "Disp", "addr": 1}],
        "call_graph": {"OpenA": ["Disp"], "OpenB": ["Disp"]},
    }
    result = find(amm, analysis, limit=1)
    data = ok(result)
    page = data["pairings"]
    assert page["total"] == 2 and page["returned"] == 1 and page["next_offset"] == 1 and page["truncated"] is True
    assert result["meta"]["truncated"] is True


def test_truncated_input_is_reported(amm):
    # A control character in a name is skipped by the core with a warning (schema does not forbid it).
    result = find(amm, {"call_sites": [{"func": "Open\nHelper", "callee": "IoCreateFileEx", "flag_args": [1]}]})
    data = ok(result)
    assert data["summary"]["truncated"] is True and data["summary"]["initiators"] == 0
    assert result["meta"]["truncated"] is True
    assert any("control character" in item for item in result["warnings"])


# ---------------------------------------------------------------------------
# schema and argument validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "analysis, fragment",
    [
        ([], "$.analysis"),
        ({"bogus": []}, "$.analysis"),  # additionalProperties: false
        ({"call_sites": "oops"}, "$.analysis.call_sites"),
        ({"call_sites": [{"callee": "X"}]}, "$.analysis.call_sites[0]"),  # missing func
        ({"guards": [{"func": "F"}]}, "$.analysis.guards[0]"),  # missing bit_tested
        ({"reachability": [{"from": "A"}]}, "$.analysis.reachability[0]"),  # missing to
    ],
)
def test_malformed_analysis_is_rejected_by_the_schema(amm, analysis, fragment):
    result = find(amm, analysis)
    assert error_code(result) == "invalid_input" and fragment in result["error"]["message"]


def test_bad_limit_is_rejected(amm):
    assert error_code(find(amm, limit=0)) == "invalid_input"


# ---------------------------------------------------------------------------
# plugin unavailable
# ---------------------------------------------------------------------------


def test_missing_plugin_still_lists_the_tool():
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(FIXTURES_DIR,), include_timing=False))
    assert registry.get(TOOL) is not None
    result = registry.dispatch(TOOL, {"analysis": BASE})
    assert error_code(result) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# core error translation (stand-in core: branches the real core cannot reach with schema-valid input)
# ---------------------------------------------------------------------------


def stand_in(monkeypatch, analyze):
    real_errors = plugins.import_core(PLUGIN_ID, PACKAGE, "errors")
    fake_core = types.SimpleNamespace(analyze=analyze)

    def fake_import(plugin_id, pkg, module=""):
        return real_errors if module == "errors" else fake_core

    monkeypatch.setattr(plugins, "import_core", fake_import)
    return real_errors


def test_core_parse_error_becomes_invalid_input(amm, monkeypatch):
    registry = amm()

    def analyze(data, limits=None, should_cancel=None):
        raise errors.ParseError("must be a list", "call_sites")

    errors = stand_in(monkeypatch, analyze)
    result = registry.dispatch(TOOL, {"analysis": BASE})
    assert error_code(result) == "invalid_input"
    assert "the supplied analysis is malformed: call_sites: must be a list" in result["error"]["message"]


def test_core_limit_error_becomes_limit_exceeded(amm, monkeypatch):
    registry = amm()

    def analyze(data, limits=None, should_cancel=None):
        raise errors.LimitError("document has 9000000 top-level entries")

    errors = stand_in(monkeypatch, analyze)
    result = registry.dispatch(TOOL, {"analysis": BASE})
    assert error_code(result) == "limit_exceeded" and "9000000" in result["error"]["message"]


def test_core_cancellation_becomes_a_timeout(amm, monkeypatch):
    registry = amm()
    real_core = plugins.import_core(PLUGIN_ID, PACKAGE)

    def analyze(data, limits=None, should_cancel=None):
        while not should_cancel():
            time.sleep(0.01)
        return real_core.analyze({}, None)

    stand_in(monkeypatch, analyze)
    result = registry.dispatch(TOOL, {"analysis": BASE}, deadline=time.monotonic() + 0.3)
    assert error_code(result) == "timeout"
