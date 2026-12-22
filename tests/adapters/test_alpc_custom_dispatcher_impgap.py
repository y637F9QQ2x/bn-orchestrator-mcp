"""alpc-custom-dispatcher-impgap adapter tests (need an alpc-custom-dispatcher-impgap checkout: see PLUGIN_ROOTS).

Every input is synthetic and built in the test: small modules whose dispatcher facts (ALPC API set,
forward-reach edges and impersonation dominator facts) drive the impersonation-gap taxonomy. The registry
is built from this adapter's own tools (not ``Registry.discover``), so these tests do not depend on which
other adapters exist.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import alpc_custom_dispatcher_impgap as alpc
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS


# ---------------------------------------------------------------------------
# synthetic modules
# ---------------------------------------------------------------------------

_CREATE = ["NtAlpcCreatePort", "NtAlpcSendWaitReceivePort"]

#: A rich module exercising most verdicts and both the named/unnamed and privileged/other edge shapes.
MODULE: Dict[str, Any] = {
    "module": "svc.dll",
    "dispatchers": [
        # IMPERSONATION_GAP: custom dispatcher, privileged sink, explicitly undominated (named + address).
        {"function": "GapHandler", "address": "0x1000", "alpc_apis": _CREATE,
         "forward_reach": [{"sink": "CreateProcessW", "source": "msg.cmd", "impersonation": "undominated"}]},
        # IMPERSONATION_DOMINATED: a client-impersonation call dominates the sink.
        {"function": "GuardedHandler", "address": 0x2000, "alpc_apis": _CREATE,
         "impersonation_calls": ["RpcImpersonateClient"],
         "forward_reach": [{"sink": "CreateFileW", "impersonation": "dominated"}]},
        # NOT_A_DISPATCHER: no ALPC server port (worst_sink is null, no address).
        {"function": "Plain", "alpc_apis": ["memcpy"]},
        # IMPERSONATION_GAP with no function name (address-only gap label).
        {"address": "0x4000", "alpc_apis": _CREATE,
         "forward_reach": [{"sink": "LoadLibraryW", "impersonation": "undominated"}]},
        # IMPERSONATION_GAP with neither name nor address (empty gap label).
        {"alpc_apis": _CREATE, "forward_reach": [{"sink": "RegSetValueEx", "impersonation": "undominated"}]},
        # LIKELY_GAP: privileged sink, dominator fact unresolved.
        {"function": "MaybeGap", "address": "0x6000", "alpc_apis": _CREATE,
         "forward_reach": [{"sink": "CreateProcessW"}]},
        # NO_PRIVILEGED_SINK: custom dispatcher, only a non-privileged (other) reach.
        {"function": "Benign", "address": "0x7000", "alpc_apis": _CREATE,
         "forward_reach": [{"sink": "printf", "sink_kind": "other"}]},
        # NDR_DISPATCH: on the MIDL/NDR path, excluded.
        {"function": "NdrHandler", "address": "0x8000", "alpc_apis": _CREATE, "in_ndr_path": True},
    ],
}


class FakeDispatcherError(Exception):
    """Stands in for the core's DispatcherError on branches schema-valid input cannot reach."""


class FakeReport:
    """A minimal Report stand-in: only the attributes ``_scan`` reads."""

    def __init__(self, *, rows=(), warnings=(), truncated=False, dispatchers_seen=0, module=""):
        self.rows = list(rows)
        self.warnings = list(warnings)
        self.truncated = truncated
        self.dispatchers_seen = dispatchers_seen
        self.module = module


class StandInCore:
    """Replaces the plugin core so the adapter's error and truncation branches run deterministically."""

    def __init__(self, report=None, raises=None):
        self.DispatcherError = FakeDispatcherError
        self._report = report if report is not None else FakeReport()
        self._raises = raises

    def analyze_module(self, module, *, treat_unknown_as_gap, should_cancel):
        if self._raises is not None:
            raise self._raises
        return self._report


# ---------------------------------------------------------------------------
# registries
# ---------------------------------------------------------------------------

@pytest.fixture
def reg():
    """A registry of this adapter's tools whose plugin roots hold the checkout (skips without it; fails on CI)."""
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir(alpc.PLUGIN_ID) is None:
        message = "plugin checkout not found: alpc-custom-dispatcher-impgap (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    plugins.configure(PLUGIN_ROOTS)
    return Registry(alpc.TOOLS, Config(extension_paths=PLUGIN_ROOTS, include_timing=False))


def standin(monkeypatch, **kwargs) -> Registry:
    """A registry whose core import returns a StandInCore, so no real checkout is needed."""
    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": StandInCore(**kwargs))
    return Registry(alpc.TOOLS, Config(include_timing=False))


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


def scan(reg, **arguments):
    arguments.setdefault("analysis", MODULE)
    return reg.dispatch("alpc-custom-dispatcher-impgap.scan", arguments)


# ---------------------------------------------------------------------------
# tool specification and manifest
# ---------------------------------------------------------------------------

def test_tool_spec_is_valid():
    assert [spec.name for spec in alpc.TOOLS] == ["alpc-custom-dispatcher-impgap.scan"]
    spec = alpc.TOOLS[0]
    assert spec.requirement == "bn_analysis" and spec.bn_sources and len(spec.name) <= 63
    StrictValidator.check_schema(spec.input_schema)
    StrictValidator.check_schema(spec.data_schema)
    assert spec.data_schema["type"] == "object" and spec.data_schema["required"]
    assert spec.input_schema["additionalProperties"] is False
    analysis = spec.input_schema["properties"]["analysis"]
    assert analysis["additionalProperties"] is False and analysis["properties"]
    for field in analysis["properties"].values():
        assert field["description"]


def test_manifest_fragment_matches_the_tools():
    path = os.path.join(os.path.dirname(alpc.__file__), "..", "manifest", "alpc-custom-dispatcher-impgap.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == "alpc-custom-dispatcher-impgap"
    assert fragment["package"] == "alpc_custom_dispatcher_impgap"
    assert fragment["source"] == {"repo": "y637F9QQ2x/alpc-custom-dispatcher-impgap", "ref": "1.0.1"}
    assert "Released on GitHub at the 1.0.0 tag" in fragment["note"] and "BN_EXTENSIONS_PATH" in fragment["note"]
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in alpc.TOOLS}


def test_missing_plugin_still_lists_the_tool():
    registry = Registry(alpc.TOOLS, Config(include_timing=False))
    assert registry.get("alpc-custom-dispatcher-impgap.scan") is not None
    assert code_of(registry.dispatch("alpc-custom-dispatcher-impgap.scan", {"analysis": {}})) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# alpc-custom-dispatcher-impgap.scan (real core)
# ---------------------------------------------------------------------------

def test_scan_flags_the_impersonation_gap(reg):
    data = ok(scan(reg))
    assert data["module"] == "svc.dll"
    assert data["dispatchers_seen"] == 8 and data["dispatchers_analyzed"] == 8 and data["truncated"] is False
    assert data["counts"]["impersonation-gap"] == 3
    assert data["counts"]["impersonation-dominated"] == 1 and data["counts"]["likely-gap"] == 1
    assert data["counts"]["ndr-dispatch"] == 1 and data["counts"]["no-privileged-sink"] == 1
    assert data["counts"]["not-a-dispatcher"] == 1
    # is_gap covers both impersonation-gap (3) and likely-gap (1): four gap functions.
    assert data["gap_count"] == 4 and len(data["gap_functions"]) == 4
    # gaps are labelled by name, then address, then empty string.
    for label in ("GapHandler", "MaybeGap", "0x4000", ""):
        assert label in data["gap_functions"], label


def test_scan_curates_the_gap_row(reg):
    rows = ok(scan(reg))["rows"]["items"]
    gap = next(row for row in rows if row["function"] == "GapHandler")
    assert gap["verdict"] == "impersonation-gap" and gap["is_gap"] is True and gap["kind"] == "custom"
    assert gap["address"] == "0x1000" and gap["worst_sink"] == "process"
    assert gap["creates_port"] is True and gap["has_receive_loop"] is True and gap["in_ndr_path"] is False
    assert len(gap["gap_edges"]) == 1
    edge = gap["gap_edges"][0]
    assert edge == {"source": "msg.cmd", "sink": "CreateProcessW", "sink_kind": "process",
                    "privileged": True, "domination": "undominated"}
    assert gap["reasons"] and gap["unresolved_edges"] == [] and gap["guarded_edges"] == []


def test_scan_curates_other_verdicts(reg):
    rows = {row["function"]: row for row in ok(scan(reg))["rows"]["items"]}
    assert rows["GuardedHandler"]["verdict"] == "impersonation-dominated"
    assert rows["GuardedHandler"]["guarded_edges"][0]["domination"] == "dominated"
    assert rows["GuardedHandler"]["impersonation_calls"] == ["RpcImpersonateClient"]
    assert rows["MaybeGap"]["verdict"] == "likely-gap"
    assert rows["MaybeGap"]["unresolved_edges"][0]["domination"] == "unknown"
    assert rows["Benign"]["verdict"] == "no-privileged-sink"
    assert rows["Benign"]["other_reaches"][0] == {"source": None, "sink": "printf", "sink_kind": "other",
                                                  "privileged": False, "domination": "unknown"}
    assert rows["NdrHandler"]["verdict"] == "ndr-dispatch" and rows["NdrHandler"]["kind"] == "ndr"
    # NOT_A_DISPATCHER: no address was supplied and no sink reached.
    plain = rows["Plain"]
    assert plain["verdict"] == "not-a-dispatcher" and plain["address"] is None and plain["worst_sink"] is None
    assert plain["kind"] == "none"


def test_scan_orders_rows_by_score(reg):
    scores = [row["score"] for row in ok(scan(reg))["rows"]["items"]]
    assert scores == sorted(scores, reverse=True)


def test_scan_empty_module_is_clean(reg):
    data = ok(scan(reg, analysis={}))
    assert data["module"] is None and data["dispatchers_seen"] == 0 and data["dispatchers_analyzed"] == 0
    assert data["rows"]["items"] == [] and data["gap_functions"] == [] and data["gap_count"] == 0
    assert all(value == 0 for value in data["counts"].values()) and data["truncated"] is False


def test_scan_pages_the_rows(reg):
    result = scan(reg, limit=1)
    page = ok(result)["rows"]
    assert page["returned"] == 1 and page["total"] == 8 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_treat_unknown_as_gap_promotes_the_likely_gap(reg):
    rows = {row["function"]: row for row in ok(scan(reg, treat_unknown_as_gap=True))["rows"]["items"]}
    # MaybeGap's unresolved sink is now read as undominated, so it becomes a full impersonation gap.
    assert rows["MaybeGap"]["verdict"] == "impersonation-gap"


def test_scan_warns_the_verdict_is_relative(reg):
    assert any("relative to the supplied data" in item for item in scan(reg)["warnings"])


def test_scan_reports_analysis_source(reg):
    assert scan(reg, analysis={})["meta"]["analysis_source"] == "caller_supplied"


# ---------------------------------------------------------------------------
# input validation
# ---------------------------------------------------------------------------

def test_scan_rejects_undeclared_analysis_fields(reg):
    result = scan(reg, analysis={"bogus": 1})
    assert code_of(result) == "invalid_input" and "$.analysis" in result["error"]["message"]


def test_scan_rejects_an_oversized_dispatcher_list():
    registry = Registry(alpc.TOOLS, Config(include_timing=False))
    result = registry.dispatch(
        "alpc-custom-dispatcher-impgap.scan",
        {"analysis": {"dispatchers": [{"function": "f"}] * (alpc.MAX_DISPATCHERS + 1)}},
    )
    assert code_of(result) == "invalid_input"


# ---------------------------------------------------------------------------
# error and truncation branches (stand-in core)
# ---------------------------------------------------------------------------

def test_core_dispatcher_error_becomes_invalid_input(monkeypatch):
    registry = standin(monkeypatch, raises=FakeDispatcherError("dispatchers[0] must be an object (at dispatchers[0])"))
    result = registry.dispatch("alpc-custom-dispatcher-impgap.scan", {"analysis": {}})
    assert code_of(result) == "invalid_input"
    assert "the supplied dispatcher facts are malformed" in result["error"]["message"]
    assert "dispatchers[0] must be an object" in result["error"]["message"]


def test_capped_input_is_surfaced_as_truncated(monkeypatch):
    report = FakeReport(rows=[], warnings=["input lists at least 99999 dispatchers; only the first 65536 "
                                           "were analyzed"], truncated=True, dispatchers_seen=99999, module="big.dll")
    registry = standin(monkeypatch, report=report)
    result = registry.dispatch("alpc-custom-dispatcher-impgap.scan", {"analysis": {}})
    data = ok(result)
    assert data["module"] == "big.dll" and data["dispatchers_seen"] == 99999 and data["dispatchers_analyzed"] == 0
    assert data["truncated"] is True and data["gap_functions"] == []
    assert result["meta"]["truncated"] is True
    assert any("at least 99999" in item for item in result["warnings"])
    assert any("only 0 of at least 99999" in item for item in result["warnings"])


def test_cancelled_analysis_is_surfaced_as_truncated(monkeypatch):
    report = FakeReport(rows=[], warnings=["analysis cancelled after 0 of 3 candidate dispatchers"],
                        truncated=False, dispatchers_seen=3)
    registry = standin(monkeypatch, report=report)
    result = registry.dispatch("alpc-custom-dispatcher-impgap.scan", {"analysis": {}})
    assert ok(result)["truncated"] is True and result["meta"]["truncated"] is True


def test_scan_deadline_becomes_a_timeout(reg):
    result = reg.dispatch("alpc-custom-dispatcher-impgap.scan", {"analysis": MODULE},
                          deadline=time.monotonic() - 1)
    assert code_of(result) == "timeout"
