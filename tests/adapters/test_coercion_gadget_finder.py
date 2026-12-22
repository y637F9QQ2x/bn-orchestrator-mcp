"""coercion-gadget-finder adapter tests (need a coercion-gadget-finder checkout: see PLUGIN_ROOTS).

Every input is synthetic and built in the test: small RPC-interface descriptions whose opnums carry the
three facts the plugin composes (parameters with NDR descriptors, forward-reach edges to sinks, and the
impersonation state at the sink). The registry is built from this adapter's own tools (not
``Registry.discover``), so these tests do not depend on which other adapters exist.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import coercion_gadget_finder as cgf
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS


# ---------------------------------------------------------------------------
# synthetic RPC interfaces
# ---------------------------------------------------------------------------

INTERFACE: Dict[str, Any] = {
    "interface": "efsrpc",
    "uuid": "c681d488-d850-11d0-8c52-00c04fd90f7e",
    "opnums": [
        {"opnum": 0, "name": "EfsRpcOpenFileRaw",
         "params": [{"name": "FileName", "ndr_kind": "wchar_string"}, {"name": "Flags"}],
         "forward_reach": [{"param": "FileName", "sink": "CreateFileW", "impersonation": "RevertToSelf"}]},
        {"opnum": 1, "name": "ClientOp",
         "params": [{"name": "Path", "ndr_kind": "wchar_string"}],
         "forward_reach": [{"param": "Path", "sink": "NtCreateFile", "impersonation": "RpcImpersonateClient"}]},
        {"opnum": 2, "name": "LikelyOp",
         "params": [{"name": "SharePath", "ndr_kind": "conformant_string"}],
         "forward_reach": [{"param": "SharePath", "sink": "LoadLibraryExW"}]},
        {"opnum": 3, "name": "StrippedOp",
         "params": [{"name": "UncPath", "ndr_kind": "wchar_string"}],
         "forward_reach": [{"param": "UncPath", "sink": "CreateFileW", "strips_remote_path": True,
                            "impersonation": "RevertToSelf"}]},
        {"opnum": 4, "name": "UnresolvedOp",
         "params": [{"name": "StorePath", "ndr_kind": "wchar_string"}]},
        {"opnum": 5, "name": "NoGadgetOp",
         "params": [{"name": "hKey", "ndr_kind": "context_handle"}]},
    ],
}


class FakeParseError(Exception):
    """Stands in for the core's ParseError on the branches schema-valid input cannot reach."""


class StandInCore:
    """Replaces the plugin core so the adapter's error and truncation branches run deterministically."""

    def __init__(self, result=None, raises=None):
        self.ParseError = FakeParseError
        self._result = result
        self._raises = raises

    def coercion_gadget_finder(self, interface, *, treat_unknown_as_self=False):
        if self._raises is not None:
            raise self._raises
        return self._result


# ---------------------------------------------------------------------------
# registries
# ---------------------------------------------------------------------------

@pytest.fixture
def reg():
    """A registry of this adapter's tools whose plugin roots hold the checkout (skips without it; fails on CI)."""
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir(cgf.PLUGIN_ID) is None:
        message = "plugin checkout not found: coercion-gadget-finder (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    plugins.configure(PLUGIN_ROOTS)
    return Registry(cgf.TOOLS, Config(extension_paths=PLUGIN_ROOTS, include_timing=False))


def standin(monkeypatch, **kwargs) -> Registry:
    """A registry whose core import returns a StandInCore, so no real checkout is needed."""
    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": StandInCore(**kwargs))
    return Registry(cgf.TOOLS, Config(include_timing=False))


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


def scan(reg, **arguments):
    arguments.setdefault("analysis", INTERFACE)
    return reg.dispatch("coercion-gadget-finder.scan", arguments)


# ---------------------------------------------------------------------------
# tool specification and manifest
# ---------------------------------------------------------------------------

def test_tool_spec_is_valid():
    assert [spec.name for spec in cgf.TOOLS] == ["coercion-gadget-finder.scan"]
    spec = cgf.TOOLS[0]
    assert spec.requirement == "bn_analysis" and spec.bn_sources and len(spec.name) <= 40
    StrictValidator.check_schema(spec.input_schema)
    StrictValidator.check_schema(spec.data_schema)
    assert spec.data_schema["type"] == "object" and spec.data_schema["required"]
    assert spec.input_schema["additionalProperties"] is False
    analysis = spec.input_schema["properties"]["analysis"]
    assert analysis["additionalProperties"] is False and "opnums" in analysis["required"]
    for field in analysis["properties"].values():
        assert field["description"]
        if field.get("type") == "array":
            assert field["maxItems"] <= 20_000


def test_manifest_fragment_matches_the_tools():
    path = os.path.join(os.path.dirname(cgf.__file__), "..", "manifest", "coercion-gadget-finder.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == "coercion-gadget-finder" and fragment["package"] == "coercion_gadget_finder"
    assert fragment["source"] == {"repo": "y637F9QQ2x/coercion-gadget-finder", "ref": "1.0.1"}
    assert "the 1.0.1 release tag" in fragment["note"]
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in cgf.TOOLS}


def test_missing_plugin_still_lists_the_tool():
    registry = Registry(cgf.TOOLS, Config(include_timing=False))
    assert registry.get("coercion-gadget-finder.scan") is not None
    assert code_of(registry.dispatch("coercion-gadget-finder.scan", {"analysis": {"opnums": []}})) \
        == "plugin_unavailable"


# ---------------------------------------------------------------------------
# coercion-gadget-finder.scan (real core)
# ---------------------------------------------------------------------------

def test_scan_classifies_every_opnum(reg):
    result = scan(reg)
    data = ok(result)
    assert data["interface"] == "efsrpc" and data["uuid"].startswith("c681d488")
    assert data["opnums_seen"] == 6 and data["opnums_analyzed"] == 6
    verdicts = {row["opnum"]: row["verdict"] for row in data["rows"]["items"]}
    assert verdicts == {0: "coercion-gadget", 1: "caller-context", 2: "likely-gadget",
                        3: "path-stripped", 4: "unresolved", 5: "no-gadget"}
    assert data["counts"] == {"coercion-gadget": 1, "likely-gadget": 1, "caller-context": 1,
                              "path-stripped": 1, "unresolved": 1, "no-gadget": 1}
    assert sorted(data["gadget_opnums"]) == [0, 1, 2]
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False


def test_scan_orders_rows_gadgets_first(reg):
    rows = ok(scan(reg))["rows"]["items"]
    assert [row["opnum"] for row in rows] == [0, 2, 1, 3, 4, 5]  # by descending score, then opnum
    assert [row["score"] for row in rows] == [90, 60, 30, 10, 5, 0]


def test_scan_details_of_the_self_gadget(reg):
    gadget = next(row for row in ok(scan(reg))["rows"]["items"] if row["opnum"] == 0)
    assert gadget["name"] == "EfsRpcOpenFileRaw" and gadget["is_gadget"] is True
    assert gadget["impersonation"] == "self" and gadget["path_params"] == ["FileName"]
    edge = gadget["coercion_edges"][0]
    assert edge == {"param": "FileName", "sink": "CreateFileW", "sink_kind": "filesystem",
                    "unc_capable": True, "strips_remote_path": False, "impersonation": "self"}
    path_param = next(param for param in gadget["params"] if param["name"] == "FileName")
    assert path_param["category"] == "file" and path_param["path_bearing"] is True
    flags = next(param for param in gadget["params"] if param["name"] == "Flags")
    assert flags["ndr_kind"] is None and flags["path_bearing"] is False  # no ndr_kind supplied -> null
    assert any("confused-deputy" in reason for reason in gadget["reasons"])


def test_scan_no_gadget_opnum_has_a_handle_param(reg):
    row = next(row for row in ok(scan(reg))["rows"]["items"] if row["opnum"] == 5)
    assert row["is_gadget"] is False and row["handle_params"] == ["hKey"]
    assert row["coercion_edges"] == [] and row["params"][0]["system_handle"] is True


def test_scan_stripped_edge_is_not_a_coercion_edge(reg):
    row = next(row for row in ok(scan(reg))["rows"]["items"] if row["opnum"] == 3)
    assert row["coercion_edges"] == [] and row["strips_remote_path"] is True
    assert row["stripped_edges"][0]["strips_remote_path"] is True


def test_scan_treat_unknown_as_self_promotes_the_likely_gadget(reg):
    data = ok(scan(reg, treat_unknown_as_self=True))
    likely = next(row for row in data["rows"]["items"] if row["opnum"] == 2)
    assert likely["verdict"] == "coercion-gadget" and likely["impersonation"] == "self"
    assert data["counts"]["coercion-gadget"] == 2 and data["counts"]["likely-gadget"] == 0


def test_scan_pages_the_rows(reg):
    result = scan(reg, limit=2)
    page = ok(result)["rows"]
    assert page["returned"] == 2 and page["total"] == 6 and page["next_offset"] == 2
    assert [row["opnum"] for row in page["items"]] == [0, 2]
    assert result["meta"]["truncated"] is True


def test_scan_empty_interface_is_an_honest_empty_answer(reg):
    result = scan(reg, analysis={"opnums": []})
    data = ok(result)
    assert data["rows"]["items"] == [] and data["interface"] is None and data["uuid"] is None
    assert data["opnums_seen"] == 0 and all(value == 0 for value in data["counts"].values())
    assert any("no opnums" in item for item in result["warnings"])


# ---------------------------------------------------------------------------
# input validation
# ---------------------------------------------------------------------------

def test_scan_rejects_undeclared_analysis_fields(reg):
    result = scan(reg, analysis={"opnums": [], "bogus": 1})
    assert code_of(result) == "invalid_input" and "$.analysis" in result["error"]["message"]


def test_scan_rejects_an_oversized_opnum_list():
    registry = Registry(cgf.TOOLS, Config(include_timing=False))
    result = registry.dispatch("coercion-gadget-finder.scan", {"analysis": {"opnums": [{}] * (cgf.MAX_OPNUMS + 1)}})
    assert code_of(result) == "invalid_input"


# ---------------------------------------------------------------------------
# error and truncation branches (stand-in core)
# ---------------------------------------------------------------------------

def test_core_parse_error_becomes_invalid_input(monkeypatch):
    registry = standin(monkeypatch, raises=FakeParseError("opnum 2 param 0 must be an object (at opnum 2)"))
    result = registry.dispatch("coercion-gadget-finder.scan", {"analysis": {"opnums": [{}]}})
    assert code_of(result) == "invalid_input"
    assert "the supplied interface data is malformed" in result["error"]["message"]
    assert "opnum 2 param 0 must be an object" in result["error"]["message"]


def test_core_truncation_is_surfaced(monkeypatch):
    report = {
        "interface": "", "uuid": "", "opnums_seen": 5000, "opnums_analyzed": cgf.MAX_OPNUMS, "truncated": True,
        "warnings": ["input lists at least 5000 opnums; only the first 2048 were analyzed"],
        "counts": {verdict: 0 for verdict in cgf.VERDICTS}, "gadget_opnums": [], "rows": [],
    }
    registry = standin(monkeypatch, result=report)
    result = registry.dispatch("coercion-gadget-finder.scan", {"analysis": {"opnums": []}})
    data = ok(result)
    assert data["interface"] is None and data["uuid"] is None and data["opnums_analyzed"] == cgf.MAX_OPNUMS
    assert result["meta"]["truncated"] is True
    assert any("at least 5000 opnums" in item for item in result["warnings"])
    assert any("only the first 2048 were analyzed" in item for item in result["warnings"])


def test_scan_deadline_becomes_a_timeout(reg):
    result = reg.dispatch("coercion-gadget-finder.scan", {"analysis": INTERFACE},
                          deadline=time.monotonic() - 1)
    assert code_of(result) == "timeout"
