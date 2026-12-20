"""rpc-dcom-server-identity-pin-gap adapter tests (need a checkout: see PLUGIN_ROOTS).

Every input is synthetic and built in the test: small client modules whose binding/unmarshal call sites and
auth-info/QOS, reachability and dominance facts drive the server-identity pin-gap verdicts. The registry is
built from this adapter's own tools (not ``Registry.discover``), so these tests do not depend on which other
adapters exist.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import rpc_dcom_server_identity_pin_gap as pin
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS


# ---------------------------------------------------------------------------
# synthetic client modules
# ---------------------------------------------------------------------------

#: An unauthenticated RPC binding that reaches a privileged sink: a hard pin gap. Plus a fully pinned
#: binding and an RPC binding with no auth-info slice (unresolved), a DCOM unmarshal from a trusted source
#: (not-applicable), and an ordinary in-process callee (not-applicable).
MODULE: Dict[str, Any] = {
    "module": "appxdeploymentclient.dll",
    "sites": [
        {"site": "0x180001200", "callee": "RpcBindingFromStringBinding", "function": "DeployPackage",
         "set_auth_info": False, "authn_level": "RPC_C_AUTHN_LEVEL_NONE", "required_server_sid": False,
         "privileged_sink": "NdrClientCall", "reaches_privileged": True, "pin_dominates_sink": False},
        {"site": "0x180001400", "callee": "RpcBindingFromStringBinding", "function": "SafeCall",
         "set_auth_info": True, "authn_level": "pkt_privacy", "required_server_sid": True,
         "privileged_sink": "NdrClientCall", "reaches_privileged": True, "pin_dominates_sink": True},
        {"site": "0x180001600", "callee": "RpcBindingCreate", "function": "NoSlice"},
        {"site": "0x180001800", "callee": "CoUnmarshalInterface", "function": "TrustedUnmarshal",
         "attacker_reachable": False},
        {"site": "0x180001a00", "callee": "memcpy", "function": "Copy"},
    ],
}


class FakeParseError(Exception):
    """Stands in for the core's ParseError on the branches schema-valid input cannot reach."""


class StandInCore:
    """Replaces the plugin core so the adapter's error branch runs deterministically.

    The adapter imports ``report`` (``audit_server_pinning``) and ``errors`` (``ParseError``); returning
    this one object for every submodule satisfies both.
    """

    def __init__(self, result=None, raises=None):
        self.ParseError = FakeParseError
        self._result = result
        self._raises = raises

    def audit_server_pinning(self, data):
        if self._raises is not None:
            raise self._raises
        return self._result


# ---------------------------------------------------------------------------
# registries
# ---------------------------------------------------------------------------

@pytest.fixture
def reg():
    """A registry of this adapter's tools whose plugin roots hold the checkout (skips without it; fails on CI)."""
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir(pin.PLUGIN_ID) is None:
        message = "plugin checkout not found: rpc-dcom-server-identity-pin-gap (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    plugins.configure(PLUGIN_ROOTS)
    return Registry(pin.TOOLS, Config(extension_paths=PLUGIN_ROOTS, include_timing=False))


def standin(monkeypatch, **kwargs) -> Registry:
    """A registry whose core import returns a StandInCore, so no real checkout is needed."""
    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": StandInCore(**kwargs))
    return Registry(pin.TOOLS, Config(include_timing=False))


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


def scan(reg, **arguments):
    arguments.setdefault("analysis", MODULE)
    return reg.dispatch("rpc-dcom-server-identity-pin-gap.scan", arguments)


def rows_by_site(data) -> Dict[str, Dict[str, Any]]:
    return {row["site"]: row for row in data["rows"]["items"]}


# ---------------------------------------------------------------------------
# tool specification and manifest
# ---------------------------------------------------------------------------

def test_tool_spec_is_valid():
    assert [spec.name for spec in pin.TOOLS] == ["rpc-dcom-server-identity-pin-gap.scan"]
    spec = pin.TOOLS[0]
    assert spec.requirement == "bn_analysis" and spec.bn_sources and len(spec.name) <= 63
    StrictValidator.check_schema(spec.input_schema)
    StrictValidator.check_schema(spec.data_schema)
    assert spec.data_schema["type"] == "object" and spec.data_schema["required"]
    assert spec.input_schema["additionalProperties"] is False
    analysis = spec.input_schema["properties"]["analysis"]
    assert analysis["additionalProperties"] is False and analysis["properties"]
    for field in analysis["properties"].values():
        assert field["description"]
    assert analysis["properties"]["sites"]["items"]["additionalProperties"] is False


def test_manifest_fragment_matches_the_tools():
    path = os.path.join(os.path.dirname(pin.__file__), "..", "manifest",
                        "rpc-dcom-server-identity-pin-gap.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == "rpc-dcom-server-identity-pin-gap"
    assert fragment["package"] == "rpc_dcom_server_identity_pin_gap"
    assert fragment["source"] == {"repo": "y637F9QQ2x/rpc-dcom-server-identity-pin-gap", "ref": "1.0.0"}
    assert "Released on GitHub at the 1.0.0 tag" in fragment["note"] and "BN_EXTENSIONS_PATH" in fragment["note"]
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in pin.TOOLS}


def test_missing_plugin_still_lists_the_tool():
    registry = Registry(pin.TOOLS, Config(include_timing=False))
    assert registry.get("rpc-dcom-server-identity-pin-gap.scan") is not None
    result = registry.dispatch("rpc-dcom-server-identity-pin-gap.scan", {"analysis": {"sites": []}})
    assert code_of(result) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# rpc-dcom-server-identity-pin-gap.scan (real core)
# ---------------------------------------------------------------------------

def test_scan_classifies_every_site(reg):
    result = scan(reg)
    data = ok(result)
    assert data["module"] == "appxdeploymentclient.dll"
    assert data["sites_seen"] == 5 and data["sites_analyzed"] == 5
    rows = rows_by_site(data)
    assert rows["0x180001200"]["verdict"] == "pin-gap" and rows["0x180001200"]["is_gap"] is True
    assert rows["0x180001200"]["bind_kind"] == "rpc-binding" and rows["0x180001200"]["channel"] == "none"
    assert rows["0x180001400"]["verdict"] == "pinned" and rows["0x180001400"]["identity_pinned"] is True
    assert rows["0x180001600"]["verdict"] == "unresolved"
    assert rows["0x180001800"]["verdict"] == "not-applicable" and rows["0x180001800"]["bind_kind"] == "dcom-unmarshal"
    assert rows["0x180001a00"]["verdict"] == "not-applicable" and rows["0x180001a00"]["bind_kind"] == "other"
    assert data["counts"]["pin-gap"] == 1 and data["counts"]["pinned"] == 1
    assert data["counts"]["unresolved"] == 1 and data["counts"]["not-applicable"] == 2
    assert data["gap_count"] == 1
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False


def test_scan_ranks_gaps_first(reg):
    rows = ok(scan(reg))["rows"]["items"]
    scores = [row["score"] for row in rows]
    assert scores == sorted(scores, reverse=True)
    assert rows[0]["verdict"] == "pin-gap"  # the highest-scoring row comes first


def test_scan_reports_the_reasons_and_level_name(reg):
    gap = rows_by_site(ok(scan(reg)))["0x180001200"]
    assert gap["authn_level_name"] == "NONE" and gap["authn_level"] == 1
    assert gap["reasons"] and any("rogue server" in reason for reason in gap["reasons"])


def test_scan_accepts_an_integer_authn_level(reg):
    data = ok(scan(reg, analysis={"sites": [
        {"site": "0x1", "callee": "RpcBindingFromStringBinding", "set_auth_info": True, "authn_level": 6,
         "required_server_sid": True, "privileged_sink": "Ndr", "pin_dominates_sink": True},
    ]}))
    row = data["rows"]["items"][0]
    assert row["authn_level"] == 6 and row["authn_level_name"] == "PKT_PRIVACY" and row["verdict"] == "pinned"


def test_scan_flags_a_dcom_unmarshal_without_an_exporter_pin(reg):
    data = ok(scan(reg, analysis={"sites": [
        {"site": "0x1", "callee": "CoGetObject", "attacker_reachable": True, "exporter_pinned": False,
         "privileged_sink": "IStorage::OpenStream", "reaches_privileged": True},
    ]}))
    row = data["rows"]["items"][0]
    assert row["verdict"] == "pin-gap" and row["bind_kind"] == "dcom-unmarshal" and data["gap_count"] == 1


def test_scan_empty_module_warns_and_is_clean(reg):
    result = scan(reg, analysis={"sites": []})
    data = ok(result)
    assert data["module"] is None and data["sites_seen"] == 0 and data["gap_count"] == 0
    assert data["rows"]["items"] == []
    assert all(value == 0 for value in data["counts"].values())
    assert any("no call sites" in warning for warning in result["warnings"])


def test_scan_pages_the_rows(reg):
    result = scan(reg, limit=1)
    page = ok(result)["rows"]
    assert page["returned"] == 1 and page["total"] == 5 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_scan_absent_labels_become_null(reg):
    data = ok(scan(reg, analysis={"sites": [{"callee": "RpcBindingCreate"}]}))
    row = data["rows"]["items"][0]
    assert row["site"] is None and row["function"] is None and row["privileged_sink"] is None


# ---------------------------------------------------------------------------
# input validation
# ---------------------------------------------------------------------------

def test_scan_rejects_undeclared_analysis_fields(reg):
    result = scan(reg, analysis={"sites": [], "bogus": 1})
    assert code_of(result) == "invalid_input" and "$.analysis" in result["error"]["message"]


def test_scan_rejects_an_undeclared_site_field(reg):
    result = scan(reg, analysis={"sites": [{"callee": "RpcBindingCreate", "bogus": 1}]})
    assert code_of(result) == "invalid_input"


def test_scan_requires_a_callee(reg):
    result = scan(reg, analysis={"sites": [{"site": "0x1"}]})
    assert code_of(result) == "invalid_input"


def test_scan_rejects_an_oversized_site_list():
    registry = Registry(pin.TOOLS, Config(include_timing=False))
    result = registry.dispatch(
        "rpc-dcom-server-identity-pin-gap.scan",
        {"analysis": {"sites": [{"callee": "RpcBindingCreate"}] * (pin.MAX_SITES + 1)}},
    )
    assert code_of(result) == "invalid_input"


# ---------------------------------------------------------------------------
# error branch (stand-in core)
# ---------------------------------------------------------------------------

def test_core_parse_error_becomes_invalid_input(monkeypatch):
    registry = standin(monkeypatch, raises=FakeParseError("value longer than 4096 characters (at sites[0])"))
    result = registry.dispatch(
        "rpc-dcom-server-identity-pin-gap.scan",
        {"analysis": {"sites": [{"callee": "RpcBindingCreate"}]}},
    )
    assert code_of(result) == "invalid_input"
    assert "the supplied analysis is malformed" in result["error"]["message"]
    assert "value longer than 4096 characters" in result["error"]["message"]


def test_truncated_report_is_surfaced(monkeypatch):
    result_dict = {
        "module": "big.dll",
        "sites_seen": 70000,
        "sites_analyzed": 65536,
        "truncated": True,
        "warnings": ["input lists at least 70000 sites; only the first 65536 were analyzed"],
        "counts": {verdict: 0 for verdict in pin.VERDICTS},
        "gap_sites": [],
        "rows": [],
    }
    registry = standin(monkeypatch, result=result_dict)
    result = registry.dispatch("rpc-dcom-server-identity-pin-gap.scan", {"analysis": {"sites": []}})
    data = ok(result)
    assert data["sites_seen"] == 70000 and data["sites_analyzed"] == 65536
    assert result["meta"]["truncated"] is True
    assert any("at least 70000" in warning for warning in result["warnings"])


def test_scan_deadline_becomes_a_timeout(reg):
    result = reg.dispatch("rpc-dcom-server-identity-pin-gap.scan", {"analysis": MODULE},
                          deadline=time.monotonic() - 1)
    assert code_of(result) == "timeout"
