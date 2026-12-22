"""rpc-transport-reachability adapter tests (need a checkout: see PLUGIN_ROOTS).

Every input is synthetic and built in the test: small RPC server modules whose RpcServerUseProtseq*
bindings and interface inventory drive the transport-to-interface exposure matrix. The registry is built
from this adapter's own tools (not ``Registry.discover``), so these tests do not depend on which other
adapters exist. The error and truncation branches the real core cannot reach with schema-valid input run
against a stand-in core.
"""

from __future__ import annotations

import json
import os
import time
import types
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import rpc_transport_reachability as rtr
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS


# ---------------------------------------------------------------------------
# synthetic RPC server modules
# ---------------------------------------------------------------------------

#: One raw-TCP binding and one interface that is neither local-only nor secure-only: network-exposed, and
#: flagged raw-tcp-no-endpoint-acl and unauthenticated-network.
EXPOSED: Dict[str, Any] = {
    "module": "rpcsrv.dll",
    "use_protseq_calls": [
        {"api": "RpcServerUseProtseqEpW", "protseq": "ncacn_ip_tcp", "endpoint": "49152"},
    ],
    "interfaces": [
        {"uuid": "12345678-1234-1234-1234-1234567890ab", "name": "IFoo", "flags": []},
    ],
}

#: A local-only transport (ncalrpc): the single cell is local-only and carries no flag.
LOCAL: Dict[str, Any] = {
    "use_protseq_calls": [{"api": "RpcServerUseProtseqW", "protseq": "ncalrpc"}],
    "interfaces": [{"name": "IBar", "flags": []}],
}

#: RpcServerUseAllProtseqs binds every transport; two exposed interfaces over it, one named only by its
#: UUID and one by name, so the matrix raises both matrix-level flags (binds-all, multiplexed).
BINDS_ALL: Dict[str, Any] = {
    "module": "all.dll",
    "use_protseq_calls": [{"api": "RpcServerUseAllProtseqs"}],
    "interfaces": [
        {"uuid": "aaaaaaaa-0000-0000-0000-000000000001", "flags": []},
        {"name": "IBaz", "flags": []},
    ],
}


# ---------------------------------------------------------------------------
# stand-in core (for branches schema-valid input cannot reach)
# ---------------------------------------------------------------------------

class FakeParseError(Exception):
    """Stands in for the core's ParseError on the branches schema-valid input cannot reach."""


def fake_report(**overrides) -> Any:
    """A minimal object with the MatrixReport attributes the adapter reads."""
    fields = dict(module="", cells=[], protseqs=[], interfaces=[], warnings=(), truncated=False,
                  protseqs_seen=0, interfaces_seen=0, summary_flags=(), network_exposed_interfaces=())
    fields.update(overrides)
    return types.SimpleNamespace(**fields)


class StandInCore:
    """Replaces the plugin core so the adapter's error and truncation branches run deterministically.

    The adapter imports the whole core package and reads ``build_matrix`` and ``ParseError`` from it.
    """

    def __init__(self, report=None, raises=None):
        self.ParseError = FakeParseError
        self._report = report if report is not None else fake_report()
        self._raises = raises

    def build_matrix(self, analysis, *, should_cancel=None):
        if self._raises is not None:
            raise self._raises
        return self._report


# ---------------------------------------------------------------------------
# registries
# ---------------------------------------------------------------------------

@pytest.fixture
def reg():
    """A registry of this adapter's tools whose plugin roots hold the checkout (skips without it; fails on CI)."""
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir(rtr.PLUGIN_ID) is None:
        message = "plugin checkout not found: rpc-transport-reachability (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    plugins.configure(PLUGIN_ROOTS)
    return Registry(rtr.TOOLS, Config(extension_paths=PLUGIN_ROOTS, include_timing=False))


def standin(monkeypatch, **kwargs) -> Registry:
    """A registry whose core import returns a StandInCore, so no real checkout is needed."""
    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": StandInCore(**kwargs))
    return Registry(rtr.TOOLS, Config(include_timing=False))


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


def scan(reg, **arguments):
    arguments.setdefault("analysis", EXPOSED)
    return reg.dispatch("rpc-transport-reachability.scan", arguments)


# ---------------------------------------------------------------------------
# tool specification and manifest
# ---------------------------------------------------------------------------

def test_tool_spec_is_valid():
    assert [spec.name for spec in rtr.TOOLS] == ["rpc-transport-reachability.scan"]
    spec = rtr.TOOLS[0]
    assert spec.requirement == "bn_analysis" and spec.bn_sources and len(spec.name) <= 40
    StrictValidator.check_schema(spec.input_schema)
    StrictValidator.check_schema(spec.data_schema)
    assert spec.data_schema["type"] == "object" and spec.data_schema["required"]
    assert spec.input_schema["additionalProperties"] is False
    analysis = spec.input_schema["properties"]["analysis"]
    assert analysis["additionalProperties"] is False and analysis["properties"]
    for field in analysis["properties"].values():
        assert field["description"]


def test_manifest_fragment_matches_the_tools():
    path = os.path.join(os.path.dirname(rtr.__file__), "..", "manifest", "rpc-transport-reachability.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == "rpc-transport-reachability"
    assert fragment["package"] == "rpc_transport_reachability"
    assert fragment["source"] == {"repo": "y637F9QQ2x/rpc-transport-reachability", "ref": "1.0.1"}
    assert "Released on GitHub at the 1.0.0 tag" in fragment["note"] and "BN_EXTENSIONS_PATH" in fragment["note"]
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in rtr.TOOLS}


def test_missing_plugin_still_lists_the_tool():
    registry = Registry(rtr.TOOLS, Config(include_timing=False))
    assert registry.get("rpc-transport-reachability.scan") is not None
    assert code_of(registry.dispatch("rpc-transport-reachability.scan", {"analysis": EXPOSED})) \
        == "plugin_unavailable"


# ---------------------------------------------------------------------------
# rpc-transport-reachability.scan (real core)
# ---------------------------------------------------------------------------

def test_scan_flags_a_network_exposed_interface(reg):
    result = scan(reg)
    data = ok(result)
    assert data["module"] == "rpcsrv.dll"
    assert data["protseqs_analyzed"] == 1 and data["interfaces_analyzed"] == 1 and data["cells_analyzed"] == 1
    assert data["exposure_counts"]["network-exposed"] == 1
    assert data["flag_counts"]["raw-tcp-no-endpoint-acl"] == 1
    assert data["flag_counts"]["unauthenticated-network"] == 1
    page = data["flagged_cells"]
    assert page["total"] == 1 and page["returned"] == 1
    cell = page["items"][0]
    assert cell["transport"] == "ncacn_ip_tcp" and cell["exposure"] == "network-exposed"
    assert cell["api"] == "RpcServerUseProtseqEpW" and cell["endpoint"] == "49152" and cell["interface"] == "IFoo"
    assert "raw-tcp-no-endpoint-acl" in cell["flags"] and "unauthenticated-network" in cell["flags"]
    assert cell["reasons"]
    protseq = data["protseqs"][0]
    assert protseq["family"] == "ncacn_ip_tcp" and protseq["network_capable"] is True and protseq["protseq"] == "ncacn_ip_tcp"
    exposed = data["network_exposed_interfaces"][0]
    assert exposed["name"] == "IFoo" and exposed["uuid"] == "12345678-1234-1234-1234-1234567890ab"
    assert exposed["allow_local_only"] is False and exposed["secure_only"] is False
    assert result["meta"]["truncated"] is False


def test_scan_local_only_is_not_flagged(reg):
    result = scan(reg, analysis=LOCAL)
    data = ok(result)
    assert data["exposure_counts"]["local-only"] == 1
    assert data["flagged_cells"]["total"] == 0 and data["network_exposed_interfaces"] == []
    protseq = data["protseqs"][0]
    assert protseq["reachability"] == "local" and protseq["network_capable"] is False and protseq["endpoint"] is None
    assert any("no exposure contradiction" in warning for warning in result["warnings"])
    assert result["meta"]["analysis_source"] == "caller_supplied"


def test_scan_empty_analysis_warns(reg):
    result = scan(reg, analysis={})
    data = ok(result)
    assert data["module"] is None
    assert data["protseqs_analyzed"] == 0 and data["interfaces_analyzed"] == 0 and data["cells_analyzed"] == 0
    assert data["protseqs"] == [] and data["network_exposed_interfaces"] == []
    warnings = " ".join(result["warnings"])
    assert "no RpcServerUseProtseq* call sites" in warnings and "no interfaces" in warnings


def test_scan_binds_all_raises_matrix_flags(reg):
    data = ok(scan(reg, analysis=BINDS_ALL))
    assert set(data["summary_flags"]) == {"binds-all-protseqs", "multiplexed-transport"}
    assert data["flagged_cells"]["total"] == 2
    assert data["protseqs"][0]["binds_all"] is True and data["protseqs"][0]["protseq"] is None
    labels = {iface["label"] for iface in data["network_exposed_interfaces"]}
    assert "IBaz" in labels and "aaaaaaaa-0000-0000-0000-000000000001" in labels
    names = {iface["name"] for iface in data["network_exposed_interfaces"]}
    assert None in names and "IBaz" in names  # one interface has a name, the other only a UUID


def test_scan_pages_the_flagged_cells(reg):
    result = scan(reg, analysis=BINDS_ALL, limit=1)
    page = ok(result)["flagged_cells"]
    assert page["returned"] == 1 and page["total"] == 2 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_scan_deadline_becomes_a_timeout(reg):
    result = reg.dispatch("rpc-transport-reachability.scan", {"analysis": EXPOSED},
                          deadline=time.monotonic() - 1)
    assert code_of(result) == "timeout"


# ---------------------------------------------------------------------------
# input validation
# ---------------------------------------------------------------------------

def test_scan_rejects_undeclared_analysis_fields(reg):
    result = scan(reg, analysis={"bogus": 1})
    assert code_of(result) == "invalid_input" and "$.analysis" in result["error"]["message"]


def test_scan_rejects_an_oversized_interface_list():
    registry = Registry(rtr.TOOLS, Config(include_timing=False))
    result = registry.dispatch(
        "rpc-transport-reachability.scan",
        {"analysis": {"interfaces": [{"name": "x", "flags": []}] * (rtr.MAX_INTERFACES + 1)}},
    )
    assert code_of(result) == "invalid_input"


# ---------------------------------------------------------------------------
# error and truncation branches (stand-in core)
# ---------------------------------------------------------------------------

def test_core_parse_error_becomes_invalid_input(monkeypatch):
    registry = standin(monkeypatch, raises=FakeParseError("use_protseq_calls[0] must be an object"))
    result = registry.dispatch("rpc-transport-reachability.scan", {"analysis": EXPOSED})
    assert code_of(result) == "invalid_input"
    assert "the supplied RPC server analysis is malformed" in result["error"]["message"]
    assert "use_protseq_calls[0] must be an object" in result["error"]["message"]


def test_core_truncation_is_surfaced(monkeypatch):
    report = fake_report(truncated=True, warnings=("the full grid would hold at least 200000 cells",),
                         protseqs_seen=99, interfaces_seen=50)
    registry = standin(monkeypatch, report=report)
    result = registry.dispatch("rpc-transport-reachability.scan", {"analysis": {}})
    data = ok(result)
    assert data["truncated"] is True
    assert result["meta"]["truncated"] is True
    assert any("at least 99 call site(s)" in warning for warning in result["warnings"])
    assert any("the full grid would hold" in warning for warning in result["warnings"])
