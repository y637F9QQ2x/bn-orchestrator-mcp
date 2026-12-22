"""endpoint-object-squattability adapter tests (need an endpoint-object-squattability checkout: see
PLUGIN_ROOTS).

Every input is synthetic and built in the test: small endpoint-registration and named-object creation
inventories that drive the three squattability postures. The registry is built from this adapter's own
tools (not ``Registry.discover``), so these tests do not depend on which other adapters exist.

The plugin is local-only and not yet in ``bn_orchestrator.plugins.KNOWN_PLUGINS`` (a later serial step adds
it). Because ``define_tool`` validates a tool's plugin id against ``KNOWN_PLUGINS`` at import time, the id
is injected in-memory here before the adapter is imported. The injection is guarded, so it is a no-op once
the serial step has added the real entry, and it is never written back to ``plugins.py``.
"""

from __future__ import annotations

import json
import os
import time
from types import MappingProxyType
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins

PLUGIN_ID = "endpoint-object-squattability"
PACKAGE = "endpoint_object_squattability"

if PLUGIN_ID not in plugins.KNOWN_PLUGINS:  # in-memory only; the serial step owns the real KNOWN_PLUGINS edit
    plugins.KNOWN_PLUGINS = MappingProxyType({**plugins.KNOWN_PLUGINS, PLUGIN_ID: PACKAGE})

from bn_orchestrator.adapters import endpoint_object_squattability as eos  # noqa: E402
from bn_orchestrator.adapters.base import StrictValidator  # noqa: E402
from bn_orchestrator.config import Config  # noqa: E402
from bn_orchestrator.registry import Registry  # noqa: E402
from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS  # noqa: E402


# ---------------------------------------------------------------------------
# synthetic inventories
# ---------------------------------------------------------------------------

#: Both surfaces, with one squattable and one clean site each: a dynamic endpoint-mapper registration
#: (high EPM row) beside a fixed protocol-sequence bind (clean); a named pipe with no
#: FILE_FLAG_FIRST_PIPE_INSTANCE (high pipe row) beside one that sets it (clean, flags as a hex string); a
#: permissive global event (high object row) beside a mutex with a present descriptor (clean).
MAP: Dict[str, Any] = {
    "registrations": [
        {"api": "RpcEpRegister", "addr": "0x1000", "endpoint_posture": "dynamic"},
        {"api": "RpcServerUseProtseqEp", "addr": 0x1100, "endpoint": "ncacn_np", "endpoint_posture": "fixed"},
    ],
    "objects": [
        {"api": "CreateNamedPipeW", "addr": 0x2000, "kind": "pipe", "flags": 0, "name": "\\\\.\\pipe\\svc"},
        {"api": "CreateNamedPipeW", "addr": 0x2100, "flags": "0x80000"},
        {"api": "CreateEventW", "addr": 0x2200, "kind": "event", "security": "permissive", "name": "Global\\Evt"},
        {"api": "CreateMutexW", "addr": 0x2300, "security": "present"},
    ],
}


class FakeParseError(Exception):
    """Stands in for the core's ParseError on the branches schema-valid input cannot reach."""


class StandInCore:
    """Replaces the plugin core so the adapter's error and truncation branches run deterministically.

    The adapter imports ``report`` (``analyze`` / ``to_summary``) and ``errors`` (``ParseError``); returning
    this one object for every submodule satisfies both.
    """

    def __init__(self, summary=None, raises=None):
        self.ParseError = FakeParseError
        self._summary = summary
        self._raises = raises

    def analyze(self, raw):
        if self._raises is not None:
            raise self._raises
        return object()  # a sentinel report; to_summary ignores it

    def to_summary(self, report):
        return self._summary


# ---------------------------------------------------------------------------
# registries
# ---------------------------------------------------------------------------

@pytest.fixture
def reg():
    """A registry of this adapter's tools whose plugin roots hold the checkout (skips without it; fails on CI)."""
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir(eos.PLUGIN_ID) is None:
        message = "plugin checkout not found: endpoint-object-squattability (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    plugins.configure(PLUGIN_ROOTS)
    return Registry(eos.TOOLS, Config(extension_paths=PLUGIN_ROOTS, include_timing=False))


def standin(monkeypatch, **kwargs) -> Registry:
    """A registry whose core import returns a StandInCore, so no real checkout is needed."""
    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": StandInCore(**kwargs))
    return Registry(eos.TOOLS, Config(include_timing=False))


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


def scan(reg, **arguments):
    arguments.setdefault("analysis", MAP)
    return reg.dispatch("endpoint-object-squattability.scan", arguments)


# ---------------------------------------------------------------------------
# tool specification and manifest
# ---------------------------------------------------------------------------

def test_tool_spec_is_valid():
    assert [spec.name for spec in eos.TOOLS] == ["endpoint-object-squattability.scan"]
    spec = eos.TOOLS[0]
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
    path = os.path.join(os.path.dirname(eos.__file__), "..", "manifest", "endpoint-object-squattability.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == "endpoint-object-squattability"
    assert fragment["package"] == "endpoint_object_squattability"
    assert fragment["source"] == {"repo": "y637F9QQ2x/endpoint-object-squattability", "ref": "1.0.1"}
    assert "Released on GitHub at the 1.0.0 tag" in fragment["note"] and "BN_EXTENSIONS_PATH" in fragment["note"]
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in eos.TOOLS}


def test_missing_plugin_still_lists_the_tool():
    registry = Registry(eos.TOOLS, Config(include_timing=False))
    assert registry.get("endpoint-object-squattability.scan") is not None
    assert code_of(registry.dispatch("endpoint-object-squattability.scan", {"analysis": {}})) \
        == "plugin_unavailable"


# ---------------------------------------------------------------------------
# endpoint-object-squattability.scan (real core)
# ---------------------------------------------------------------------------

def test_scan_maps_both_surfaces(reg):
    result = scan(reg)
    data = ok(result)
    assert data["clean"] is False
    assert data["counts"] == {"registrations": 2, "objects": 4, "fixed_endpoints": 1, "dynamic_endpoints": 0}
    rows = data["rows"]["items"]
    categories = {row["category"] for row in rows}
    assert categories == {"EPM-dynamic-first-writer", "pipe-without-FIRST_PIPE_INSTANCE",
                          "port/object-without-SD"}
    epm = next(row for row in rows if row["category"] == "EPM-dynamic-first-writer")
    pipe = next(row for row in rows if row["category"] == "pipe-without-FIRST_PIPE_INSTANCE")
    assert epm["addr"] == "0x1000" and epm["severity"] == "high" and epm["surface"] == "endpoint"
    assert pipe["addr"] == "0x2000" and pipe["severity"] == "high" and pipe["surface"] == "object"
    assert data["by_category"]["port/object-without-SD"] == 1
    assert data["by_severity"]["high"] == 3
    assert data["rows"]["total"] == len(rows) == 3
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False


def test_scan_orders_rows_high_severity_first(reg):
    rows = ok(scan(reg))["rows"]["items"]
    order = {"high": 0, "medium": 1, "low": 2}
    severities = [row["severity"] for row in rows]
    assert severities == sorted(severities, key=lambda s: order[s])


def test_scan_empty_is_clean_and_warns(reg):
    result = scan(reg, analysis={})
    data = ok(result)
    assert data["clean"] is True and data["rows"]["items"] == []
    assert data["counts"] == {"registrations": 0, "objects": 0, "fixed_endpoints": 0, "dynamic_endpoints": 0}
    assert all(value == 0 for value in data["by_category"].values())
    assert all(value == 0 for value in data["by_severity"].values())
    assert data["truncated"] == []
    assert any("no endpoint-registration" in warning for warning in result["warnings"])


def test_scan_pages_the_rows(reg):
    result = scan(reg, limit=1)
    page = ok(result)["rows"]
    assert page["returned"] == 1 and page["total"] == 3 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_scan_fixed_endpoint_and_guarded_pipe_are_clean(reg):
    result = scan(reg, analysis={
        "registrations": [{"api": "RpcEpRegister", "addr": 0x1, "endpoint_posture": "fixed"}],
        "objects": [{"api": "CreateNamedPipeW", "addr": 0x2, "flags": "0x80000"},
                    {"api": "CreateMutexW", "addr": 0x3, "security": "present"}],
    })
    data = ok(result)
    assert data["clean"] is True and data["rows"]["items"] == []
    assert data["counts"] == {"registrations": 1, "objects": 2, "fixed_endpoints": 0, "dynamic_endpoints": 0}


# ---------------------------------------------------------------------------
# input validation
# ---------------------------------------------------------------------------

def test_scan_rejects_undeclared_analysis_fields(reg):
    result = scan(reg, analysis={"bogus": 1})
    assert code_of(result) == "invalid_input" and "$.analysis" in result["error"]["message"]


def test_scan_rejects_an_oversized_registration_list():
    registry = Registry(eos.TOOLS, Config(include_timing=False))
    result = registry.dispatch(
        "endpoint-object-squattability.scan",
        {"analysis": {"registrations": [{"api": "RpcEpRegister", "addr": 0}] * (eos.MAX_REGISTRATIONS + 1)}},
    )
    assert code_of(result) == "invalid_input"


# ---------------------------------------------------------------------------
# error and truncation branches (stand-in core)
# ---------------------------------------------------------------------------

def test_core_parse_error_becomes_invalid_input(monkeypatch):
    registry = standin(monkeypatch, raises=FakeParseError("registrations[0]: unknown field(s) bogus"))
    result = registry.dispatch(
        "endpoint-object-squattability.scan",
        {"analysis": {"registrations": [{"api": "RpcEpRegister", "addr": 0}]}},
    )
    assert code_of(result) == "invalid_input"
    assert "the supplied squattability facts are malformed" in result["error"]["message"]
    assert "registrations[0]: unknown field(s) bogus" in result["error"]["message"]


def test_core_truncation_is_surfaced(monkeypatch):
    summary = {
        "clean": False,
        "counts": {"registrations": 5000, "objects": 0, "fixed_endpoints": 0, "dynamic_endpoints": 0},
        "by_category": {category: 0 for category in eos.CATEGORIES},
        "by_severity": {severity: 0 for severity in eos.SEVERITIES},
        # a row with no site address exercises the null-address output path
        "rows": [{"category": "port/object-without-SD", "severity": "high", "surface": "object",
                  "message": "stand-in finding", "addr": None, "api": "CreateEventW", "kind": "event"}],
        "truncated": ["registrations (at least 5000, analyzed 4096)"],
    }
    registry = standin(monkeypatch, summary=summary)
    result = registry.dispatch(
        "endpoint-object-squattability.scan",
        {"analysis": {"registrations": [{"api": "RpcEpRegister", "addr": 0}]}},
    )
    data = ok(result)
    assert data["truncated"] == ["registrations (at least 5000, analyzed 4096)"]
    assert data["rows"]["items"][0]["addr"] is None
    assert result["meta"]["truncated"] is True
    assert any("at least 5000" in item for item in result["warnings"])


def test_scan_deadline_becomes_a_timeout(reg):
    result = reg.dispatch("endpoint-object-squattability.scan", {"analysis": MAP},
                          deadline=time.monotonic() - 1)
    assert code_of(result) == "timeout"
