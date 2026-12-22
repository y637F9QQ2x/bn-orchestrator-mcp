"""ioctl-state-sequence adapter tests (need an ioctl-state-sequence checkout: see PLUGIN_ROOTS).

Every input is synthetic and built in the test: small dispatch tables whose handlers, state-field
writes and dominating / non-dominating gates drive the three-category sequencing taxonomy. The
registry is built from this adapter's own tools (not ``Registry.discover``), so these tests do not
depend on which other adapters exist.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import ioctl_state_sequence as iss
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS


# ---------------------------------------------------------------------------
# synthetic drivers
# ---------------------------------------------------------------------------

#: A dispatch table with one privileged handler that enforces the "unlocked" gate (0x1000), a
#: privileged handler that enforces nothing (0x2000, missing-gate), a privileged handler whose
#: check does not dominate (0x3000, bypassable-gate) and a non-privileged establisher (0x4000).
#: Addresses and constants are a mix of integers and hex strings, and some sites carry no addr or
#: value, to exercise the adapter's normalization both ways.
DRIVER: Dict[str, Any] = {
    "handlers": [
        {"addr": 0x1000, "privileged": True,
         "gates": [{"field": "unlocked", "dominates": True}]},
        {"addr": "0x2000", "opcode": 0x222003, "name": "IoctlDoPrivileged", "privileged": True},
        {"addr": 0x3000, "privileged": True,
         "gates": [{"field": "unlocked", "dominates": False, "addr": "0x3010", "value": "0x1"}]},
        {"addr": "0x4000", "privileged": False,
         "establishes": [{"field": "unlocked", "value": "0x1", "addr": "0x4010"}]},
    ],
}


class FakeParseError(Exception):
    """Stands in for the core's ParseError on the branches schema-valid input cannot reach."""


class StandInCore:
    """Replaces the plugin core so the adapter's error and truncation branches run deterministically.

    The adapter imports ``sequence`` (``analyze``), ``report`` (``to_summary``) and ``errors``
    (``ParseError``); returning this one object for every submodule satisfies all three.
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
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir(iss.PLUGIN_ID) is None:
        message = "plugin checkout not found: ioctl-state-sequence (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    plugins.configure(PLUGIN_ROOTS)
    return Registry(iss.TOOLS, Config(extension_paths=PLUGIN_ROOTS, include_timing=False))


def standin(monkeypatch, **kwargs) -> Registry:
    """A registry whose core import returns a StandInCore, so no real checkout is needed."""
    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": StandInCore(**kwargs))
    return Registry(iss.TOOLS, Config(include_timing=False))


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


def scan(reg, **arguments):
    arguments.setdefault("analysis", DRIVER)
    return reg.dispatch("ioctl-state-sequence.scan", arguments)


# ---------------------------------------------------------------------------
# tool specification and manifest
# ---------------------------------------------------------------------------

def test_tool_spec_is_valid():
    assert [spec.name for spec in iss.TOOLS] == ["ioctl-state-sequence.scan"]
    spec = iss.TOOLS[0]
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
    path = os.path.join(os.path.dirname(iss.__file__), "..", "manifest", "ioctl-state-sequence.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == "ioctl-state-sequence"
    assert fragment["package"] == "ioctl_state_sequence"
    assert fragment["source"] == {"repo": "y637F9QQ2x/ioctl-state-sequence", "ref": "1.0.1"}
    assert "Released on GitHub at the 1.0.0 tag" in fragment["note"] and "BN_EXTENSIONS_PATH" in fragment["note"]
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in iss.TOOLS}


def test_missing_plugin_still_lists_the_tool():
    registry = Registry(iss.TOOLS, Config(include_timing=False))
    assert registry.get("ioctl-state-sequence.scan") is not None
    assert code_of(registry.dispatch("ioctl-state-sequence.scan", {"analysis": {}})) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# ioctl-state-sequence.scan (real core)
# ---------------------------------------------------------------------------

def test_scan_flags_missing_and_bypassable_gates(reg):
    result = scan(reg)
    data = ok(result)
    assert data["clean"] is False
    assert data["counts"] == {"handlers": 4, "privileged": 3, "gate_fields": 1, "established_fields": 1}
    categories = {row["category"] for row in data["findings"]["items"]}
    assert categories == {"missing-gate", "bypassable-gate"}
    assert data["by_category"] == {"missing-gate": 1, "bypassable-gate": 1, "partial-gate": 0}

    missing = next(row for row in data["findings"]["items"] if row["category"] == "missing-gate")
    assert missing["severity"] == "high" and missing["handler"] == "0x2000" and missing["opcode"] == "0x222003"
    assert missing["gate"] is None and missing["establisher"] is None

    bypass = next(row for row in data["findings"]["items"] if row["category"] == "bypassable-gate")
    assert bypass["severity"] == "high" and bypass["handler"] == "0x3000"
    assert bypass["gate"] == "0x3010" and bypass["opcode"] is None and bypass["field"] == "unlocked"

    assert data["findings"]["total"] == len(data["findings"]["items"]) == 2
    assert data["truncated"] == []
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False


def test_scan_orders_findings_most_severe_first(reg):
    rows = ok(scan(reg))["findings"]["items"]
    order = {"high": 0, "medium": 1, "low": 2}
    severities = [row["severity"] for row in rows]
    assert severities == sorted(severities, key=lambda s: order[s])
    # Equal severity: missing-gate sorts before bypassable-gate (the core's verdict order).
    assert [row["category"] for row in rows] == ["missing-gate", "bypassable-gate"]


def test_scan_empty_driver_is_clean(reg):
    data = ok(scan(reg, analysis={}))
    assert data["clean"] is True and data["findings"]["items"] == []
    assert data["counts"] == {"handlers": 0, "privileged": 0, "gate_fields": 0, "established_fields": 0}
    assert all(value == 0 for value in data["by_category"].values())
    assert all(value == 0 for value in data["by_severity"].values())
    assert data["truncated"] == []


def test_scan_ungated_driver_with_no_gates_reports_nothing(reg):
    # No handler enforces any gate, so there is no gating protocol to measure against: clean.
    data = ok(scan(reg, analysis={"handlers": [{"addr": 0x5000, "privileged": True}]}))
    assert data["clean"] is True and data["findings"]["items"] == []
    assert data["counts"]["gate_fields"] == 0


def test_scan_pages_the_findings(reg):
    result = scan(reg, limit=1)
    page = ok(result)["findings"]
    assert page["returned"] == 1 and page["total"] == 2 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# input validation
# ---------------------------------------------------------------------------

def test_scan_rejects_undeclared_analysis_fields(reg):
    result = scan(reg, analysis={"bogus": 1})
    assert code_of(result) == "invalid_input" and "$.analysis" in result["error"]["message"]


def test_scan_rejects_an_oversized_handler_list():
    registry = Registry(iss.TOOLS, Config(include_timing=False))
    result = registry.dispatch(
        "ioctl-state-sequence.scan",
        {"analysis": {"handlers": [{"addr": 0}] * (iss.MAX_HANDLERS + 1)}},
    )
    assert code_of(result) == "invalid_input"


# ---------------------------------------------------------------------------
# error and truncation branches (stand-in core)
# ---------------------------------------------------------------------------

def test_core_parse_error_becomes_invalid_input(monkeypatch):
    registry = standin(monkeypatch, raises=FakeParseError("handlers[0]: missing 'addr'"))
    result = registry.dispatch(
        "ioctl-state-sequence.scan", {"analysis": {"handlers": [{"addr": 0}]}})
    assert code_of(result) == "invalid_input"
    assert "the supplied dispatch-table facts are malformed" in result["error"]["message"]
    assert "missing 'addr'" in result["error"]["message"]


def test_core_truncation_is_surfaced(monkeypatch):
    summary = {
        "clean": False,
        "counts": {"handlers": 70000, "privileged": 5, "gate_fields": 1, "established_fields": 1},
        "by_category": {verdict: 0 for verdict in iss.VERDICTS},
        "by_severity": {severity: 0 for severity in iss.SEVERITIES},
        "rows": [],
        "truncated": ["handlers (at least 70000, analyzed 65536)"],
    }
    registry = standin(monkeypatch, summary=summary)
    result = registry.dispatch("ioctl-state-sequence.scan", {"analysis": {}})
    data = ok(result)
    assert data["truncated"] == ["handlers (at least 70000, analyzed 65536)"]
    assert result["meta"]["truncated"] is True
    assert any("at least 70000" in item for item in result["warnings"])


def test_scan_deadline_becomes_a_timeout(reg):
    result = reg.dispatch("ioctl-state-sequence.scan", {"analysis": DRIVER},
                          deadline=time.monotonic() - 1)
    assert code_of(result) == "timeout"
