"""reparse-redirection-guard-posture adapter tests (need a checkout: see PLUGIN_ROOTS).

Every input is synthetic and built in the test: small open-site inventories whose caller-influence,
reparse-follow and impersonation facts drive the reparse-redirection posture taxonomy. The registry is
built from this adapter's own tools (not ``Registry.discover``), so these tests do not depend on which
other adapters exist.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import reparse_redirection_guard_posture as rrgp
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS


# ---------------------------------------------------------------------------
# synthetic inventories
# ---------------------------------------------------------------------------

#: A caller-influenced open that follows reparse points in the process context with no enforced guard: the
#: classic confused deputy.
CONFUSED: Dict[str, Any] = {
    "opens": [
        {"kind": "win32", "addr": 0x1000, "name_influence": "caller", "reparse": "follow",
         "impersonation": "none", "label": "CreateFileW"},
    ],
    "redirection_trust": "none",
}


class FakeParseError(Exception):
    """Stands in for the core's ParseError on the branches schema-valid input cannot reach."""


class StandInCore:
    """Replaces the plugin core so the adapter's error and truncation branches run deterministically.

    The adapter imports ``reparseflag`` (``analyze``), ``report`` (``to_summary``) and ``model``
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
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir(rrgp.PLUGIN_ID) is None:
        message = "plugin checkout not found: reparse-redirection-guard-posture (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    plugins.configure(PLUGIN_ROOTS)
    return Registry(rrgp.TOOLS, Config(extension_paths=PLUGIN_ROOTS, include_timing=False))


def standin(monkeypatch, **kwargs) -> Registry:
    """A registry whose core import returns a StandInCore, so no real checkout is needed."""
    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": StandInCore(**kwargs))
    return Registry(rrgp.TOOLS, Config(include_timing=False))


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


def scan(reg, **arguments):
    arguments.setdefault("analysis", CONFUSED)
    return reg.dispatch("reparse-redirection-guard-posture.scan", arguments)


# ---------------------------------------------------------------------------
# tool specification and manifest
# ---------------------------------------------------------------------------

def test_tool_spec_is_valid():
    assert [spec.name for spec in rrgp.TOOLS] == ["reparse-redirection-guard-posture.scan"]
    spec = rrgp.TOOLS[0]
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
    path = os.path.join(os.path.dirname(rrgp.__file__), "..", "manifest",
                        "reparse-redirection-guard-posture.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == "reparse-redirection-guard-posture"
    assert fragment["package"] == "reparse_redirection_guard_posture"
    assert fragment["source"] == {"repo": "y637F9QQ2x/reparse-redirection-guard-posture", "ref": "1.0.1"}
    assert "Released on GitHub at the 1.0.0 tag" in fragment["note"] and "BN_EXTENSIONS_PATH" in fragment["note"]
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in rrgp.TOOLS}


def test_missing_plugin_still_lists_the_tool():
    registry = Registry(rrgp.TOOLS, Config(include_timing=False))
    assert registry.get("reparse-redirection-guard-posture.scan") is not None
    assert code_of(registry.dispatch("reparse-redirection-guard-posture.scan", {"analysis": {}})) \
        == "plugin_unavailable"


# ---------------------------------------------------------------------------
# reparse-redirection-guard-posture.scan (real core)
# ---------------------------------------------------------------------------

def test_scan_flags_the_confused_deputy(reg):
    result = scan(reg)
    data = ok(result)
    assert data["clean"] is False
    assert data["counts"] == {"opens": 1, "win32": 1, "nt": 0, "caller_influenced": 1, "follow": 1,
                              "mitigation": 0}
    assert data["redirection_trust"] == "none"
    row = data["rows"]["items"][0]
    assert row["category"] == "confused-deputy" and row["severity"] == "high"
    assert row["open"] == "0x1000" and row["kind"] == "win32" and row["influence"] == "caller"
    assert data["by_category"]["confused-deputy"] == 1 and data["by_severity"]["high"] == 1
    assert data["rows"]["total"] == len(data["rows"]["items"])
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False


def test_scan_enforced_guard_is_guarded_follow(reg):
    data = ok(scan(reg, analysis={
        "opens": [{"kind": "nt", "addr": 0x2000, "name_influence": "caller", "reparse": "follow",
                   "impersonation": "none"}],
        "redirection_trust": "enforce",
        "mitigation_sites": [0x5000],
    }))
    assert data["redirection_trust"] == "enforce" and data["counts"]["mitigation"] == 1
    assert data["counts"]["nt"] == 1
    row = data["rows"]["items"][0]
    assert row["category"] == "guarded-follow" and row["severity"] == "low"


def test_scan_impersonation_is_scoped_follow(reg):
    data = ok(scan(reg, analysis={
        "opens": [{"kind": "win32", "addr": 0x3000, "name_influence": "caller", "reparse": "follow",
                   "impersonation": "active"}],
    }))
    row = data["rows"]["items"][0]
    assert row["category"] == "scoped-follow" and row["severity"] == "medium"


def test_scan_unknown_axis_is_undetermined(reg):
    data = ok(scan(reg, analysis={
        "opens": [{"kind": "win32", "addr": 0x4000, "name_influence": "caller", "reparse": "unknown",
                   "impersonation": "none"}],
    }))
    row = data["rows"]["items"][0]
    assert row["category"] == "undetermined" and row["severity"] == "low"


def test_scan_constant_and_nofollow_opens_are_dropped(reg):
    data = ok(scan(reg, analysis={
        "opens": [
            {"kind": "win32", "addr": 0x6000, "name_influence": "constant", "reparse": "follow"},
            {"kind": "win32", "addr": 0x6100, "name_influence": "caller", "reparse": "nofollow"},
        ],
    }))
    assert data["clean"] is True and data["rows"]["items"] == []
    assert data["counts"]["opens"] == 2 and data["counts"]["caller_influenced"] == 1


def test_scan_empty_inventory_is_clean(reg):
    data = ok(scan(reg, analysis={}))
    assert data["clean"] is True and data["rows"]["items"] == []
    assert data["counts"] == {"opens": 0, "win32": 0, "nt": 0, "caller_influenced": 0, "follow": 0,
                              "mitigation": 0}
    assert data["redirection_trust"] == "none"
    assert all(value == 0 for value in data["by_category"].values())
    assert all(value == 0 for value in data["by_severity"].values())
    assert data["truncated"] == []


def test_scan_accepts_hex_string_addresses(reg):
    data = ok(scan(reg, analysis={
        "opens": [{"kind": "win32", "addr": "0x140001000", "name_influence": "caller", "reparse": "follow",
                   "impersonation": "none"}],
    }))
    assert data["rows"]["items"][0]["open"] == "0x140001000"


def test_scan_pages_the_findings(reg):
    result = scan(reg, analysis={
        "opens": [
            {"kind": "win32", "addr": 0x1000, "name_influence": "caller", "reparse": "follow",
             "impersonation": "none"},
            {"kind": "win32", "addr": 0x1100, "name_influence": "caller", "reparse": "follow",
             "impersonation": "none"},
        ],
    }, limit=1)
    page = ok(result)["rows"]
    assert page["returned"] == 1 and page["total"] == 2 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# input validation
# ---------------------------------------------------------------------------

def test_scan_rejects_undeclared_analysis_fields(reg):
    result = scan(reg, analysis={"bogus": 1})
    assert code_of(result) == "invalid_input" and "$.analysis" in result["error"]["message"]


def test_scan_rejects_an_oversized_open_list():
    registry = Registry(rrgp.TOOLS, Config(include_timing=False))
    result = registry.dispatch(
        "reparse-redirection-guard-posture.scan",
        {"analysis": {"opens": [{"kind": "win32", "addr": 0}] * (rrgp.MAX_OPENS + 1)}},
    )
    assert code_of(result) == "invalid_input"


# ---------------------------------------------------------------------------
# error and truncation branches (stand-in core)
# ---------------------------------------------------------------------------

def test_core_parse_error_becomes_invalid_input(monkeypatch):
    registry = standin(monkeypatch, raises=FakeParseError("opens[0]: must be an object, not int"))
    result = registry.dispatch(
        "reparse-redirection-guard-posture.scan",
        {"analysis": {"opens": [{"kind": "win32", "addr": 0}]}},
    )
    assert code_of(result) == "invalid_input"
    assert "the supplied inventory facts are malformed" in result["error"]["message"]
    assert "opens[0]: must be an object" in result["error"]["message"]


def test_core_truncation_is_surfaced(monkeypatch):
    summary = {
        "clean": False,
        "counts": {"opens": 5000, "win32": 5000, "nt": 0, "caller_influenced": 0, "follow": 0, "mitigation": 0},
        "redirection_trust": "none",
        "by_category": {verdict: 0 for verdict in rrgp.VERDICTS},
        "by_severity": {severity: 0 for severity in rrgp.SEVERITIES},
        "rows": [],
        "truncated": ["opens (at least 5000, analyzed 4096)"],
    }
    registry = standin(monkeypatch, summary=summary)
    result = registry.dispatch("reparse-redirection-guard-posture.scan",
                               {"analysis": {"redirection_trust": "none", "mitigation_sites": [0x10]}})
    data = ok(result)
    assert data["truncated"] == ["opens (at least 5000, analyzed 4096)"]
    assert result["meta"]["truncated"] is True
    assert any("at least 5000" in item for item in result["warnings"])


def test_scan_deadline_becomes_a_timeout(reg):
    result = reg.dispatch("reparse-redirection-guard-posture.scan", {"analysis": CONFUSED},
                          deadline=time.monotonic() - 1)
    assert code_of(result) == "timeout"
