"""impersonation-discipline adapter tests (need an impersonation-discipline checkout: see PLUGIN_ROOTS).

Every input is synthetic and built in the test: small handlers whose sites, dominance pairs and
token-liveness facts drive the impersonation-discipline taxonomy. The registry is built from this
adapter's own tools (not ``Registry.discover``), so these tests do not depend on which other adapters
exist.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import impersonation_discipline as imp
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS


# ---------------------------------------------------------------------------
# synthetic handlers
# ---------------------------------------------------------------------------

#: An impersonate site that ignores its return value and dominates a sink: ignored-return, and because no
#: revert dominates the guarded sink, revert-too-late (missing) as well.
IGNORED: Dict[str, Any] = {
    "sites": [
        {"kind": "impersonate", "addr": 0x1000, "return_check": "ignored", "level_checked": True,
         "mechanism": "rpc", "label": "RpcImpersonateClient"},
        {"kind": "sink", "addr": 0x1100, "label": "CreateFileW"},
    ],
    "dominance": [[0x1000, 0x1100]],
    "token_liveness": [],
}


class FakeParseError(Exception):
    """Stands in for the core's ParseError on the branches schema-valid input cannot reach."""


class StandInCore:
    """Replaces the plugin core so the adapter's error and truncation branches run deterministically.

    The adapter imports ``verdict`` (``analyze``), ``report`` (``to_summary``) and ``errors``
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
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir(imp.PLUGIN_ID) is None:
        message = "plugin checkout not found: impersonation-discipline (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    plugins.configure(PLUGIN_ROOTS)
    return Registry(imp.TOOLS, Config(extension_paths=PLUGIN_ROOTS, include_timing=False))


def standin(monkeypatch, **kwargs) -> Registry:
    """A registry whose core import returns a StandInCore, so no real checkout is needed."""
    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": StandInCore(**kwargs))
    return Registry(imp.TOOLS, Config(include_timing=False))


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


def classify(reg, **arguments):
    arguments.setdefault("analysis", IGNORED)
    return reg.dispatch("impersonation-discipline.classify", arguments)


# ---------------------------------------------------------------------------
# tool specification and manifest
# ---------------------------------------------------------------------------

def test_tool_spec_is_valid():
    assert [spec.name for spec in imp.TOOLS] == ["impersonation-discipline.classify"]
    spec = imp.TOOLS[0]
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
    path = os.path.join(os.path.dirname(imp.__file__), "..", "manifest", "impersonation-discipline.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == "impersonation-discipline"
    assert fragment["package"] == "impersonation_discipline"
    assert fragment["source"] == {"repo": "y637F9QQ2x/impersonation-discipline", "ref": "1.0.1"}
    assert "the 1.0.1 release tag" in fragment["note"]
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in imp.TOOLS}


def test_missing_plugin_still_lists_the_tool():
    registry = Registry(imp.TOOLS, Config(include_timing=False))
    assert registry.get("impersonation-discipline.classify") is not None
    assert code_of(registry.dispatch("impersonation-discipline.classify", {"analysis": {}})) \
        == "plugin_unavailable"


# ---------------------------------------------------------------------------
# impersonation-discipline.classify (real core)
# ---------------------------------------------------------------------------

def test_classify_flags_the_ignored_return(reg):
    result = classify(reg)
    data = ok(result)
    assert data["clean"] is False
    assert data["counts"] == {"impersonate": 1, "revert": 0, "sink": 1, "dominance": 1, "liveness": 0}
    categories = {row["category"] for row in data["rows"]["items"]}
    assert "ignored-return" in categories and "revert-too-late" in categories
    assert data["by_category"]["ignored-return"] == 1
    ignored = next(row for row in data["rows"]["items"] if row["category"] == "ignored-return")
    assert ignored["severity"] == "high" and ignored["impersonate"] == "0x1000" and ignored["sink"] == "0x1100"
    assert data["rows"]["total"] == len(data["rows"]["items"])
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False


def test_classify_orders_findings_high_severity_first(reg):
    rows = ok(classify(reg))["rows"]["items"]
    severities = [row["severity"] for row in rows]
    order = {"high": 0, "medium": 1, "low": 2}
    assert severities == sorted(severities, key=lambda s: order[s])


def test_classify_empty_handler_is_clean(reg):
    data = ok(classify(reg, analysis={}))
    assert data["clean"] is True and data["rows"]["items"] == []
    assert data["counts"] == {"impersonate": 0, "revert": 0, "sink": 0, "dominance": 0, "liveness": 0}
    assert all(value == 0 for value in data["by_category"].values())
    assert all(value == 0 for value in data["by_severity"].values())
    assert data["truncated"] == []


def test_classify_com_mechanism_has_no_missing_revert(reg):
    data = ok(classify(reg, analysis={
        "sites": [
            {"kind": "impersonate", "addr": 0x2000, "level_checked": True, "mechanism": "com"},
            {"kind": "sink", "addr": 0x2100},
        ],
        "dominance": [[0x2000, 0x2100]],
    }))
    # COM reverts automatically, so neither a missing revert nor an ignored return is reported here.
    assert data["by_category"]["revert-too-late"] == 0 and data["clean"] is True


def test_classify_pages_the_findings(reg):
    result = classify(reg, limit=1)
    page = ok(result)["rows"]
    assert page["returned"] == 1 and page["total"] >= 2 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# input validation
# ---------------------------------------------------------------------------

def test_classify_rejects_undeclared_analysis_fields(reg):
    result = classify(reg, analysis={"bogus": 1})
    assert code_of(result) == "invalid_input" and "$.analysis" in result["error"]["message"]


def test_classify_rejects_an_oversized_site_list():
    registry = Registry(imp.TOOLS, Config(include_timing=False))
    result = registry.dispatch(
        "impersonation-discipline.classify",
        {"analysis": {"sites": [{"kind": "sink", "addr": 0}] * (imp.MAX_SITES + 1)}},
    )
    assert code_of(result) == "invalid_input"


# ---------------------------------------------------------------------------
# error and truncation branches (stand-in core)
# ---------------------------------------------------------------------------

def test_core_parse_error_becomes_invalid_input(monkeypatch):
    registry = standin(monkeypatch, raises=FakeParseError("sites[0] unknown field(s) bogus (at sites[0])"))
    result = registry.dispatch(
        "impersonation-discipline.classify",
        {"analysis": {"sites": [{"kind": "sink", "addr": 0}]}},
    )
    assert code_of(result) == "invalid_input"
    assert "the supplied handler data is malformed" in result["error"]["message"]
    assert "sites[0] unknown field(s) bogus" in result["error"]["message"]


def test_core_truncation_is_surfaced(monkeypatch):
    summary = {
        "clean": False,
        "counts": {"impersonate": 1, "revert": 0, "sink": 5000, "dominance": 0, "liveness": 0},
        "by_category": {verdict: 0 for verdict in imp.VERDICTS},
        "by_severity": {severity: 0 for severity in imp.SEVERITIES},
        "rows": [],
        "truncated": ["sites (at least 5000, analyzed 4096)"],
    }
    registry = standin(monkeypatch, summary=summary)
    result = registry.dispatch("impersonation-discipline.classify", {"analysis": {}})
    data = ok(result)
    assert data["truncated"] == ["sites (at least 5000, analyzed 4096)"]
    assert result["meta"]["truncated"] is True
    assert any("at least 5000" in item for item in result["warnings"])


def test_classify_deadline_becomes_a_timeout(reg):
    result = reg.dispatch("impersonation-discipline.classify", {"analysis": IGNORED},
                          deadline=time.monotonic() - 1)
    assert code_of(result) == "timeout"
