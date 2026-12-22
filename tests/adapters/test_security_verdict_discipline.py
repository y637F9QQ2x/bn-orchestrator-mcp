"""security-verdict-discipline adapter tests (need a security-verdict-discipline checkout: see PLUGIN_ROOTS).

Every input is synthetic and built in the test: small handlers whose sites, dominance pairs and
deny-path facts drive the security-verdict-discipline taxonomy, and small name lists for the two
``none`` tools. The registry is built from this adapter's own tools (not ``Registry.discover``), so
these tests do not depend on which other adapters exist.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import security_verdict_discipline as svd
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS


# ---------------------------------------------------------------------------
# synthetic handlers
# ---------------------------------------------------------------------------

#: A predicate whose return value is discarded (return-discarded, high) alongside a predicate that
#: guards a sink reached on its deny path (sink-reached-on-deny-path, high). Two high findings.
MIXED: Dict[str, Any] = {
    "sites": [
        {"kind": "predicate", "addr": 0x1000, "family": "access-check", "return_used": False,
         "return_branched": False, "return_known": True, "label": "SeAccessCheck"},
        {"kind": "predicate", "addr": 0x2000, "family": "privilege-check", "return_branched": True,
         "return_used": True, "label": "SePrivilegeCheck"},
        {"kind": "sink", "addr": 0x2100, "label": "NtCreateFile"},
    ],
    "dominance": [[0x2000, 0x2100]],
    "deny_reach": [{"predicate": 0x2000, "reaches": [0x2100]}, {"predicate": 0x1000}],
}


class FakeParseError(Exception):
    """Stands in for the core's ParseError on the branches schema-valid input cannot reach."""


class StandInCore:
    """Replaces the plugin core so the adapter's error and truncation branches run deterministically.

    ``classify`` imports ``failpath`` (``analyze``), ``report`` (``to_summary``) and ``errors``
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
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir(svd.PLUGIN_ID) is None:
        message = "plugin checkout not found: security-verdict-discipline (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    plugins.configure(PLUGIN_ROOTS)
    return Registry(svd.TOOLS, Config(extension_paths=PLUGIN_ROOTS, include_timing=False))


def standin(monkeypatch, **kwargs) -> Registry:
    """A registry whose core import returns a StandInCore, so no real checkout is needed."""
    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": StandInCore(**kwargs))
    return Registry(svd.TOOLS, Config(include_timing=False))


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


def classify(reg, **arguments):
    arguments.setdefault("analysis", MIXED)
    return reg.dispatch("security-verdict-discipline.classify", arguments)


# ---------------------------------------------------------------------------
# tool specification and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    assert [spec.name for spec in svd.TOOLS] == [
        "security-verdict-discipline.classify",
        "security-verdict-discipline.classify_predicates",
        "security-verdict-discipline.list_families",
    ]
    for spec in svd.TOOLS:
        assert len(spec.name) <= 63
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object" and spec.data_schema["required"]
        assert spec.input_schema["additionalProperties"] is False
    classify_spec = svd.TOOLS[0]
    assert classify_spec.requirement == "bn_analysis" and classify_spec.bn_sources
    analysis = classify_spec.input_schema["properties"]["analysis"]
    assert analysis["additionalProperties"] is False and analysis["properties"]
    for field in analysis["properties"].values():
        assert field["description"]
    for none_spec in svd.TOOLS[1:]:
        assert none_spec.requirement == "none" and none_spec.bn_sources == ()


def test_manifest_fragment_matches_the_tools():
    path = os.path.join(os.path.dirname(svd.__file__), "..", "manifest", "security-verdict-discipline.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == "security-verdict-discipline"
    assert fragment["package"] == "security_verdict_discipline"
    assert fragment["source"] == {"repo": "y637F9QQ2x/security-verdict-discipline", "ref": "1.0.1"}
    assert "Released on GitHub at the 1.0.0 tag" in fragment["note"] and "BN_EXTENSIONS_PATH" in fragment["note"]
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in svd.TOOLS}


def test_missing_plugin_still_lists_the_tools():
    registry = Registry(svd.TOOLS, Config(include_timing=False))
    for name in ("classify", "classify_predicates", "list_families"):
        assert registry.get(f"security-verdict-discipline.{name}") is not None
    assert code_of(registry.dispatch("security-verdict-discipline.classify", {"analysis": {}})) \
        == "plugin_unavailable"
    assert code_of(registry.dispatch("security-verdict-discipline.list_families", {})) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# security-verdict-discipline.classify (real core)
# ---------------------------------------------------------------------------

def test_classify_flags_the_two_high_findings(reg):
    result = classify(reg)
    data = ok(result)
    assert data["clean"] is False
    assert data["counts"] == {"predicate": 2, "sink": 1, "dominance": 1, "deny_reach": 2}
    categories = {row["category"] for row in data["rows"]["items"]}
    assert "return-discarded" in categories and "sink-reached-on-deny-path" in categories
    assert data["by_category"]["return-discarded"] == 1
    assert data["by_category"]["sink-reached-on-deny-path"] == 1
    assert data["by_severity"]["high"] == 2
    discarded = next(row for row in data["rows"]["items"] if row["category"] == "return-discarded")
    assert discarded["severity"] == "high" and discarded["predicate"] == "0x1000" and discarded["sink"] is None
    assert discarded["family"] == "access-check"
    on_deny = next(row for row in data["rows"]["items"] if row["category"] == "sink-reached-on-deny-path")
    assert on_deny["predicate"] == "0x2000" and on_deny["sink"] == "0x2100"
    assert data["rows"]["total"] == len(data["rows"]["items"]) == 2
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False


def test_classify_orders_findings_high_severity_first(reg):
    data = ok(classify(reg, analysis={
        "sites": [
            {"kind": "predicate", "addr": 0x1000, "return_used": False, "return_branched": False},
            {"kind": "predicate", "addr": 0x3000, "return_used": True, "return_branched": False},
        ],
    }))
    severities = [row["severity"] for row in data["rows"]["items"]]
    order = {"high": 0, "medium": 1, "low": 2}
    assert severities == sorted(severities, key=lambda s: order[s])
    assert data["by_severity"]["high"] == 1 and data["by_severity"]["medium"] == 1


def test_classify_empty_handler_is_clean(reg):
    data = ok(classify(reg, analysis={}))
    assert data["clean"] is True and data["rows"]["items"] == []
    assert data["counts"] == {"predicate": 0, "sink": 0, "dominance": 0, "deny_reach": 0}
    assert all(value == 0 for value in data["by_category"].values())
    assert all(value == 0 for value in data["by_severity"].values())
    assert data["truncated"] == []


def test_classify_pages_the_findings(reg):
    result = classify(reg, limit=1)
    page = ok(result)["rows"]
    assert page["returned"] == 1 and page["total"] == 2 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# security-verdict-discipline.classify_predicates (real core)
# ---------------------------------------------------------------------------

def predicates(reg, **arguments):
    return reg.dispatch("security-verdict-discipline.classify_predicates", arguments)


def test_classify_predicates_labels_each_name(reg):
    data = ok(predicates(reg, names=[
        "advapi32.dll!SeAccessCheck", "EqualSid", "RpcImpersonateClient", "NotASecurityCall",
    ]))
    items = {item["input"]: item for item in data["classified"]["items"]}
    assert items["advapi32.dll!SeAccessCheck"]["classification"] == "predicate"
    assert items["advapi32.dll!SeAccessCheck"]["family"] == "access-check"
    assert items["advapi32.dll!SeAccessCheck"]["bare"] == "seaccesscheck"
    assert items["EqualSid"]["classification"] == "predicate" and items["EqualSid"]["family"] == "identity-compare"
    assert items["RpcImpersonateClient"]["classification"] == "impersonation"
    assert items["RpcImpersonateClient"]["family"] is None
    assert items["NotASecurityCall"]["classification"] == "other"
    assert data["predicate_count"] == 2 and data["impersonation_count"] == 1 and data["other_count"] == 1


def test_classify_predicates_pages(reg):
    result = predicates(reg, names=["SeAccessCheck", "SePrivilegeCheck", "WinVerifyTrust"], limit=1)
    page = ok(result)["classified"]
    assert page["returned"] == 1 and page["total"] == 3 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# security-verdict-discipline.list_families (real core)
# ---------------------------------------------------------------------------

def families(reg, **arguments):
    return reg.dispatch("security-verdict-discipline.list_families", arguments)


def test_list_families_lists_all(reg):
    data = ok(families(reg))
    assert data["family"] == "all"
    names = {entry["family"] for entry in data["families"]}
    assert names == {"access-check", "privilege-check", "signature-verify", "identity-compare",
                     "token-query", "status-query"}
    access = next(entry for entry in data["families"] if entry["family"] == "access-check")
    assert "seaccesscheck" in access["names"] and access["count"] == len(access["names"])
    assert access["names"] == sorted(access["names"])
    assert "rpcimpersonateclient" in data["impersonation_names"]
    assert data["impersonation_names"] == sorted(data["impersonation_names"])


def test_list_families_filters_one(reg):
    data = ok(families(reg, family="signature-verify"))
    assert data["family"] == "signature-verify"
    assert [entry["family"] for entry in data["families"]] == ["signature-verify"]
    assert "winverifytrust" in data["families"][0]["names"]


# ---------------------------------------------------------------------------
# input validation
# ---------------------------------------------------------------------------

def test_classify_rejects_undeclared_analysis_fields(reg):
    result = classify(reg, analysis={"bogus": 1})
    assert code_of(result) == "invalid_input" and "$.analysis" in result["error"]["message"]


def test_classify_rejects_an_oversized_site_list():
    registry = Registry(svd.TOOLS, Config(include_timing=False))
    result = registry.dispatch(
        "security-verdict-discipline.classify",
        {"analysis": {"sites": [{"kind": "sink", "addr": 0}] * (svd.MAX_SITES + 1)}},
    )
    assert code_of(result) == "invalid_input"


# ---------------------------------------------------------------------------
# error and truncation branches (stand-in core)
# ---------------------------------------------------------------------------

def test_core_parse_error_becomes_invalid_input(monkeypatch):
    registry = standin(monkeypatch, raises=FakeParseError("sites[0]: family must be one of ..."))
    result = registry.dispatch(
        "security-verdict-discipline.classify",
        {"analysis": {"sites": [{"kind": "predicate", "addr": 0}]}},
    )
    assert code_of(result) == "invalid_input"
    assert "the supplied handler data is malformed" in result["error"]["message"]
    assert "family must be one of" in result["error"]["message"]


def test_core_truncation_and_null_fields_are_surfaced(monkeypatch):
    summary = {
        "clean": False,
        "counts": {"predicate": 1, "sink": 5000, "dominance": 0, "deny_reach": 0},
        "by_category": {verdict: 0 for verdict in svd.VERDICTS},
        "by_severity": {severity: 0 for severity in svd.SEVERITIES},
        # a row whose family is "" and whose addresses are None exercises the null-output branches.
        "rows": [{"category": "return-discarded", "severity": "high", "message": "x",
                  "family": "", "predicate": None, "sink": None}],
        "truncated": ["sites (at least 5000, analyzed 4096)"],
    }
    registry = standin(monkeypatch, summary=summary)
    result = registry.dispatch("security-verdict-discipline.classify", {"analysis": {}})
    data = ok(result)
    assert data["truncated"] == ["sites (at least 5000, analyzed 4096)"]
    assert result["meta"]["truncated"] is True
    assert any("at least 5000" in item for item in result["warnings"])
    row = data["rows"]["items"][0]
    assert row["family"] is None and row["predicate"] is None and row["sink"] is None


def test_classify_deadline_becomes_a_timeout(reg):
    result = reg.dispatch("security-verdict-discipline.classify", {"analysis": MIXED},
                          deadline=time.monotonic() - 1)
    assert code_of(result) == "timeout"
