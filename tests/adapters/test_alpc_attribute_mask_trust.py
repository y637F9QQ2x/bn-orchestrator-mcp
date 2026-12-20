"""alpc-attribute-mask-trust adapter tests (need an alpc-attribute-mask-trust checkout: see PLUGIN_ROOTS).

Every input is synthetic and built in the test: small ALPC handlers whose attribute-consume sites, mask
guards and create-port allowed mask drive the attribute-mask-trust verdict. The registry is built from this
adapter's own tools (not ``Registry.discover``), so these tests do not depend on which other adapters exist.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import alpc_attribute_mask_trust as amt
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS


# ---------------------------------------------------------------------------
# synthetic handlers
# ---------------------------------------------------------------------------

#: A token attribute trusted as caller identity with no dominating mask test and no NULL guard: the
#: trusted-without-mask-gate finding, so the handler verdict is attribute-mask-untrusted.
UNGATED: Dict[str, Any] = {
    "handler": "AlpcDispatch",
    "handler_addr": 0x401000,
    "attribute_sites": [
        {"flag": "token", "addr": 0x401050, "trusted": True, "consumed_as": "identity"},
    ],
}


# ---------------------------------------------------------------------------
# stand-in core (for branches schema-valid input cannot reach through the real core)
# ---------------------------------------------------------------------------

class FakeParseError(Exception):
    """Stands in for the core's ParseError on the branches schema-valid input cannot reach."""


class FakeCancelled(Exception):
    """Stands in for the core's AnalysisCancelled."""


class _Flag:
    def __init__(self):
        self.kind = "token"
        self.label = "ALPC_MESSAGE_TOKEN_ATTRIBUTE"
        self.category = "identity"
        self.severity = 5
        self.bit = 0x08000000
        self.detail = "a token attribute names the caller identity"

    @property
    def is_trusted_consumer(self):
        return True


class _Site:
    def __init__(self):
        self.flag = _Flag()
        self.addr = 0x1000
        self.own_mask_tested = None
        self.honors_null = False
        self.trusted = True
        self.consumed_as = "identity"
        self.via_api = "AlpcGetMessageAttribute"


class _SiteResult:
    def __init__(self):
        self.site = _Site()
        self.verdict = "trusted-without-mask-gate"
        self.gated = False
        self.guard_gated = False
        self.in_allowed = True


class _Inventory:
    def __init__(self, truncated):
        self.total_sites = 1
        self.truncated = truncated
        self.trusted_sites = (_Site(),)


class _Audit:
    def __init__(self, *, inv_truncated=False, guards_truncated=False):
        rows = (_SiteResult(),)
        self.handler = "h"
        self.handler_addr = None
        self.verdict = "attribute-mask-untrusted"
        self.findings = rows
        self.site_results = rows
        self.inventory = _Inventory(inv_truncated)
        self.allowed_flags = frozenset()
        self.allowed_mask_known = False
        self.guards_truncated = guards_truncated
        self.confidence = "high"
        self.cwe = ("CWE-807",)
        self.warnings = ("a core warning",)
        self.flagged = True
        self.indeterminate = False


class StandInCore:
    """Replaces the plugin core so the adapter's error, cancellation and truncation branches run.

    The adapter imports ``maskcheck`` (``audit``, ``AnalysisCancelled``, ``ParseError``) and ``report``
    (``audit_summary``, ``site_summary``); returning this one object for every submodule satisfies both.
    """

    def __init__(self, *, result=None, raises=None, busy_cancel=False):
        self.AnalysisCancelled = FakeCancelled
        self.ParseError = FakeParseError
        self._result = result
        self._raises = raises
        self._busy_cancel = busy_cancel

    def audit(self, data, should_cancel=None):
        if self._busy_cancel:
            while not should_cancel():
                time.sleep(0.01)
            raise FakeCancelled("stopped")
        if self._raises is not None:
            raise self._raises
        return self._result

    def audit_summary(self, verdict):
        return "summary text"

    def site_summary(self, verdict):
        return "site summary text"


# ---------------------------------------------------------------------------
# registries
# ---------------------------------------------------------------------------

@pytest.fixture
def reg():
    """A registry of this adapter's tools whose plugin roots hold the checkout (skips without it; fails on CI)."""
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir(amt.PLUGIN_ID) is None:
        message = "plugin checkout not found: alpc-attribute-mask-trust (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    plugins.configure(PLUGIN_ROOTS)
    return Registry(amt.TOOLS, Config(extension_paths=PLUGIN_ROOTS, include_timing=False))


def standin(monkeypatch, **kwargs) -> Registry:
    """A registry whose core import returns a StandInCore, so no real checkout is needed."""
    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": StandInCore(**kwargs))
    return Registry(amt.TOOLS, Config(include_timing=False))


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


def audit(reg, **arguments):
    arguments.setdefault("analysis", UNGATED)
    return reg.dispatch("alpc-attribute-mask-trust.audit", arguments)


# ---------------------------------------------------------------------------
# tool specification and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    assert [spec.name for spec in amt.TOOLS] == [
        "alpc-attribute-mask-trust.audit",
        "alpc-attribute-mask-trust.classify_flags",
        "alpc-attribute-mask-trust.list_flags",
    ]
    for spec in amt.TOOLS:
        assert len(spec.name) <= 63
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object" and spec.data_schema["required"]
        assert spec.input_schema["additionalProperties"] is False
    bn = amt.TOOLS[0]
    assert bn.requirement == "bn_analysis" and bn.bn_sources
    analysis = bn.input_schema["properties"]["analysis"]
    assert analysis["additionalProperties"] is False and analysis["properties"]
    for field in analysis["properties"].values():
        assert field["description"]
    for none_tool in amt.TOOLS[1:]:
        assert none_tool.requirement == "none" and none_tool.bn_sources == ()


def test_manifest_fragment_matches_the_tools():
    path = os.path.join(os.path.dirname(amt.__file__), "..", "manifest", "alpc-attribute-mask-trust.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == "alpc-attribute-mask-trust"
    assert fragment["package"] == "alpc_attribute_mask_trust"
    assert fragment["source"] == {"repo": "y637F9QQ2x/alpc-attribute-mask-trust", "ref": "1.0.0"}
    assert "Released on GitHub at the 1.0.0 tag" in fragment["note"] and "BN_EXTENSIONS_PATH" in fragment["note"]
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in amt.TOOLS}


def test_missing_plugin_still_lists_the_tools():
    registry = Registry(amt.TOOLS, Config(include_timing=False))
    for name in ("audit", "classify_flags", "list_flags"):
        assert registry.get(f"alpc-attribute-mask-trust.{name}") is not None
    assert code_of(registry.dispatch("alpc-attribute-mask-trust.audit", {"analysis": UNGATED})) \
        == "plugin_unavailable"
    assert code_of(registry.dispatch("alpc-attribute-mask-trust.classify_flags", {"flags": ["token"]})) \
        == "plugin_unavailable"
    assert code_of(registry.dispatch("alpc-attribute-mask-trust.list_flags", {})) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# alpc-attribute-mask-trust.audit (real core)
# ---------------------------------------------------------------------------

def test_audit_flags_the_ungated_token(reg):
    data = ok(audit(reg))
    assert data["verdict"] == "attribute-mask-untrusted"
    assert data["flagged"] is True and data["indeterminate"] is False
    assert data["handler"] == "AlpcDispatch" and data["handler_addr"] == "0x401000"
    assert data["cwe"] and data["finding_count"] == 1
    assert data["attribute_site_count"] == 1 and data["trusted_consumer_count"] == 1
    assert data["allowed_mask_known"] is False and data["allowed_attribute_mask"] == []
    assert data["attribute_sites_truncated"] is False and data["mask_guards_truncated"] is False
    finding = data["untrusted_attribute_reads"]["items"][0]
    assert finding["flag"] == "token" and finding["flag_constant"] == "ALPC_MESSAGE_TOKEN_ATTRIBUTE"
    assert finding["category"] == "identity" and finding["severity"] == 5
    assert finding["addr"] == "0x401050" and finding["site_verdict"] == "trusted-without-mask-gate"
    assert finding["mask_tested"] is False and finding["honors_null"] is False
    assert finding["via_api"] == "AlpcGetMessageAttribute"
    assert data["site_verdict_counts"]["trusted-without-mask-gate"] == 1
    assert data["summary"]


def test_audit_meta_is_caller_supplied(reg):
    result = audit(reg)
    assert result["meta"]["analysis_source"] == "caller_supplied"
    assert result["meta"]["truncated"] is False and result["meta"]["bytes_read"] == 0


def test_audit_mask_gated_is_validated(reg):
    data = ok(audit(reg, analysis={
        "attribute_sites": [{"flag": "token", "addr": 0x1000, "trusted": True, "mask_tested": True}],
    }))
    assert data["verdict"] == "mask-validated" and data["flagged"] is False
    assert data["finding_count"] == 0 and data["untrusted_attribute_reads"]["items"] == []
    assert data["site_verdict_counts"]["mask-gated"] == 1


def test_audit_dominating_guard_validates(reg):
    data = ok(audit(reg, analysis={
        "attribute_sites": [{"flag": "token", "addr": 0x1000, "trusted": True}],
        "mask_guards": [{"flag": "token", "addr": 0x900, "dominates": True}],
    }))
    assert data["verdict"] == "mask-validated"
    assert data["site_verdict_counts"]["mask-gated"] == 1


def test_audit_null_return_is_guarded(reg):
    data = ok(audit(reg, analysis={
        "attribute_sites": [{"flag": "view", "addr": 0x1000, "trusted": True, "honors_null": True}],
    }))
    assert data["verdict"] == "mask-validated"
    assert data["site_verdict_counts"]["null-return-guarded"] == 1


def test_audit_consumed_outside_allowed_mask(reg):
    data = ok(audit(reg, analysis={
        "attribute_sites": [{"flag": "security", "addr": 0x1000, "trusted": True}],
        "create_port_allowed_mask": ["token"],
    }))
    assert data["verdict"] == "attribute-mask-untrusted"
    assert data["allowed_mask_known"] is True and data["allowed_attribute_mask"] == ["token"]
    finding = data["untrusted_attribute_reads"]["items"][0]
    assert finding["site_verdict"] == "consumed-outside-allowed-mask" and finding["in_allowed_mask"] is False


def test_audit_integer_allowed_mask(reg):
    # 0x08000000 is ALPC_MESSAGE_TOKEN_ATTRIBUTE; a consumed security attribute is outside it.
    data = ok(audit(reg, analysis={
        "attribute_sites": [{"flag": "security", "addr": 0x1000, "trusted": True}],
        "create_port_allowed_mask": 0x08000000,
    }))
    assert data["allowed_attribute_mask"] == ["token"] and data["verdict"] == "attribute-mask-untrusted"


def test_audit_no_trusted_consume(reg):
    data = ok(audit(reg, analysis={"attribute_sites": [{"flag": "context", "addr": 0x1000}]}))
    assert data["verdict"] == "no-trusted-attribute-consume" and data["flagged"] is False
    assert data["finding_count"] == 0
    assert data["site_verdict_counts"]["not-a-trust-consumer"] == 1


def test_audit_empty_handler_is_clean(reg):
    data = ok(audit(reg, analysis={}))
    assert data["verdict"] == "no-trusted-attribute-consume"
    assert data["attribute_site_count"] == 0 and data["handler"] == "handler"
    assert all(count == 0 for count in data["site_verdict_counts"].values())


def test_audit_pages_the_findings(reg):
    result = audit(reg, analysis={
        "attribute_sites": [
            {"flag": "token", "addr": 0x1000, "trusted": True},
            {"flag": "security", "addr": 0x2000, "trusted": True},
        ],
    }, limit=1)
    page = ok(result)["untrusted_attribute_reads"]
    assert page["returned"] == 1 and page["total"] == 2 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_audit_forwards_core_warnings(reg):
    result = audit(reg, analysis={
        "attribute_sites": [{"flag": "token", "addr": 0x1000, "trusted": True, "mask_tested": True}],
        "create_port_allowed_mask": ["token", "not_a_real_flag"],
    })
    assert ok(result)["verdict"] == "mask-validated"
    assert any("unknown flag" in w for w in result["warnings"])


# ---------------------------------------------------------------------------
# alpc-attribute-mask-trust.audit (input validation and stand-in branches)
# ---------------------------------------------------------------------------

def test_audit_rejects_undeclared_analysis_fields(reg):
    result = audit(reg, analysis={"bogus": 1})
    assert code_of(result) == "invalid_input" and "$.analysis" in result["error"]["message"]


def test_audit_rejects_oversized_site_list():
    registry = Registry(amt.TOOLS, Config(include_timing=False))
    result = registry.dispatch(
        "alpc-attribute-mask-trust.audit",
        {"analysis": {"attribute_sites": [{"flag": "token"}] * (amt.MAX_SITES + 1)}},
    )
    assert code_of(result) == "invalid_input"


def test_audit_core_parse_error_becomes_invalid_input(monkeypatch):
    registry = standin(monkeypatch, raises=FakeParseError("each mask guard must be an object (at index 0)"))
    result = registry.dispatch("alpc-attribute-mask-trust.audit", {"analysis": {}})
    assert code_of(result) == "invalid_input"
    assert "the supplied handler facts are malformed" in result["error"]["message"]
    assert "each mask guard must be an object" in result["error"]["message"]


def test_audit_truncation_is_surfaced(monkeypatch):
    registry = standin(monkeypatch, result=_Audit(inv_truncated=True, guards_truncated=True))
    result = registry.dispatch("alpc-attribute-mask-trust.audit", {"analysis": {}})
    data = ok(result)
    assert result["meta"]["truncated"] is True
    assert any("attribute-site list was truncated" in w for w in result["warnings"])
    assert any("mask-guard list was truncated" in w for w in result["warnings"])
    assert any("a core warning" == w for w in result["warnings"])
    assert data["site_verdict_counts"]["trusted-without-mask-gate"] == 1


def test_audit_core_cancellation_becomes_a_timeout(monkeypatch):
    registry = standin(monkeypatch, busy_cancel=True)
    result = registry.dispatch("alpc-attribute-mask-trust.audit", {"analysis": UNGATED},
                               deadline=time.monotonic() + 0.2)
    assert code_of(result) == "timeout"


def test_audit_deadline_becomes_a_timeout(reg):
    result = reg.dispatch("alpc-attribute-mask-trust.audit", {"analysis": UNGATED},
                          deadline=time.monotonic() - 1)
    assert code_of(result) == "timeout"


# ---------------------------------------------------------------------------
# alpc-attribute-mask-trust.classify_flags (none)
# ---------------------------------------------------------------------------

def test_classify_flags_labels_each_category(reg):
    result = reg.dispatch("alpc-attribute-mask-trust.classify_flags",
                          {"flags": ["token", "ALPC_MESSAGE_VIEW_ATTRIBUTE", "context", "not_a_flag"]})
    data = ok(result)
    assert data["identity_count"] == 1 and data["section_count"] == 1 and data["other_count"] == 2
    items = {item["input"]: item for item in data["classified"]["items"]}
    assert items["token"]["category"] == "identity" and items["token"]["is_trusted_consumer"] is True
    assert items["token"]["bit"] == "0x8000000" and items["token"]["severity"] == 5
    assert items["ALPC_MESSAGE_VIEW_ATTRIBUTE"]["flag"] == "view"
    assert items["ALPC_MESSAGE_VIEW_ATTRIBUTE"]["category"] == "trusted_section"
    assert items["context"]["category"] == "other" and items["context"]["is_trusted_consumer"] is False
    assert items["not_a_flag"]["category"] == "other" and items["not_a_flag"]["bit"] is None


def test_classify_flags_pages(reg):
    result = reg.dispatch("alpc-attribute-mask-trust.classify_flags",
                          {"flags": ["token", "security", "view"], "limit": 2})
    page = ok(result)["classified"]
    assert page["returned"] == 2 and page["total"] == 3 and page["next_offset"] == 2
    assert result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# alpc-attribute-mask-trust.list_flags (none)
# ---------------------------------------------------------------------------

def test_list_flags_all(reg):
    data = ok(reg.dispatch("alpc-attribute-mask-trust.list_flags", {}))
    assert data["category"] == "all" and data["count"] == len(data["flags"]) >= 7
    kinds = {row["flag"] for row in data["flags"]}
    assert {"token", "security", "view", "work_on_behalf", "context", "handle", "direct"} <= kinds
    token = next(row for row in data["flags"] if row["flag"] == "token")
    assert token["bit"] == "0x8000000" and token["is_trusted_consumer"] is True


def test_list_flags_identity_only(reg):
    data = ok(reg.dispatch("alpc-attribute-mask-trust.list_flags", {"category": "identity"}))
    assert data["category"] == "identity"
    assert all(row["category"] == "identity" for row in data["flags"])
    assert {"token", "security", "work_on_behalf"} == {row["flag"] for row in data["flags"]}


def test_list_flags_trusted_section_only(reg):
    data = ok(reg.dispatch("alpc-attribute-mask-trust.list_flags", {"category": "trusted_section"}))
    assert data["category"] == "trusted_section"
    assert {row["flag"] for row in data["flags"]} == {"view"}
    assert all(row["category"] == "trusted_section" for row in data["flags"])
