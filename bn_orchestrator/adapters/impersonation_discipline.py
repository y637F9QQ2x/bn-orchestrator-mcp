"""Adapter for the impersonation-discipline plugin (Impersonation Discipline Verdict): a bn_analysis tool.

The plugin consumes the facts a caller read from Binary Ninja for one privileged
handler -- every impersonate, revert and sink site with its return-value
classification, impersonation-level guard and calling mechanism, plus the
dominance relation between those addresses and the token-liveness facts around the
sinks -- and emits a per-region impersonation-discipline verdict drawn from a fixed
taxonomy (ignored-return, wrong-level, revert-too-early, revert-too-late). The
composition over the dominance and liveness relations is the research artifact; the
core parses no bytes and reads no file.

The core cannot build any of those facts from a file: the sites come from the
RpcImpersonateClient / CoImpersonateClient / RpcRevertToSelf call sites and the
security-sensitive sinks, the dominance relation from Binary Ninja control flow,
and the liveness facts from the token variable's def-use chains. So this is a
``bn_analysis`` tool: the caller supplies the structured facts and the core composes
the verdict, never from the bytes. Addresses are accepted as an integer or a
decimal/``0x`` hex string (a kernel address exceeds the JSON-safe integer range) and
are returned as ``0x`` hex strings.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..errors import InputError
from .base import (
    BN_ANALYSIS,
    CallContext,
    ToolResult,
    address_schema,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "impersonation-discipline"
PACKAGE = "impersonation_discipline"

#: Bounds sized for what a model relays in one call (well below the core's own caps of 65536 sites,
#: 1048576 dominance edges and 65536 liveness facts); the core still re-caps and records "at least N".
MAX_SITES = 4096
MAX_DOMINANCE = 16384
MAX_LIVENESS = 4096
MAX_LABEL = 256  # impersonation_discipline.core.model.MAX_LABEL

#: The core's fixed vocabularies (impersonation_discipline.core.model), repeated here for the schemas.
SITE_KINDS = ["impersonate", "revert", "sink"]
RETURN_CHECKS = ["checked", "ignored", "unknown"]
MECHANISMS = ["rpc", "com"]
VERDICTS = ["ignored-return", "wrong-level", "revert-too-early", "revert-too-late"]
SEVERITIES = ["high", "medium", "low"]

_HEXADDR_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}

SITE_ITEM = object_schema(
    {
        "kind": {"enum": SITE_KINDS,
                 "description": "impersonate (RpcImpersonateClient / RpcImpersonateClient2 / "
                 "CoImpersonateClient / IServerSecurity::ImpersonateClient), revert (RpcRevertToSelf[Ex] / "
                 "CoRevertToSelf), or sink (the security-sensitive operation the impersonation scopes: a "
                 "create/open/write)."},
        "addr": address_schema("Address of this site (bn_functions / decompile_function); used as the node "
                               "identity in the dominance and liveness relations."),
        "return_check": {"enum": RETURN_CHECKS,
                         "description": "How an impersonate call's return value is handled: checked (tested "
                         "before the sensitive work), ignored (discarded, so the failure path reaches the "
                         "sink) or unknown. Optional, default unknown; meaningful only on an impersonate site."},
        "level_checked": {"type": "boolean",
                          "description": "True when an impersonation-level guard was found for this impersonate "
                          "site (QuerySecurityContextToken, GetTokenInformation(TokenImpersonationLevel) or the "
                          "RPC level argument). Optional, default false."},
        "mechanism": {"enum": MECHANISMS,
                      "description": "rpc (the handler must revert explicitly) or com (CoImpersonateClient "
                      "reverts automatically at the end of the call, so a missing revert is not a defect). "
                      "Optional, default rpc; prefer this over com."},
        "com": {"type": "boolean",
                "description": "Legacy spelling of mechanism: true means com, false/absent means rpc. Optional; "
                "mechanism wins when both are given."},
        "error_path_proceeds": {"type": "boolean",
                                "description": "True when the sink is still reached on the impersonation-failure "
                                "path. Optional; when omitted it defaults to whether return_check is ignored."},
        "label": {"type": "string", "maxLength": MAX_LABEL,
                  "description": "Optional human-readable callee name (for the report only)."},
    },
    ["kind", "addr"],
)

DOMINANCE_ITEM = {
    "type": "array", "minItems": 2, "maxItems": 2,
    "items": address_schema("One address of a [dominator, dominated] pair."),
    "description": "A [dominator, dominated] address pair: every path reaching the second address passes "
    "through the first (bn_dominators).",
}

LIVENESS_ITEM = object_schema(
    {
        "addr": address_schema("Address a token-liveness fact is stated at."),
        "live": {"type": "boolean",
                 "description": "True when the impersonation token is live (impersonation active) at addr "
                 "(bn_var_liveness on the token variable)."},
    },
    ["addr", "live"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "sites": {"type": "array", "maxItems": MAX_SITES, "items": SITE_ITEM,
                  "description": "Every impersonate, revert and sink site in the handler, each {kind, addr, "
                  "...}, from the RpcImpersonateClient / RevertToSelf calls and the sensitive sinks. Optional; "
                  "an empty handler yields a clean verdict."},
        "dominance": {"type": "array", "maxItems": MAX_DOMINANCE, "items": DOMINANCE_ITEM,
                      "description": "The dominance relation over the site addresses as [dominator, dominated] "
                      "pairs (bn_dominators). Optional."},
        "token_liveness": {"type": "array", "maxItems": MAX_LIVENESS, "items": LIVENESS_ITEM,
                           "description": "Token-liveness facts {addr, live} around the sinks "
                           "(bn_var_liveness). Optional."},
    },
    [],
    description="One privileged handler's impersonate/revert/sink sites, the dominance relation between them "
    "and the token-liveness facts, read from Binary Ninja.",
)

_ROW_OUT = {
    "type": "object",
    "required": ["category", "severity", "message", "impersonate", "revert", "sink", "point"],
    "properties": {
        "category": {"enum": VERDICTS,
                     "description": "The verdict, from the fixed taxonomy: ignored-return (an impersonate call's "
                     "return value is discarded, so the failure path reaches the sink), wrong-level (the sink runs "
                     "under impersonation whose level was never checked), revert-too-early (a revert dominates the "
                     "sink, which then runs with the server token) or revert-too-late (the token is still live with "
                     "no revert dominating it, so the handler may leave scope impersonated)."},
        "severity": {"enum": SEVERITIES, "description": "Severity of the finding (high, medium or low)."},
        "message": {"type": "string",
                    "description": "One-line explanation of the finding, naming the sites it joins."},
        "impersonate": dict(_HEXADDR_OR_NULL,
                            description="Address of the impersonate site the finding joins, or null."),
        "revert": dict(_HEXADDR_OR_NULL, description="Address of the revert site the finding joins, or null."),
        "sink": dict(_HEXADDR_OR_NULL, description="Address of the sink site the finding joins, or null."),
        "point": dict(_HEXADDR_OR_NULL,
                      description="The control-flow address the verdict is anchored at: for a revert-too-late "
                      "finding, the liveness address where the impersonation token is still live and no revert "
                      "dominates it; null for the other verdicts."),
    },
}

_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": _ROW_OUT}, "total": {"type": "integer", "minimum": 0}},
}

DATA_SCHEMA = {
    "type": "object",
    "required": ["clean", "counts", "by_category", "by_severity", "rows", "truncated"],
    "properties": {
        "clean": {"type": "boolean"},
        "counts": {"type": "object", "required": ["impersonate", "revert", "sink", "dominance", "liveness"],
                   "properties": {key: {"type": "integer", "minimum": 0}
                                  for key in ("impersonate", "revert", "sink", "dominance", "liveness")}},
        "by_category": {"type": "object", "required": VERDICTS,
                        "properties": {verdict: {"type": "integer", "minimum": 0} for verdict in VERDICTS}},
        "by_severity": {"type": "object", "required": SEVERITIES,
                        "properties": {severity: {"type": "integer", "minimum": 0} for severity in SEVERITIES}},
        "rows": _PAGE,
        "truncated": {"type": "array", "items": {"type": "string"}},
    },
}


def _addr_out(value: Optional[int]) -> Optional[str]:
    """An address as a 0x hex string, or null when the finding does not name that site."""
    return None if value is None else hex_address(value)


def _normalize(analysis: Dict[str, Any]) -> Dict[str, Any]:
    """Convert every address in the supplied analysis to an integer for the core.

    Addresses arrive as an integer or a decimal/0x hex string (:func:`address_schema`); the core works in
    integers. Every other field is passed through untouched so the core re-validates it and raises its own
    ParseError on anything malformed.
    """
    handler: Dict[str, Any] = {}
    if "sites" in analysis:
        sites: List[Dict[str, Any]] = []
        for index, site in enumerate(analysis["sites"]):
            if not isinstance(site, dict):  # pragma: no cover - schema guarantees objects
                raise InputError(f"analysis.sites[{index}] must be an object")
            converted = dict(site)
            converted["addr"] = parse_address(site.get("addr"), f"sites[{index}].addr")
            sites.append(converted)
        handler["sites"] = sites
    if "dominance" in analysis:
        pairs: List[List[int]] = []
        for index, pair in enumerate(analysis["dominance"]):
            pairs.append([parse_address(entry, f"dominance[{index}]") for entry in pair])
        handler["dominance"] = pairs
    if "token_liveness" in analysis:
        facts: List[Dict[str, Any]] = []
        for index, fact in enumerate(analysis["token_liveness"]):
            if not isinstance(fact, dict):  # pragma: no cover - schema guarantees objects
                raise InputError(f"analysis.token_liveness[{index}] must be an object")
            converted = dict(fact)
            converted["addr"] = parse_address(fact.get("addr"), f"token_liveness[{index}].addr")
            facts.append(converted)
        handler["token_liveness"] = facts
    return handler


def _classify(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    verdict = ctx.import_core(PLUGIN_ID, PACKAGE, "verdict")  # .analyze(raw) -> Report
    report_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "report")  # .to_summary(report) -> dict
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    ctx.check()
    handler = _normalize(args["analysis"])
    try:
        report = verdict.analyze(handler)
    except errors.ParseError as exc:  # the caller supplied inconsistent facts; never analysis_failed
        raise InputError(f"the supplied handler data is malformed: {exc}") from None
    ctx.check()
    summary = report_mod.to_summary(report)
    for note in summary["truncated"]:
        ctx.warn(note)
    if summary["truncated"]:
        ctx.mark_truncated("an input list hit the core's cap; " + "; ".join(summary["truncated"]))
    rows: List[Dict[str, Any]] = [
        {
            "category": row["category"],
            "severity": row["severity"],
            "message": row["message"],
            "impersonate": _addr_out(row["impersonate"]),
            "revert": _addr_out(row["revert"]),
            "sink": _addr_out(row["sink"]),
            "point": _addr_out(row["point"]),
        }
        for row in summary["rows"]  # already ordered high severity first by the core
    ]
    data = {
        "clean": summary["clean"],
        "counts": {key: int(summary["counts"][key])
                   for key in ("impersonate", "revert", "sink", "dominance", "liveness")},
        "by_category": {verdict_name: int(summary["by_category"][verdict_name]) for verdict_name in VERDICTS},
        "by_severity": {severity: int(summary["by_severity"][severity]) for severity in SEVERITIES},
        "rows": ctx.page(rows, args["offset"], args["limit"]),
        "truncated": list(summary["truncated"]),
    }
    return ToolResult(data)


TOOLS = [
    define_tool(
        name="impersonation-discipline.classify",
        title="Classify a Windows handler's impersonation discipline",
        description=(
            "Compose the facts a caller read from Binary Ninja for one privileged handler -- every "
            "impersonate, revert and sink site with its return-value classification, impersonation-level "
            "guard and calling mechanism, plus the dominance relation between those addresses and the "
            "token-liveness facts -- into a per-region impersonation-discipline verdict. Returns findings "
            "drawn from a fixed taxonomy (ignored-return, wrong-level, revert-too-early, revert-too-late), "
            "each with a severity, a one-line message and the site addresses it joins, plus the site counts "
            "and per-category and per-severity totals. Detection only: it names weak impersonation handling, "
            "it does not exploit it."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "decompile_function", "bn_xrefs", "bn_dominators", "bn_var_liveness",
                    "bn_guards"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first finding to return (findings are ordered by "
                                        "severity, high first)."),
                "limit": limit_schema(50, 1000, "Most findings to return (default 50)."),
            },
            ["analysis"],
        ),
        impl=_classify,
        data_schema=DATA_SCHEMA,
    )
]
