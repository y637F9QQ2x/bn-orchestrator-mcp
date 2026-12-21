"""Adapter for the security-verdict-discipline plugin (Security Verdict Discipline): bn_analysis and none tools.

The plugin core composes the facts a caller read from Binary Ninja for one handler -- every
security-predicate and sink call site, each predicate with its return-value SSA facts (used,
branched, known), the dominance relation between the sites and the deny-path reachable set of
each predicate -- into a per-handler security-verdict-discipline report drawn from a fixed
taxonomy: a predicate whose result is discarded (return-discarded), one whose result is stored
but never branched on (return-stored-but-never-branched) and a sink reached on a predicate's
deny path although the predicate guards it (sink-reached-on-deny-path). The composition over the
return-discipline, dominance and deny-path relations is the research artifact; the core parses no
bytes and reads no file.

The core cannot build any of those facts from a file: the sites come from the SeAccessCheck /
SePrivilegeCheck / WinVerifyTrust / EqualSid family call sites and the security-sensitive sinks,
the return-value facts from the predicate's High Level IL def-use chains, the dominance relation
from Binary Ninja control flow and the deny-path reach from the gating branch. So the verdict is a
``bn_analysis`` tool: the caller supplies the structured facts and the core composes the verdict,
never from the bytes.

Three tools expose the core:

* ``security-verdict-discipline.classify`` (bn_analysis): the per-handler verdict from the sites,
  the dominance relation and the deny-path facts (``core.failpath.analyze`` + ``core.report``).
* ``security-verdict-discipline.classify_predicates`` (none): classify supplied callee names into a
  security-predicate family, an impersonation/revert API (carved out) or neither
  (``core.predicates.classify_name`` / ``is_impersonation``).
* ``security-verdict-discipline.list_families`` (none): the recognized security-predicate family
  catalog and the carved-out impersonation API list (``core.predicates.FAMILY_NAMES``).

Addresses are accepted as an integer or a decimal/``0x`` hex string (a kernel address exceeds the
JSON-safe integer range) and are returned as ``0x`` hex strings.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..errors import InputError
from .base import (
    BN_ANALYSIS,
    NONE,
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

PLUGIN_ID = "security-verdict-discipline"
PACKAGE = "security_verdict_discipline"

#: Bounds sized for what a model relays in one call, each well below the core's own caps
#: (65536 sites, 1048576 dominance edges, 65536 deny facts, 65536 reach addresses per fact); the
#: core still re-caps and records "at least N" in Handler.truncated, never dropping silently.
MAX_SITES = 4096  # core MAX_SITES = 1 << 16
MAX_DOMINANCE = 16384  # core MAX_DOMINANCE = 1 << 20
MAX_DENY = 4096  # core MAX_DENY = 1 << 16
MAX_REACH = 4096  # core MAX_REACH = 1 << 16 (per deny fact)
MAX_LABEL = 256  # core model.MAX_LABEL
#: Most callee names classify_predicates labels in one call.
MAX_NAMES = 4096
#: Most family API names list_families reflects for one family, and impersonation names overall;
#: far above the fixed catalog (six families, about sixty names, sixteen impersonation APIs today).
MAX_FAMILY_NAMES = 1024
MAX_IMPERSONATION_NAMES = 256
#: Longest callee or source name accepted.
MAX_NAME_CHARS = 1024

#: The core's fixed vocabularies (security_verdict_discipline.core.model), repeated here for the schemas.
SITE_KINDS = ["predicate", "sink"]
FAMILIES = [
    "access-check",
    "privilege-check",
    "signature-verify",
    "identity-compare",
    "token-query",
    "status-query",
    "unknown",
]
#: The six named families (every family except the heuristic "unknown"); list_families filters on these.
NAMED_FAMILIES = FAMILIES[:-1]
VERDICTS = [
    "sink-reached-on-deny-path",
    "return-discarded",
    "return-stored-but-never-branched",
]
SEVERITIES = ["high", "medium", "low"]
#: How classify_predicates labels a callee name.
PREDICATE_CLASSES = ["predicate", "impersonation", "other"]

# --------------------------------------------------------------------------- classify (bn_analysis)

SITE_ITEM = object_schema(
    {
        "kind": {"enum": SITE_KINDS,
                 "description": "predicate (a call whose return value states a security verdict: an access "
                 "check, privilege check, signature verification, SID/token comparison or security query) or "
                 "sink (the security-sensitive operation the verdict is meant to guard)."},
        "addr": address_schema("Address of this site (bn_functions / decompile_function); the node identity in "
                               "the dominance and deny-path relations."),
        "family": {"enum": FAMILIES,
                   "description": "The predicate family (bn_xrefs / decompile_function callee name, mapped by "
                   "security-verdict-discipline.list_families). Optional, default unknown; ignored for a sink."},
        "return_used": {"type": "boolean",
                        "description": "True when the predicate's return value has any use (get_il / bn_ssa_uses "
                        "on the call result). Optional, default true; ignored for a sink."},
        "return_branched": {"type": "boolean",
                            "description": "True when a use of the return value reaches a branch condition, so the "
                            "verdict can change control flow (get_il / bn_ssa_uses). Optional, default true; "
                            "ignored for a sink. A branch implies a use."},
        "return_known": {"type": "boolean",
                         "description": "False when the return-value handling could not be determined, so no "
                         "verdict is drawn. Optional, default true; ignored for a sink."},
        "label": {"type": "string", "maxLength": MAX_LABEL,
                  "description": "Optional human-readable callee name (for the report only)."},
    },
    ["kind", "addr"],
)

DOMINANCE_ITEM = {
    "type": "array", "minItems": 2, "maxItems": 2,
    "items": address_schema("One address of a [dominator, dominated] pair."),
    "description": "A [dominator, dominated] address pair: every path reaching the second address passes "
    "through the first (bn_dominators over the site addresses).",
}

DENY_ITEM = object_schema(
    {
        "predicate": address_schema("Address of the predicate whose deny or error path this fact describes."),
        "reaches": {"type": "array", "maxItems": MAX_REACH,
                    "items": address_schema("One address reachable on the deny path."),
                    "description": "Addresses reachable on the branch where the predicate reported denial or "
                    "failure (bn_cfg / bn_dominators from the gating branch). A sink in this set still runs "
                    "although the check failed. Optional, default empty."},
    },
    ["predicate"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "sites": {"type": "array", "maxItems": MAX_SITES, "items": SITE_ITEM,
                  "description": "Every security-predicate and sink site in the handler, each {kind, addr, ...}, "
                  "from the predicate-family call sites and the security-sensitive sinks. Optional; an empty "
                  "handler yields a clean verdict."},
        "dominance": {"type": "array", "maxItems": MAX_DOMINANCE, "items": DOMINANCE_ITEM,
                      "description": "The dominance relation over the site addresses as [dominator, dominated] "
                      "pairs (bn_dominators). Optional."},
        "deny_reach": {"type": "array", "maxItems": MAX_DENY, "items": DENY_ITEM,
                       "description": "The deny-path reachable set of each predicate, one {predicate, reaches} "
                       "fact per predicate (bn_cfg from the gating branch). Optional."},
    },
    [],
    description="One handler's security-predicate and sink sites, the dominance relation between them and the "
    "deny-path reachable set of each predicate, read from Binary Ninja.",
)

_HEXADDR_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}

_ROW_OUT = {
    "type": "object",
    "required": ["category", "severity", "message", "family", "predicate", "sink"],
    "properties": {
        "category": {"enum": VERDICTS,
                     "description": "The verdict taxonomy: sink-reached-on-deny-path (a guarded sink runs on "
                     "the predicate's deny path), return-discarded (the predicate's result is never used), "
                     "return-stored-but-never-branched (the result is used but never reaches a branch)."},
        "severity": {"enum": SEVERITIES, "description": "Severity of the finding (high, medium or low)."},
        "message": {"type": "string", "description": "One-line explanation of the finding."},
        "family": {"anyOf": [{"enum": FAMILIES}, {"type": "null"}],
                   "description": "The predicate family of the finding, from the fixed FAMILIES taxonomy "
                   "(see security-verdict-discipline.list_families); null when no family applies."},
        "predicate": {**_HEXADDR_OR_NULL,
                      "description": "Address of the predicate the finding is about, as a 0x hex string, or "
                      "null when the finding names no predicate."},
        "sink": {**_HEXADDR_OR_NULL,
                 "description": "Address of the sink the finding is about, as a 0x hex string, or null when the "
                 "finding names no sink."},
    },
}

_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": _ROW_OUT}, "total": {"type": "integer", "minimum": 0}},
}

CLASSIFY_DATA_SCHEMA = {
    "type": "object",
    "required": ["clean", "counts", "by_category", "by_severity", "rows", "truncated"],
    "properties": {
        "clean": {"type": "boolean"},
        "counts": {"type": "object", "required": ["predicate", "sink", "dominance", "deny_reach"],
                   "properties": {key: {"type": "integer", "minimum": 0}
                                  for key in ("predicate", "sink", "dominance", "deny_reach")}},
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
    if "deny_reach" in analysis:
        facts: List[Dict[str, Any]] = []
        for index, fact in enumerate(analysis["deny_reach"]):
            if not isinstance(fact, dict):  # pragma: no cover - schema guarantees objects
                raise InputError(f"analysis.deny_reach[{index}] must be an object")
            converted = dict(fact)
            converted["predicate"] = parse_address(fact.get("predicate"), f"deny_reach[{index}].predicate")
            if "reaches" in fact:
                converted["reaches"] = [parse_address(a, f"deny_reach[{index}].reaches[{j}]")
                                        for j, a in enumerate(fact["reaches"])]
            facts.append(converted)
        handler["deny_reach"] = facts
    return handler


def _classify(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    failpath = ctx.import_core(PLUGIN_ID, PACKAGE, "failpath")  # .analyze(raw) -> Report
    report_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "report")  # .to_summary(report) -> dict
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    ctx.check()
    handler = _normalize(args["analysis"])
    try:
        report = failpath.analyze(handler)
    except errors.ParseError as exc:  # the caller supplied inconsistent facts; never analysis_failed
        raise InputError(f"the supplied handler data is malformed: {exc}") from None
    ctx.check()
    summary = report_mod.to_summary(report)
    for note in summary["truncated"]:
        ctx.warn(note)
    if summary["truncated"]:
        ctx.mark_truncated("an input list hit the core's cap or the work budget was reached; "
                           + "; ".join(summary["truncated"]))
    rows: List[Dict[str, Any]] = [
        {
            "category": row["category"],
            "severity": row["severity"],
            "message": row["message"],
            "family": row["family"] or None,
            "predicate": _addr_out(row["predicate"]),
            "sink": _addr_out(row["sink"]),
        }
        for row in summary["rows"]  # already ordered high severity first by the core
    ]
    data = {
        "clean": summary["clean"],
        "counts": {key: int(summary["counts"][key])
                   for key in ("predicate", "sink", "dominance", "deny_reach")},
        "by_category": {verdict_name: int(summary["by_category"][verdict_name]) for verdict_name in VERDICTS},
        "by_severity": {severity: int(summary["by_severity"][severity]) for severity in SEVERITIES},
        "rows": ctx.page(rows, args["offset"], args["limit"]),
        "truncated": list(summary["truncated"]),
    }
    return ToolResult(data)


# --------------------------------------------------------------------------- classify_predicates (none)

_CLASSIFIED_OUT = {
    "type": "object",
    "required": ["input", "bare", "classification", "family"],
    "properties": {
        "input": {"type": "string", "description": "The callee name exactly as supplied by the caller."},
        "bare": {"type": "string", "description": "The name reduced to its bare lowercased identifier "
                 "(module!, namespace:: and __imp_ decoration stripped)."},
        "classification": {"enum": PREDICATE_CLASSES,
                           "description": "How the name was classified: predicate (a tracked security "
                           "predicate), impersonation (an impersonation/revert API, carved out) or other."},
        "family": {"anyOf": [{"enum": NAMED_FAMILIES}, {"type": "null"}],
                   "description": "The security-predicate family (one of the six named families); non-null only "
                   "when classification is 'predicate'."},
    },
}

CLASSIFY_PREDICATES_DATA_SCHEMA = {
    "type": "object",
    "required": ["classified", "predicate_count", "impersonation_count", "other_count"],
    "properties": {
        "classified": {
            "type": "object",
            "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
            "properties": {"items": {"type": "array", "items": _CLASSIFIED_OUT},
                           "total": {"type": "integer", "minimum": 0}},
        },
        "predicate_count": {"type": "integer", "minimum": 0},
        "impersonation_count": {"type": "integer", "minimum": 0},
        "other_count": {"type": "integer", "minimum": 0},
    },
}


def _classify_predicates(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    predicates = ctx.import_core(PLUGIN_ID, PACKAGE, "predicates")
    classified: List[Dict[str, Any]] = []
    counts = {"predicate": 0, "impersonation": 0, "other": 0}
    for index, raw in enumerate(args["names"]):
        if index % 1024 == 0:
            ctx.check()
        bare = predicates.normalize(raw)
        family = predicates.classify_name(raw)
        if family is not None:
            classification = "predicate"
        elif predicates.is_impersonation(raw):
            classification = "impersonation"
        else:
            classification = "other"
        counts[classification] += 1
        classified.append({"input": raw, "bare": bare, "classification": classification, "family": family})
    return {
        "classified": ctx.page(classified, args["offset"], args["limit"]),
        "predicate_count": counts["predicate"],
        "impersonation_count": counts["impersonation"],
        "other_count": counts["other"],
    }


# --------------------------------------------------------------------------- list_families (none)

_FAMILY_OUT = {
    "type": "object",
    "required": ["family", "count", "names"],
    "properties": {
        "family": {"enum": NAMED_FAMILIES},
        "count": {"type": "integer", "minimum": 0},
        "names": {"type": "array", "maxItems": MAX_FAMILY_NAMES, "items": {"type": "string"}},
    },
}

LIST_FAMILIES_DATA_SCHEMA = {
    "type": "object",
    "required": ["family", "families", "impersonation_names"],
    "properties": {
        "family": {"enum": ["all"] + NAMED_FAMILIES},
        "families": {"type": "array", "maxItems": 16, "items": _FAMILY_OUT},
        "impersonation_names": {"type": "array", "maxItems": MAX_IMPERSONATION_NAMES, "items": {"type": "string"}},
    },
}


def _list_families(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    predicates = ctx.import_core(PLUGIN_ID, PACKAGE, "predicates")
    selected = args["family"]
    families: List[Dict[str, Any]] = []
    for family, names in predicates.FAMILY_NAMES:  # core order; names sorted for determinism
        if selected != "all" and family != selected:
            continue
        sorted_names = sorted(names)
        families.append({"family": family, "count": len(sorted_names), "names": sorted_names})
    return {
        "family": selected,
        "families": families,
        "impersonation_names": sorted(predicates.IMPERSONATION_NAMES),
    }


TOOLS = [
    define_tool(
        name="security-verdict-discipline.classify",
        title="Classify a Windows handler's security-verdict discipline",
        description=(
            "Compose the facts a caller read from Binary Ninja for one handler -- every security-predicate "
            "and sink call site with its return-value SSA facts (used, branched, known), the dominance "
            "relation between those addresses and the deny-path reachable set of each predicate -- into a "
            "per-handler security-verdict-discipline verdict. Returns findings drawn from a fixed taxonomy "
            "(return-discarded, return-stored-but-never-branched, sink-reached-on-deny-path), each with a "
            "severity, a one-line message and the predicate and sink addresses it joins, plus the site counts "
            "and per-category and per-severity totals. The verdict is relative to the supplied data: sites or "
            "edges missing from it can hide a finding. Detection only: it names weak verdict handling, it does "
            "not exploit it."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "decompile_function", "bn_xrefs", "bn_dominators", "get_il", "bn_ssa_uses",
                    "bn_cfg"],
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
        data_schema=CLASSIFY_DATA_SCHEMA,
    ),
    define_tool(
        name="security-verdict-discipline.classify_predicates",
        title="Classify callee names as security predicates or impersonation APIs",
        description=(
            "Classify supplied callee names into a security-predicate family (an access check, privilege "
            "check, signature verification, SID/token comparison, token query or security-status query), an "
            "impersonation or revert API (carved out, owned by the impersonation-discipline analysis) or "
            "neither. Decoration such as module!name, Ns::name and __imp_ is stripped before matching. Returns "
            "a page of classifications (the bare name, the class and the family) and the per-class counts. "
            "Sink names are not classified here (the live plugin holds that set); feed real sites to "
            "security-verdict-discipline.classify for a verdict."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "names": {
                    "type": "array",
                    "maxItems": MAX_NAMES,
                    "description": "The callee names to classify (for example SeAccessCheck, "
                    "advapi32!WinVerifyTrust, EqualSid, RpcImpersonateClient, a raw symbol name).",
                    "items": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS},
                },
                "offset": offset_schema("Index of the first classification to return."),
                "limit": limit_schema(100, 1000, "Most classifications to return (default 100)."),
            },
            ["names"],
        ),
        impl=_classify_predicates,
        data_schema=CLASSIFY_PREDICATES_DATA_SCHEMA,
    ),
    define_tool(
        name="security-verdict-discipline.list_families",
        title="List the recognized security-predicate families",
        description=(
            "List the security-predicate families the plugin recognizes -- the reference table behind the "
            "classification: each family and the curated API names in it (SeAccessCheck, SePrivilegeCheck, "
            "WinVerifyTrust, EqualSid, GetTokenInformation and the rest), plus the impersonation and revert "
            "APIs carved out of every family (owned by the impersonation-discipline analysis). Filter to one "
            "family or list all."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "family": {
                    "enum": ["all"] + NAMED_FAMILIES,
                    "default": "all",
                    "description": "Which family to list: all (default) or one named family.",
                },
            },
            [],
        ),
        impl=_list_families,
        data_schema=LIST_FAMILIES_DATA_SCHEMA,
    ),
]
