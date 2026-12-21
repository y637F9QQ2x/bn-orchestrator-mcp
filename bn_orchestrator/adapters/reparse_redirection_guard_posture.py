"""Adapter for the reparse-redirection-guard-posture plugin (Reparse Redirection Posture): a bn_analysis tool.

The plugin composes the facts a caller read from Binary Ninja for one binary -- every file-open call site
with the caller-influence of its opened name, its per-open reparse-follow opt-out, the impersonation state
in force at it, plus the binary-wide Redirection Guard (ProcessRedirectionTrustPolicy) opt-in -- into a
per-open reparse-follow posture drawn from a fixed taxonomy (confused-deputy, scoped-follow, guarded-follow,
undetermined). The composition over those four facts is the research artifact; the core parses no bytes and
reads no file.

The core cannot build any of those facts from a file: the open sites come from the CreateFile* / NtCreateFile
/ NtOpenFile call sites, the name influence from a backward slice of the name argument, the reparse-follow
flag from the resolved flag argument, the impersonation state from the impersonate/revert calls threaded
along structured control flow, and the Redirection Guard opt-in from the SetProcessMitigationPolicy sites.
So this is a ``bn_analysis`` tool: the caller supplies the structured inventory and the core composes the
posture, never from the bytes. Addresses are accepted as an integer or a decimal/``0x`` hex string (an image
address can exceed the JSON-safe integer range) and are returned as ``0x`` hex strings.

One tool exposes the core:

* ``reparse-redirection-guard-posture.scan`` (bn_analysis): the per-open posture for a whole supplied
  inventory (``core.reparseflag.analyze`` rendered through ``core.report.to_summary``).
"""

from __future__ import annotations

from typing import Any, Dict, List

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

PLUGIN_ID = "reparse-redirection-guard-posture"
PACKAGE = "reparse_redirection_guard_posture"

#: Bounds sized for what a model relays in one call, well below the core's own caps
#: (reparse_redirection_guard_posture.core.model.MAX_SITES is 65536 for both opens and mitigation sites);
#: the core still re-caps and records "at least N" in its truncation notes.
MAX_OPENS = 4096
MAX_MITIGATION = 4096
#: reparse_redirection_guard_posture.core.model.MAX_LABEL / MAX_PATH / MAX_DEPTH, repeated for the schema.
MAX_LABEL = 256
MAX_PATH = 512
MAX_DEPTH = 1 << 20

#: The core's fixed vocabularies (reparse_redirection_guard_posture.core.model), repeated for the schemas.
OPEN_KINDS = ["win32", "nt"]
INFLUENCES = ["caller", "constant", "unknown"]
REPARSE_STATES = ["follow", "nofollow", "unknown"]
IMP_STATES = ["active", "none", "unknown"]
GUARD_STATES = ["enforce", "audit", "none"]
VERDICTS = ["confused-deputy", "scoped-follow", "guarded-follow", "undetermined"]
SEVERITIES = ["high", "medium", "low"]
COUNT_KEYS = ["opens", "win32", "nt", "caller_influenced", "follow", "mitigation"]

# ---------------------------------------------------------------------------
# input schema
# ---------------------------------------------------------------------------

OPEN_ITEM = object_schema(
    {
        "kind": {
            "enum": OPEN_KINDS,
            "description": "win32 (CreateFileW / CreateFileA / CreateFile2) or nt (NtCreateFile / NtOpenFile "
            "or the Zw* variants). From the open callee's name.",
        },
        "addr": address_schema("Address of this open call site (bn_functions / decompile_function)."),
        "name_influence": {
            "enum": INFLUENCES,
            "description": "How the opened name originates: caller (a backward slice of the name argument "
            "reaches a caller-reachable source, so it is attacker-controllable), constant (a fixed literal the "
            "caller cannot influence) or unknown. Optional, default unknown (the conservative reading).",
        },
        "reparse": {
            "enum": REPARSE_STATES,
            "description": "The per-open reparse-follow opt-out: nofollow when the resolved flag argument sets "
            "FILE_FLAG_OPEN_REPARSE_POINT / FILE_OPEN_REPARSE_POINT / OBJ_DONT_REPARSE, follow when it is "
            "resolved and the bit is clear, or unknown. Optional, default unknown.",
        },
        "impersonation": {
            "enum": IMP_STATES,
            "description": "The impersonation state in force at the open: active (an impersonate call reaches "
            "it with no intervening revert, so it is scoped to the client token), none (it runs in the process "
            "/ service context) or unknown. Optional, default unknown.",
        },
        "influence_depth": {
            "type": "integer",
            "minimum": 0,
            "maximum": MAX_DEPTH,
            "description": "Informational number of backward-slice steps from a caller source to the name "
            "(0 when not supplied). Optional; does not change the verdict.",
        },
        "path_hint": {
            "type": "string",
            "maxLength": MAX_PATH,
            "description": "Optional short rendering of the path literal or format string, for the report only.",
        },
        "label": {
            "type": "string",
            "maxLength": MAX_LABEL,
            "description": "Optional human-readable name of the open callee (for the report only).",
        },
    },
    ["kind", "addr"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "opens": {
            "type": "array",
            "maxItems": MAX_OPENS,
            "items": OPEN_ITEM,
            "description": "Every file-open call site in the binary, each {kind, addr, ...}, from the "
            "CreateFile* / NtCreateFile / NtOpenFile calls. From Binary Ninja: enumerate the functions "
            "(bn_functions), find the open calls in their High Level IL (get_il / decompile_function), and for "
            "each record its kind and address, the caller-influence of its name argument (bn_backward_slice), "
            "its resolved reparse flag and the impersonation state at it. Optional; an empty inventory yields a "
            "clean verdict.",
        },
        "redirection_trust": {
            "enum": GUARD_STATES,
            "description": "The binary-wide Redirection Guard posture: enforce (ProcessRedirectionTrustPolicy "
            "enables EnforceRedirectionTrust process-wide, blocking untrusted junctions), audit (logs only, does "
            "not block) or none. From the SetProcessMitigationPolicy opt-in sites. Optional, default none.",
        },
        "mitigation_sites": {
            "type": "array",
            "maxItems": MAX_MITIGATION,
            "items": address_schema("Address of a SetProcessMitigationPolicy(ProcessRedirectionTrustPolicy) "
                                    "opt-in call."),
            "description": "Addresses where the Redirection Guard opt-in was found, for the report. Optional.",
        },
    },
    [],
    description="One binary's file-open inventory, the per-open posture facts and the binary-wide Redirection "
    "Guard opt-in, read from Binary Ninja.",
)

# ---------------------------------------------------------------------------
# output schema
# ---------------------------------------------------------------------------

#: The meaning of each reparse-follow verdict (reparse_redirection_guard_posture.core.report._CATEGORY_TITLES).
_VERDICT_DESCRIPTION = (
    "The per-open reparse-follow posture: confused-deputy (a caller-influenced name is followed in process "
    "context with no enforced Redirection Guard, the classic redirection exposure); scoped-follow (the reparse "
    "is followed while the client token is impersonated, so it is scoped to the client); guarded-follow (the "
    "reparse is followed but Redirection Guard enforces trust process-wide); undetermined (a name or reparse "
    "axis was left unknown, so no posture is asserted)."
)

_ROW_OUT = {
    "type": "object",
    "required": ["category", "severity", "message", "open", "kind", "influence", "reparse", "impersonation"],
    "properties": {
        "category": {"enum": VERDICTS, "description": _VERDICT_DESCRIPTION},
        "severity": {"enum": SEVERITIES, "description": "Severity of the finding: high, medium or low."},
        "message": {"type": "string", "description": "One-line human-readable explanation of the verdict."},
        "open": {"type": "string", "pattern": "^0x[0-9a-f]+$",
                 "description": "Address of the file-open call site, as a 0x hex string."},
        "kind": {"enum": OPEN_KINDS,
                 "description": "Open family: win32 (CreateFile*) or nt (NtCreateFile / NtOpenFile)."},
        "influence": {"enum": INFLUENCES,
                      "description": "Origin of the opened name: caller (attacker-controllable), constant, or "
                      "unknown."},
        "reparse": {"enum": REPARSE_STATES,
                    "description": "Per-open reparse-follow opt-out: follow, nofollow, or unknown."},
        "impersonation": {"enum": IMP_STATES,
                          "description": "Impersonation state at the open: active (client token), none (process "
                          "context), or unknown."},
    },
}

_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {
        "items": {"type": "array", "items": _ROW_OUT, "description": "The findings on this page, high severity first."},
        "total": {"type": "integer", "minimum": 0, "description": "Total number of findings across all pages."},
        "offset": {"type": "integer", "minimum": 0, "description": "Index of the first finding on this page."},
        "limit": {"type": "integer", "minimum": 1, "description": "Page size that was applied."},
        "returned": {"type": "integer", "minimum": 0, "description": "Number of findings on this page."},
        "truncated": {"type": "boolean",
                      "description": "True when findings before offset, or after this page, were not returned."},
        "next_offset": {"type": ["integer", "null"], "minimum": 0,
                        "description": "Offset to request the next page, or null when this is the last page."},
    },
}

#: Per-key meaning of the open-site counters (reparse_redirection_guard_posture.core.report.to_summary).
_COUNT_DESCRIPTIONS = {
    "opens": "Total number of file-open call sites in the supplied inventory.",
    "win32": "Open sites that call a win32 CreateFile* function.",
    "nt": "Open sites that call NtCreateFile / NtOpenFile (or a Zw* variant).",
    "caller_influenced": "Open sites whose opened name is caller-influenced (attacker-controllable).",
    "follow": "Open sites that follow reparse points (reparse == follow).",
    "mitigation": "Number of SetProcessMitigationPolicy(ProcessRedirectionTrustPolicy) opt-in sites found.",
}

DATA_SCHEMA = {
    "type": "object",
    "required": ["clean", "counts", "redirection_trust", "by_category", "by_severity", "rows", "truncated"],
    "properties": {
        "clean": {"type": "boolean",
                  "description": "True when no open produced a finding (no reparse-follow exposure was detected)."},
        "counts": {
            "type": "object",
            "required": list(COUNT_KEYS),
            "properties": {key: {"type": "integer", "minimum": 0, "description": _COUNT_DESCRIPTIONS[key]}
                           for key in COUNT_KEYS},
            "description": "Open-site tallies across the whole inventory.",
        },
        "redirection_trust": {"enum": GUARD_STATES,
                              "description": "Binary-wide Redirection Guard posture: enforce (blocks untrusted "
                              "junctions process-wide), audit (logs only), or none."},
        "by_category": {
            "type": "object",
            "required": list(VERDICTS),
            "properties": {verdict: {"type": "integer", "minimum": 0} for verdict in VERDICTS},
            "description": "Number of findings per verdict, keyed by the verdict (see a row's 'category' for each "
            "verdict's meaning).",
        },
        "by_severity": {
            "type": "object",
            "required": list(SEVERITIES),
            "properties": {severity: {"type": "integer", "minimum": 0} for severity in SEVERITIES},
            "description": "Number of findings per severity, keyed by high/medium/low.",
        },
        "rows": dict(_PAGE, description="One finding per open site, paginated, high severity first."),
        "truncated": {"type": "array", "items": {"type": "string"},
                      "description": "Notes for any input list or work budget that hit a core cap; empty when "
                      "nothing was dropped."},
    },
}


# ---------------------------------------------------------------------------
# implementation
# ---------------------------------------------------------------------------


def _normalize(analysis: Dict[str, Any]) -> Dict[str, Any]:
    """Convert every supplied address to an integer for the core, passing other fields through.

    Addresses arrive as an integer or a decimal/0x hex string (:func:`address_schema`); the core works in
    integers and re-validates every other field, raising its own ParseError on anything malformed. The
    schema already forbids undeclared fields, so only the addresses need converting here.
    """
    raw: Dict[str, Any] = {}
    if "opens" in analysis:
        opens: List[Dict[str, Any]] = []
        for index, site in enumerate(analysis["opens"]):
            if not isinstance(site, dict):  # pragma: no cover - schema guarantees objects
                raise InputError(f"analysis.opens[{index}] must be an object")
            converted = dict(site)
            converted["addr"] = parse_address(site.get("addr"), f"opens[{index}].addr")
            opens.append(converted)
        raw["opens"] = opens
    if "redirection_trust" in analysis:
        raw["redirection_trust"] = analysis["redirection_trust"]
    if "mitigation_sites" in analysis:
        raw["mitigation_sites"] = [
            parse_address(entry, f"mitigation_sites[{index}]")
            for index, entry in enumerate(analysis["mitigation_sites"])
        ]
    return raw


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    reparseflag = ctx.import_core(PLUGIN_ID, PACKAGE, "reparseflag")  # .analyze(raw) -> Report
    report_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "report")  # .to_summary(report) -> dict
    model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")  # .ParseError
    ctx.check()
    raw = _normalize(args["analysis"])
    try:
        report = reparseflag.analyze(raw)
    except model.ParseError as exc:  # the caller supplied inconsistent facts; never analysis_failed
        raise InputError(f"the supplied inventory facts are malformed: {exc}") from None
    ctx.check()
    summary = report_mod.to_summary(report)
    for note in summary["truncated"]:
        ctx.warn(note)
    if summary["truncated"]:
        ctx.mark_truncated("an input list or the work budget hit the core's cap; " + "; ".join(summary["truncated"]))
    rows: List[Dict[str, Any]] = [
        {
            "category": row["category"],
            "severity": row["severity"],
            "message": row["message"],
            "open": hex_address(row["open"]),
            "kind": row["kind"],
            "influence": row["influence"],
            "reparse": row["reparse"],
            "impersonation": row["impersonation"],
        }
        for row in summary["rows"]  # already ordered high severity first by the core
    ]
    counts = summary["counts"]
    data = {
        "clean": summary["clean"],
        "counts": {key: int(counts[key]) for key in COUNT_KEYS},
        "redirection_trust": summary["redirection_trust"],
        "by_category": {verdict: int(summary["by_category"][verdict]) for verdict in VERDICTS},
        "by_severity": {severity: int(summary["by_severity"][severity]) for severity in SEVERITIES},
        "rows": ctx.page(rows, args["offset"], args["limit"]),
        "truncated": list(summary["truncated"]),
    }
    return ToolResult(data)


TOOLS = [
    define_tool(
        name="reparse-redirection-guard-posture.scan",
        title="Assess a binary's reparse-follow and Redirection Guard posture",
        description=(
            "Compose the facts a caller read from Binary Ninja for one binary -- every file-open call site "
            "with the caller-influence of its opened name, its per-open reparse-follow opt-out and the "
            "impersonation state at it, plus the binary-wide Redirection Guard opt-in -- into a per-open "
            "reparse-follow posture. Returns findings drawn from a fixed taxonomy (confused-deputy, "
            "scoped-follow, guarded-follow, undetermined), each with a severity, a one-line message and the "
            "open's classified posture, plus the open-site counts, the Redirection Guard state and the "
            "per-category and per-severity totals. A confused-deputy verdict (caller-influenced name, follows "
            "reparse points, process context, no enforced guard) is the classic redirection exposure; a name "
            "or reparse axis left unknown downgrades to undetermined, so a high finding is never asserted on "
            "incomplete evidence. Detection only: it names weak posture, it does not exploit it. The verdict "
            "is relative to the supplied data: opens missing from the inventory can hide an exposure."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "get_il", "decompile_function", "bn_callees", "bn_backward_slice", "bn_cfg"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first finding to return (findings are ordered by "
                                        "severity, high first)."),
                "limit": limit_schema(50, 1000, "Most findings to return (default 50)."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=DATA_SCHEMA,
    )
]
