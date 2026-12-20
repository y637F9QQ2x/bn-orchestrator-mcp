"""Adapter for the registry-reglink-deputy plugin (Registry REG_LINK Confused-Deputy Sites): a bn_analysis tool.

The plugin composes four facts a caller reads from Binary Ninja, per registry key-open site, into one named
REG_LINK confused-deputy verdict: the open API and its family, the caller-influence of the opened subpath
operand (a backward slice), the open-link flag value (REG_OPTION_OPEN_LINK / OBJ_OPENLINK, SET vs OMITTED),
and the strongest forward-reach use on the resolved handle. A site that opens a caller-influenced key name
WITHOUT the open-link flag and then performs a privileged use on the resolved handle is the confused deputy:
the privileged open transparently follows an attacker-planted REG_LINK symbolic-link key (CWE-59, CWE-441).

The core parses no bytes and reads no registry; it only consumes the supplied facts, so the single tool is
bn_analysis. ``registry-reglink-deputy.scan`` sweeps every supplied key-open site and returns the per-site
verdicts, the strongest use each reaches, the verdict counts and the indices of the deputy candidates
(``core.report.analyze_sites``). Addresses are accepted as an integer or a decimal/``0x`` hex string (a
kernel address exceeds the JSON-safe integer range) and are returned as ``0x`` hex strings.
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
)

PLUGIN_ID = "registry-reglink-deputy"
PACKAGE = "registry_reglink_deputy"

#: More key-open sites than a model can relay in one call; the adapter bounds the core's own cap to this, so a
#: scan from this adapter never silently truncates on a schema-valid input (the schema already caps the list).
MAX_SITES = 4096
#: Most forward-reach uses accepted and reflected per site (below the core's default cap of 4096).
MAX_USES = 1024
#: Longest identifier (module, API, function, subpath, use name) accepted.
MAX_NAME = 1024
#: Most reasons reflected for one site (the core emits a handful; the cap is a safety net).
MAX_REASONS = 32

#: The core's fixed vocabularies (registry_reglink_deputy.core.model), repeated here so the schemas are built
#: without importing the core (an adapter must list its tools even when the plugin is missing).
VERDICTS = ["reglink-deputy", "likely-deputy", "flag-unresolved", "no-privileged-use", "link-aware",
            "not-influenced", "no-deputy"]
FAMILIES = ["reg", "nt", "unknown"]
INFLUENCES = ["caller", "derived", "constant", "unknown"]
OPEN_LINKS = ["set", "omitted", "unknown"]
USE_KINDS = ["write", "read", "other"]

# ---------------------------------------------------------------------------
# input schema
# ---------------------------------------------------------------------------

_USE_ITEM = object_schema(
    {
        "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME,
                 "description": "Name of the registry operation the resolved key handle reaches (for example "
                 "RegSetValueExW, RegQueryValueExW, NtSetValueKey). From bn_forward_reach / bn_sinks on the "
                 "open's returned handle."},
        "kind": {"type": "string", "maxLength": 32,
                 "description": "Optional explicit effect on the resolved key: write, read or other (modify, "
                 "delete, set, save, load, restore also read as write; query, enum, get as read). When omitted "
                 "the name is classified against the built-in registry API table."},
    },
    ["name"],
)

_SITE_ITEM = object_schema(
    {
        "api": {"type": "string", "maxLength": MAX_NAME,
                "description": "The key-open API called at this site (RegOpenKeyEx, RegCreateKeyEx, ZwOpenKey, "
                "NtOpenKeyEx and the create/transacted variants). Decides which open-link constant applies. "
                "From bn_functions / decompile_function. Optional; an unrecognized or missing API limits "
                "family-specific flag resolution."},
        "function": {"type": "string", "maxLength": MAX_NAME,
                     "description": "Name of the enclosing function, for the report only (optional)."},
        "address": address_schema("Address of the key-open call site (optional)."),
        "subpath": {"type": "string", "maxLength": MAX_NAME,
                    "description": "The opened subpath / OBJECT_ATTRIBUTES.ObjectName operand, or a backward-slice "
                    "finding whose wording names its origin (for example 'caller-influenced ObjectName', "
                    "'constant \\\\Registry\\\\Machine\\\\...'). From bn_backward_slice of the name operand. "
                    "Optional; used for both the influence class and the report display."},
        "influence": {"type": "string", "maxLength": 64,
                      "description": "The caller-influence class when stated separately from subpath: caller, "
                      "derived, constant or unknown (free text naming attacker control is also accepted). From "
                      "the bn_backward_slice caller-influence test. Optional; used when subpath carries no "
                      "influence wording."},
        "open_link": {"type": ["boolean", "string", "integer"], "minimum": 0, "maximum": 4294967295,
                      "maxLength": 64,
                      "description": "The open-link flag at the site: true/false, a token (set, omitted, "
                      "unknown), or the raw numeric ulOptions / OBJECT_ATTRIBUTES.Attributes word tested against "
                      "the API family's bit (REG_OPTION_OPEN_LINK 0x8, OBJ_OPENLINK 0x100). From bn_possible_values "
                      "of the options operand. Omitted or unresolved reads as unknown."},
        "forward_reach": {"type": "array", "maxItems": MAX_USES, "items": _USE_ITEM,
                          "description": "The uses reached from the resolved key handle, one per entry. From "
                          "bn_forward_reach / bn_sinks on the open's returned handle. The strongest (write > read) "
                          "decides the severity. Optional."},
    },
    [],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "module": {"type": "string", "maxLength": MAX_NAME,
                   "description": "Name of the module the sites come from, for the report only (optional)."},
        "sites": {"type": "array", "maxItems": MAX_SITES, "items": _SITE_ITEM,
                  "description": "The registry key-open sites to score, one per entry, each carrying its open "
                  "API, the opened subpath (or influence), the open-link flag value and the forward-reach uses. "
                  "From Binary Ninja: enumerate the Reg*/Nt*/Zw* key-open call sites (bn_functions) and attach "
                  "each site's backward slice, flag value and forward-reach. May be empty."},
    },
    ["sites"],
    description="One module's registry key-open sites and the four facts per site, read from Binary Ninja.",
)

# ---------------------------------------------------------------------------
# output schema
# ---------------------------------------------------------------------------

_HEXADDR_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}

_ROW = {
    "type": "object",
    "required": ["index", "function", "address", "api", "family", "is_create", "subpath", "influence",
                 "open_link", "effective_open_link", "verdict", "score", "is_deputy", "write_uses",
                 "read_uses", "uses", "reasons"],
    "properties": {
        "index": {"type": "integer", "minimum": 0},
        "function": {"type": ["string", "null"]},
        "address": dict(_HEXADDR_OR_NULL),
        "api": {"type": ["string", "null"]},
        "family": {"enum": FAMILIES},
        "is_create": {"type": "boolean"},
        "subpath": {"type": ["string", "null"]},
        "influence": {"enum": INFLUENCES},
        "open_link": {"enum": OPEN_LINKS},
        "effective_open_link": {"enum": OPEN_LINKS},
        "verdict": {"enum": VERDICTS},
        "score": {"type": "integer", "minimum": 0, "maximum": 100},
        "is_deputy": {"type": "boolean"},
        "write_uses": {"type": "array", "maxItems": MAX_USES, "items": {"type": "string"}},
        "read_uses": {"type": "array", "maxItems": MAX_USES, "items": {"type": "string"}},
        "uses": {"type": "array", "maxItems": MAX_USES,
                 "items": {"type": "object", "required": ["name", "kind"],
                           "properties": {"name": {"type": "string"}, "kind": {"enum": USE_KINDS}}}},
        "reasons": {"type": "array", "maxItems": MAX_REASONS, "items": {"type": "string"}},
    },
}

_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": _ROW}, "total": {"type": "integer", "minimum": 0}},
}

DATA_SCHEMA = {
    "type": "object",
    "required": ["module", "sites_seen", "sites_analyzed", "deputy_count", "counts", "deputy_sites", "rows"],
    "properties": {
        "module": {"type": ["string", "null"]},
        "sites_seen": {"type": "integer", "minimum": 0},
        "sites_analyzed": {"type": "integer", "minimum": 0},
        "deputy_count": {"type": "integer", "minimum": 0},
        "counts": {"type": "object", "required": VERDICTS,
                   "properties": {verdict: {"type": "integer", "minimum": 0} for verdict in VERDICTS}},
        "deputy_sites": {"type": "array", "maxItems": MAX_SITES, "items": {"type": "integer", "minimum": 0}},
        "rows": _PAGE,
    },
}


# ---------------------------------------------------------------------------
# implementation
# ---------------------------------------------------------------------------


def _text_or_null(value: Any) -> Optional[str]:
    """A core text field (``""`` when the core had no value) as a string, or ``null`` when empty."""
    return value or None


def _row_out(row: Any) -> Dict[str, Any]:
    """One SiteRow curated as output JSON (hex addresses, enum values, empty text as null)."""
    return {
        "index": row.index,
        "function": _text_or_null(row.function),
        "address": None if row.address is None else hex_address(row.address),
        "api": _text_or_null(row.api),
        "family": row.family.value,
        "is_create": row.is_create,
        "subpath": _text_or_null(row.subpath),
        "influence": row.influence.value,
        "open_link": row.open_link.value,
        "effective_open_link": row.effective_open_link.value,
        "verdict": row.verdict.value,
        "score": row.score,
        "is_deputy": row.is_deputy,
        "write_uses": list(row.write_uses),
        "read_uses": list(row.read_uses),
        "uses": [{"name": use.name, "kind": use.kind.value} for use in row.uses],
        "reasons": list(row.reasons),
    }


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)  # core package re-exports analyze_sites, Limits, Verdict, ParseError
    limits = core.Limits(max_sites=MAX_SITES, max_uses=MAX_USES, max_name_len=MAX_NAME)
    try:
        report = core.analyze_sites(
            args["analysis"],
            limits=limits,
            treat_unknown_as_omitted=args["conservative"],
            should_cancel=ctx.should_stop,
        )
    except core.ParseError as exc:  # the caller supplied malformed facts; never analysis_failed
        raise InputError(f"the supplied registry key-open data is malformed: {exc}") from None
    ctx.check()  # a cancelled or timed-out partial result must not be returned as success

    rows = [_row_out(row) for row in report.rows]
    counts = {verdict.value: 0 for verdict in core.Verdict}
    for row in report.rows:
        counts[row.verdict.value] += 1
    deputy_sites = [row.index for row in report.rows if row.is_deputy]

    if report.truncated:
        ctx.mark_truncated("the supplied site list was larger than this tool analyzes; it was truncated")
    for warning in report.warnings:
        ctx.warn(warning)
    if report.sites_seen == 0:
        ctx.warn("the supplied analysis lists no registry key-open sites; export each site's open API, the "
                 "subpath backward slice, the open-link flag and the forward-reach from Binary Ninja")

    data = {
        "module": _text_or_null(report.module),
        "sites_seen": report.sites_seen,
        "sites_analyzed": len(report.rows),
        "deputy_count": len(deputy_sites),
        "counts": counts,
        "deputy_sites": deputy_sites,
        "rows": ctx.page(rows, args["offset"], args["limit"]),
    }
    return ToolResult(data)


TOOLS = [
    define_tool(
        name="registry-reglink-deputy.scan",
        title="Scan registry key opens for REG_LINK confused-deputy sites",
        description=(
            "Score every supplied registry key-open site for the REG_LINK confused-deputy tell: a privileged "
            "open of a caller-influenced key name WITHOUT the open-link flag (REG_OPTION_OPEN_LINK / "
            "OBJ_OPENLINK) that then performs a privileged use on the resolved handle, so the open transparently "
            "follows an attacker-planted symbolic-link key (CWE-59, CWE-441). Takes the per-site open API, the "
            "subpath backward slice, the open-link flag value and the forward-reach, all from Binary Ninja. "
            "Returns a per-site verdict (reglink-deputy, likely-deputy, flag-unresolved, no-privileged-use, "
            "link-aware, not-influenced, no-deputy) with the influence class, open-link state, reached uses and "
            "reasons, plus the verdict counts and the indices of the deputy candidates. Detection only; the "
            "verdict is relative to the supplied facts, so sites or uses missing from the data can hide a deputy."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "bn_backward_slice", "bn_possible_values", "bn_forward_reach", "bn_sinks"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "conservative": {
                    "type": "boolean",
                    "default": False,
                    "description": "Treat an unresolved open-link flag as omitted (the dangerous "
                    "transparent-follow case), a conservative triage mode. Default false.",
                },
                "offset": offset_schema("Index of the first site row to return."),
                "limit": limit_schema(100, 1000, "Most site rows to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=DATA_SCHEMA,
    )
]
