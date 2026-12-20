"""Adapter for the minifilter-forced-access plugin (Mini-Filter Forced-Access-Check Omission).

Two ``bn_analysis`` tools over the same supplied call-site data.  The plugin's core
(:func:`minifilter_forced_access.core.report.analyze`) never parses bytes: it consumes the
``FltCreateFileEx`` / ``FltCreateFileEx2`` / ``IoCreateFileEx`` re-open call sites a caller read
from Binary Ninja (the call addresses, the resolved ``OperationFlags`` / ``OBJECT_ATTRIBUTES``
constants, and a backward-reach name-origin class) and decides, per site, whether neither
``IO_FORCE_ACCESS_CHECK`` (0x1) nor ``OBJ_FORCE_ACCESS_CHECK`` (0x400) is set.

* ``minifilter-forced-access.scan`` reports the omission rows (both controls missing), ranked by
  severity, with the opened-name origin and a rationale: the producer side of the CVE-2020-17136
  bug class.
* ``minifilter-forced-access.list_sites`` enumerates every analysed re-open with its
  forced-access-check state, so protected and unprotected re-opens are reviewed together.

The analysis is only as complete as the supplied data; no site, constant or name origin is
derived from bytes here.
"""

from __future__ import annotations

from typing import Any, Dict

from ..errors import InputError, LimitExceededError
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

PLUGIN_ID = "minifilter-forced-access"
PACKAGE = "minifilter_forced_access"

#: Most re-open call sites one call may supply (well under the core's own MAX_SITES = 100_000, and
#: sized for what a model can relay).  The core still enforces its aggregate flag-value cap, which
#: surfaces here as ``limit_exceeded``.
MAX_SITES = 20_000
#: Most resolved constants per argument list (matches the core's MAX_FLAG_VALUES).
MAX_FLAG_VALUES = 1024
#: Longest supplied text (function label, filter name); the core clips to 256 and warns, so a longer
#: value is accepted rather than rejected by the schema.
MAX_TEXT = 8192

#: Name-origin classes the core recognises (minifilter_forced_access.core.sites.NAME_ORIGINS).
NAME_ORIGINS = ("irp_create", "fsctl", "internal", "unknown")
#: Severities the core assigns (minifilter_forced_access.core.origin.SEVERITY_ORDER).
SEVERITIES = ("info", "low", "medium", "high")

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}


# ---------------------------------------------------------------------------
# input schema (the supplied Binary Ninja data)
# ---------------------------------------------------------------------------

SITE_ITEM = object_schema(
    {
        "addr": address_schema("Address of the re-open call instruction (get_xrefs_to on the API import)."),
        "api": {
            "type": "string",
            "maxLength": 64,
            "description": "Re-open API the call targets: FltCreateFileEx, FltCreateFileEx2 or IoCreateFileEx "
            "(from the import it calls, list_imports). Any other value is treated as unknown.",
        },
        "function": {
            "type": "string",
            "maxLength": MAX_TEXT,
            "description": "Name of the containing function (bn_functions / function_at); optional.",
        },
        "operation_flags": {
            "type": "array",
            "maxItems": MAX_FLAG_VALUES,
            "items": address_schema("One resolved OperationFlags/Flags constant (IO_FORCE_ACCESS_CHECK is 0x1)."),
            "description": "Resolved integer constants of the OperationFlags/Flags scalar argument, read from "
            "get_il (mlil) at the call. Give this and attributes separately when the two arguments can be told "
            "apart; omit it (with attributes) and use flag_args when they cannot.",
        },
        "attributes": {
            "type": "array",
            "maxItems": MAX_FLAG_VALUES,
            "items": address_schema("One resolved OBJECT_ATTRIBUTES.Attributes constant (OBJ_FORCE_ACCESS_CHECK is 0x400)."),
            "description": "Resolved integer constants of the OBJECT_ATTRIBUTES.Attributes field the call is given "
            "(get_il mlil at the OBJECT_ATTRIBUTES initialisation).",
        },
        "flag_args": {
            "type": "array",
            "maxItems": MAX_FLAG_VALUES,
            "items": address_schema("One integer constant seen at the call, argument position unknown."),
            "description": "Fallback pool of constants seen at the call when the OperationFlags and Attributes "
            "arguments cannot be told apart; used only when neither operation_flags nor attributes is given. A "
            "pooled site is reported as unresolved, since a bit cannot be attributed to the argument it must occupy.",
        },
        "flags_resolved": {
            "type": "boolean",
            "description": "Whether the OperationFlags/Flags argument was a constant you could read (default true); "
            "false means it was computed or unknown and cannot prove the control is set.",
        },
        "attributes_resolved": {
            "type": "boolean",
            "description": "Whether the OBJECT_ATTRIBUTES.Attributes value was a constant you could read (default true).",
        },
        "name_origin": {
            "enum": list(NAME_ORIGINS),
            "description": "Origin class of the opened FileName from a bounded bn_backward_slice: irp_create (an "
            "IRP_MJ_CREATE request), fsctl (an FSCTL request), internal (a constant path) or unknown.",
        },
    },
    ["addr", "api"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "create_sites": {
            "type": "array",
            "maxItems": MAX_SITES,
            "items": SITE_ITEM,
            "description": "One entry per FltCreateFileEx / FltCreateFileEx2 / IoCreateFileEx re-open call site. "
            "Find the sites with get_xrefs_to on those imports (list_imports), then read each call's OperationFlags "
            "and OBJECT_ATTRIBUTES arguments from decompile_function / get_il (mlil) and classify the FileName "
            "origin with a bounded bn_backward_slice.",
        },
        "filter_name": {
            "type": "string",
            "maxLength": MAX_TEXT,
            "description": "Name of the mini-filter driver (the binary name); optional, labels the report only.",
        },
        "registered_minifilter": {
            "type": "boolean",
            "description": "Whether the binary registers a mini-filter (FltRegisterFilter imported or called, from "
            "list_imports / get_xrefs_to); optional. false adds a caveat that the re-opens may not apply.",
        },
    },
    ["create_sites"],
    description="Mini-filter re-open call-site data obtained from Binary Ninja.",
)


# ---------------------------------------------------------------------------
# output schema
# ---------------------------------------------------------------------------

ROW = {
    "type": "object",
    "required": ["address", "api", "function", "io_force_access_check", "obj_force_access_check", "flags_resolved",
                 "attributes_resolved", "name_origin", "attacker_influenced", "omits_both", "severity", "rationale"],
    "properties": {
        "address": HEX,
        "api": {"type": "string"},
        "function": {"type": ["string", "null"]},
        "io_force_access_check": {"type": "boolean"},
        "obj_force_access_check": {"type": "boolean"},
        "flags_resolved": {"type": "boolean"},
        "attributes_resolved": {"type": "boolean"},
        "name_origin": {"enum": list(NAME_ORIGINS)},
        "attacker_influenced": {"type": "boolean"},
        "omits_both": {"type": "boolean"},
        "severity": {"enum": list(SEVERITIES)},
        "rationale": {"type": "string"},
    },
}

PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": ROW}, "total": {"type": "integer", "minimum": 0}},
}

SEVERITY_COUNTS = {
    "type": "object",
    "additionalProperties": False,
    "properties": {name: {"type": "integer", "minimum": 0} for name in SEVERITIES},
}

_COMMON = {
    "filter_name": {"type": ["string", "null"]},
    "registered_minifilter": {"type": ["boolean", "null"]},
    "site_count": {"type": "integer", "minimum": 0},
    "omission_count": {"type": "integer", "minimum": 0},
}

SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["filter_name", "registered_minifilter", "site_count", "omission_count", "severity_counts",
                 "omissions"],
    "properties": {**_COMMON, "severity_counts": SEVERITY_COUNTS, "omissions": PAGE},
}

SITES_DATA_SCHEMA = {
    "type": "object",
    "required": ["filter_name", "registered_minifilter", "site_count", "omission_count", "sites"],
    "properties": {**_COMMON, "sites": PAGE},
}


# ---------------------------------------------------------------------------
# implementation
# ---------------------------------------------------------------------------

def _row(finding: Any) -> Dict[str, Any]:
    return {
        "address": hex_address(finding.addr),
        "api": finding.api,
        "function": finding.function or None,
        "io_force_access_check": finding.io_force,
        "obj_force_access_check": finding.obj_force,
        "flags_resolved": finding.flags_resolved,
        "attributes_resolved": finding.attributes_resolved,
        "name_origin": finding.name_origin,
        "attacker_influenced": finding.attacker_influenced,
        "omits_both": finding.omitted,
        "severity": finding.severity,
        "rationale": finding.rationale,
    }


def _analyze(ctx: CallContext, analysis: Any) -> Any:
    """Run the plugin core over the supplied data, mapping its exceptions to the contract's."""
    core = ctx.import_core(PLUGIN_ID, PACKAGE)  # re-exports analyze
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    try:
        return core.analyze(analysis)
    except errors.LimitError as exc:  # a hard cap the schema cannot bound (aggregate flag values)
        raise LimitExceededError(f"the supplied analysis exceeds a hard cap of the analyzer: {exc}") from None
    except errors.ParseError as exc:  # caller-supplied data the core rejects as malformed
        raise InputError(f"the supplied analysis is malformed: {exc}") from None


def _common(report: Any) -> Dict[str, Any]:
    return {
        "filter_name": report.filter_name or None,
        "registered_minifilter": report.registered_minifilter,
        "site_count": len(report.findings),
        "omission_count": len(report.omissions),
    }


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    report = _analyze(ctx, args["analysis"])
    if report.empty:
        ctx.warn("No mini-filter re-open call sites were supplied, so nothing was analysed; list the "
                 "FltCreateFileEx, FltCreateFileEx2 and IoCreateFileEx call sites from Binary Ninja "
                 "(get_xrefs_to on those imports).")
    elif not report.omissions:
        ctx.warn("Every supplied re-open sets a forced-access-check control in the supplied data; no omission "
                 "was found. Calls missing from the supplied data (indirect or wrapped re-opens) can hide one.")
    data = _common(report)
    data["severity_counts"] = report.severity_counts()
    data["omissions"] = ctx.page([_row(finding) for finding in report.ranked_omissions()],
                                 args["offset"], args["limit"])
    return ToolResult(data, warnings=list(report.warnings))


def _list_sites(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    report = _analyze(ctx, args["analysis"])
    if report.empty:
        ctx.warn("No mini-filter re-open call sites were supplied, so there is nothing to list.")
    data = _common(report)
    data["sites"] = ctx.page([_row(finding) for finding in report.findings], args["offset"], args["limit"])
    return ToolResult(data, warnings=list(report.warnings))


_BN_SOURCES = ["bn_functions", "list_imports", "get_xrefs_to", "decompile_function", "get_il", "bn_backward_slice"]


TOOLS = [
    define_tool(
        name="minifilter-forced-access.scan",
        title="Find forced-access-check omissions in mini-filter re-opens",
        description=(
            "Analyse the mini-filter re-open call sites supplied from Binary Ninja (FltCreateFileEx, "
            "FltCreateFileEx2, IoCreateFileEx) and report, ranked by severity, the sites that set neither "
            "IO_FORCE_ACCESS_CHECK (0x1) nor OBJ_FORCE_ACCESS_CHECK (0x400), each with the opened-name origin, "
            "whether the name is caller-influenced, and a rationale. Returns the filter name, the "
            "registered-mini-filter flag, per-severity counts and the ranked omission rows. This is the "
            "producer side of the CVE-2020-17136 forced-access-check-omission bug class."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=_BN_SOURCES,
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first omission to return."),
                "limit": limit_schema(100, 1000, "Most omissions to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=SCAN_DATA_SCHEMA,
    ),
    define_tool(
        name="minifilter-forced-access.list_sites",
        title="List mini-filter re-opens with their access-check state",
        description=(
            "List every supplied mini-filter re-open call site with its forced-access-check state: which of "
            "IO_FORCE_ACCESS_CHECK and OBJ_FORCE_ACCESS_CHECK each sets, whether its OperationFlags and "
            "OBJECT_ATTRIBUTES arguments were resolved constants, the opened-name origin class, and whether both "
            "controls are omitted. Returns the sites in the supplied order with the filter name and omission "
            "count, so protected and unprotected re-opens can be reviewed together."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=_BN_SOURCES,
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first site to return."),
                "limit": limit_schema(200, 2000, "Most sites to return (default 200)."),
            },
            ["analysis"],
        ),
        impl=_list_sites,
        data_schema=SITES_DATA_SCHEMA,
    ),
]
