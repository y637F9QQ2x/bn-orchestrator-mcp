"""Adapter for the coercion-gadget-finder plugin (Coercion Gadget Finder): a bn_analysis tool.

The plugin composes three facts a caller reads from Binary Ninja for one RPC
interface -- each opnum's parameters (name plus NDR descriptor), the forward
reach from a parameter to a sink, and the impersonation state in effect at that
sink -- into a per-opnum forced-authentication / confused-deputy verdict (the
MS-EFSR / MS-RPRN / MS-DFSNM coercion-gadget shape). The composition is the
research artifact; it parses no bytes and sends no RPC.

The core cannot build any of those three facts from a file: the parameters come
from the RPC interface and NDR type information, the forward reach from Binary
Ninja data flow, and the impersonation state from the RpcImpersonateClient /
RevertToSelf calls around the sink. So this is a ``bn_analysis`` tool: the caller
supplies the structured facts and the core composes the verdict over every opnum
present, never from the bytes.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..errors import InputError
from .base import (
    BN_ANALYSIS,
    CallContext,
    ToolResult,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
)

PLUGIN_ID = "coercion-gadget-finder"
PACKAGE = "coercion_gadget_finder"

#: Bounds sized for what a model can relay in one call (well below the core's own Limits).
MAX_OPNUMS = 2048  # the core default cap is 65536; a model relays hundreds of opnums, not that many
MAX_PARAMS = 64  # parameters per opnum (core cap: 4096)
MAX_REACHES = 64  # forward-reach edges per opnum (core cap: 4096)
MAX_NAME_LEN = 4096  # matches the core's Limits.max_name_len
MAX_OPNUM = 0xFFFF  # an MS-RPC opnum is a 16-bit field
MAX_REASONS = 16  # the core emits at most a few reasons per row

#: Verdicts in severity order (the core's Verdict enum values); the counts object carries all of them.
VERDICTS = ["coercion-gadget", "likely-gadget", "caller-context", "path-stripped", "unresolved", "no-gadget"]
PARAM_CATEGORIES = ["unc", "share", "location", "store", "path", "file", "handle", "other"]
SINK_KINDS = ["filesystem", "unc", "certificate", "loadlibrary", "registry", "other"]
IMPERSONATIONS = ["self", "client", "unknown"]

_STR_OR_NULL = {"type": ["string", "null"]}

PARAM_ITEM = object_schema(
    {
        "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LEN,
                 "description": "Parameter name as Binary Ninja shows it in the opnum's prototype "
                 "(for example CaptureFileName, wszShare, Path). A PetitPotam-shape gadget names the "
                 "coercible argument *Path/*File/*Share/*UNC/*Location/*Store."},
        "ndr_kind": {"type": "string", "maxLength": MAX_NAME_LEN,
                     "description": "The argument's NDR descriptor or type token from get_type_info "
                     "(for example FC_CSTRING, conformant_string, LPWSTR, context_handle, ULONG). "
                     "A counted string carries a path; a context handle or scalar vetoes a path name. Optional."},
    },
    ["name"],
)

REACH_ITEM = object_schema(
    {
        "param": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LEN,
                  "description": "Name of the parameter this edge starts at (must match a params[].name of "
                  "the same opnum, else the edge is kept but not treated as path-bearing)."},
        "sink": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LEN,
                 "description": "The reached sink as Binary Ninja names it (CreateFileW, NtCreateFile, "
                 "LoadLibraryExW, CertOpenStore, WNetAddConnection2W, ...), from bn_forward_reach / bn_sinks."},
        "sink_kind": {"type": "string", "maxLength": 64,
                      "description": "Optional sink family override: one of " + ", ".join(SINK_KINDS) +
                      ". When omitted the sink name is classified; filesystem, unc, certificate and "
                      "loadlibrary are UNC-capable, registry and other are not."},
        "strips_remote_path": {"type": "boolean",
                               "description": "True when the remote/UNC prefix is stripped or rejected "
                               "before the sink (a PathIsUNC/canonicalization guard), so an attacker path "
                               "cannot drive the sink. Optional, default false."},
        "impersonation": {"type": "string", "maxLength": MAX_NAME_LEN,
                          "description": "Thread identity at this sink: RevertToSelf / self / system / "
                          "machine (confused-deputy), RpcImpersonateClient / client / caller "
                          "(caller-context), or anything else for unknown. Optional; overrides the opnum "
                          "and interface default for this edge."},
    },
    ["param", "sink"],
)

OPNUM_ITEM = object_schema(
    {
        "opnum": {"type": "integer", "minimum": 0, "maximum": MAX_OPNUM,
                  "description": "The opnum number. Optional; its index in opnums is used when omitted."},
        "name": {"type": "string", "maxLength": MAX_NAME_LEN,
                 "description": "The method name for this opnum (optional)."},
        "params": {"type": "array", "maxItems": MAX_PARAMS, "items": PARAM_ITEM,
                   "description": "The opnum's parameters, one {name, ndr_kind} per argument, from the RPC "
                   "prototype (bn_functions / decompile_function) and NDR types (get_type_info). Optional."},
        "forward_reach": {"type": "array", "maxItems": MAX_REACHES, "items": REACH_ITEM,
                          "description": "Forward-reach edges from a parameter to a sink reached in this "
                          "opnum, from bn_forward_reach / bn_sinks: one {param, sink, sink_kind?, "
                          "strips_remote_path?, impersonation?} per edge. Optional."},
        "impersonation_at_sink": {"type": "string", "maxLength": MAX_NAME_LEN,
                                  "description": "Default impersonation state for this opnum's sinks when an "
                                  "edge does not give its own (same spellings as a reach's impersonation). "
                                  "Optional; overrides the interface default."},
    },
    [],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "interface": {"type": "string", "maxLength": MAX_NAME_LEN,
                      "description": "The RPC interface name (optional; for the report only)."},
        "uuid": {"type": "string", "maxLength": MAX_NAME_LEN,
                 "description": "The interface UUID (optional; for the report only)."},
        "impersonation_at_sink": {"type": "string", "maxLength": MAX_NAME_LEN,
                                  "description": "Interface-wide default impersonation state for every sink "
                                  "that no opnum or edge gives its own (same spellings as a reach's "
                                  "impersonation). Optional."},
        "opnums": {"type": "array", "maxItems": MAX_OPNUMS, "items": OPNUM_ITEM,
                   "description": "The interface's opnums, each with its params, forward_reach and optional "
                   "impersonation_at_sink. Every opnum present is analyzed; pass them all, not a known subset."},
    },
    ["opnums"],
    description="One RPC interface's per-opnum parameters, forward-reach and impersonation state, read from "
    "Binary Ninja.",
)

_PARAM_OUT = {
    "type": "object",
    "required": ["name", "ndr_kind", "category", "path_bearing", "system_handle"],
    "properties": {
        "name": _STR_OR_NULL,
        "ndr_kind": _STR_OR_NULL,
        "category": {"enum": PARAM_CATEGORIES},
        "path_bearing": {"type": "boolean"},
        "system_handle": {"type": "boolean"},
    },
}

_EDGE_OUT = {
    "type": "object",
    "required": ["param", "sink", "sink_kind", "unc_capable", "strips_remote_path", "impersonation"],
    "properties": {
        "param": _STR_OR_NULL,
        "sink": _STR_OR_NULL,
        "sink_kind": {"enum": SINK_KINDS},
        "unc_capable": {"type": "boolean"},
        "strips_remote_path": {"type": "boolean"},
        "impersonation": {"enum": IMPERSONATIONS},
    },
}

_ROW_OUT = {
    "type": "object",
    "required": ["opnum", "name", "verdict", "score", "is_gadget", "impersonation", "strips_remote_path",
                 "path_params", "handle_params", "params", "coercion_edges", "stripped_edges", "other_reaches",
                 "reasons"],
    "properties": {
        "opnum": {"type": "integer", "minimum": 0},
        "name": _STR_OR_NULL,
        "verdict": {"enum": VERDICTS},
        "score": {"type": "integer", "minimum": 0, "maximum": 100},
        "is_gadget": {"type": "boolean"},
        "impersonation": {"enum": IMPERSONATIONS},
        "strips_remote_path": {"type": "boolean"},
        "path_params": {"type": "array", "maxItems": MAX_PARAMS, "items": {"type": "string"}},
        "handle_params": {"type": "array", "maxItems": MAX_PARAMS, "items": {"type": "string"}},
        "params": {"type": "array", "maxItems": MAX_PARAMS, "items": _PARAM_OUT},
        "coercion_edges": {"type": "array", "maxItems": MAX_REACHES, "items": _EDGE_OUT},
        "stripped_edges": {"type": "array", "maxItems": MAX_REACHES, "items": _EDGE_OUT},
        "other_reaches": {"type": "array", "maxItems": MAX_REACHES, "items": _EDGE_OUT},
        "reasons": {"type": "array", "maxItems": MAX_REASONS, "items": {"type": "string"}},
    },
}

PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": _ROW_OUT}, "total": {"type": "integer", "minimum": 0}},
}

DATA_SCHEMA = {
    "type": "object",
    "required": ["interface", "uuid", "opnums_seen", "opnums_analyzed", "counts", "gadget_opnums", "rows"],
    "properties": {
        "interface": _STR_OR_NULL,
        "uuid": _STR_OR_NULL,
        "opnums_seen": {"type": "integer", "minimum": 0},
        "opnums_analyzed": {"type": "integer", "minimum": 0},
        "counts": {"type": "object", "required": VERDICTS,
                   "properties": {verdict: {"type": "integer", "minimum": 0} for verdict in VERDICTS}},
        "gadget_opnums": {"type": "array", "maxItems": MAX_OPNUMS, "items": {"type": "integer", "minimum": 0}},
        "rows": PAGE,
    },
}


def _none_if_empty(value: Any) -> Optional[str]:
    """An absent value is reported as null, never the empty string the core folds it to."""
    return value if value else None


def _edge(edge: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "param": _none_if_empty(edge["param"]),
        "sink": _none_if_empty(edge["sink"]),
        "sink_kind": edge["sink_kind"],
        "unc_capable": edge["unc_capable"],
        "strips_remote_path": edge["strips_remote_path"],
        "impersonation": edge["impersonation"],
    }


def _row(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "opnum": row["opnum"],
        "name": _none_if_empty(row["name"]),
        "verdict": row["verdict"],
        "score": row["score"],
        "is_gadget": row["is_gadget"],
        "impersonation": row["impersonation"],
        "strips_remote_path": row["strips_remote_path"],
        "path_params": list(row["path_params"]),
        "handle_params": list(row["handle_params"]),
        "params": [
            {
                "name": _none_if_empty(param["name"]),
                "ndr_kind": _none_if_empty(param["ndr_kind"]),
                "category": param["category"],
                "path_bearing": param["path_bearing"],
                "system_handle": param["system_handle"],
            }
            for param in row["params"]
        ],
        "coercion_edges": [_edge(edge) for edge in row["coercion_edges"]],
        "stripped_edges": [_edge(edge) for edge in row["stripped_edges"]],
        "other_reaches": [_edge(edge) for edge in row["other_reaches"]],
        "reasons": list(row["reasons"]),
    }


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)  # the core package re-exports coercion_gadget_finder and ParseError
    try:
        report = core.coercion_gadget_finder(args["analysis"],
                                             treat_unknown_as_self=args["treat_unknown_as_self"])
    except core.ParseError as exc:  # the caller supplied inconsistent data; never analysis_failed
        raise InputError(f"the supplied interface data is malformed: {exc}") from None
    for warning in report["warnings"]:
        ctx.warn(warning)
    if report["truncated"]:
        ctx.mark_truncated(f"the input listed at least {report['opnums_seen']} opnums; only the first "
                           f"{report['opnums_analyzed']} were analyzed")
    # Gadgets first (then by opnum) so a partial page still surfaces the dangerous opnums; deterministic.
    rows: List[Dict[str, Any]] = sorted((_row(row) for row in report["rows"]),
                                        key=lambda item: (-item["score"], item["opnum"]))
    counts = {verdict: int(report["counts"].get(verdict, 0)) for verdict in VERDICTS}
    if not report["rows"]:
        ctx.warn("the supplied interface lists no opnums, so there is nothing to analyze")
    data = {
        "interface": _none_if_empty(report["interface"]),
        "uuid": _none_if_empty(report["uuid"]),
        "opnums_seen": report["opnums_seen"],
        "opnums_analyzed": report["opnums_analyzed"],
        "counts": counts,
        "gadget_opnums": list(report["gadget_opnums"]),
        "rows": ctx.page(rows, args["offset"], args["limit"]),
    }
    return ToolResult(data)


TOOLS = [
    define_tool(
        name="coercion-gadget-finder.scan",
        title="Find RPC forced-authentication coercion gadgets",
        description=(
            "Compose the per-opnum facts a caller read from Binary Ninja for one RPC interface -- each "
            "opnum's parameters with their NDR descriptors, the forward reach from a parameter to a sink, "
            "and the impersonation state at that sink -- into a forced-authentication / confused-deputy "
            "coercion-gadget verdict for every opnum. Returns one row per opnum (verdict, 0-100 score, "
            "path-bearing parameters, reachable UNC-capable sinks, impersonation and a 'remote path "
            "stripped' flag), the verdict counts and the gadget opnums. Detection only: it names vulnerable "
            "surfaces and emits no exploit or coercion request."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "get_type_info", "bn_forward_reach", "bn_sinks", "decompile_function",
                    "bn_xrefs"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "treat_unknown_as_self": {"type": "boolean", "default": False,
                                          "description": "Read an unconfirmed impersonation state at a "
                                          "reached UNC-capable sink as the dangerous reverted-to-self case "
                                          "(a conservative triage mode). Default false."},
                "offset": offset_schema("Index of the first row to return (rows are ordered gadgets first)."),
                "limit": limit_schema(50, 1000, "Most rows to return (default 50)."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=DATA_SCHEMA,
    )
]
