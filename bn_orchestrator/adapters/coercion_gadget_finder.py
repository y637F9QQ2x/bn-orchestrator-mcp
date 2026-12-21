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

#: Per-value meanings of the output vocabularies (core.model.Verdict / ParamCategory / SinkKind / Impersonation),
#: so the contract carries each value's meaning, not only the allowed set.
_VERDICT_DESC = (
    "The per-opnum coercion-gadget verdict, most to least severe: coercion-gadget = a path-bearing parameter "
    "reaches a UNC-capable sink that runs reverted to self (machine/service identity), a confused-deputy "
    "forced-authentication primitive; likely-gadget = reaches a UNC-capable sink but the impersonation state "
    "there is unconfirmed; caller-context = reaches a UNC-capable sink while impersonating the caller (coerces "
    "as the calling identity); path-stripped = reaches a UNC-capable sink but the remote prefix is stripped "
    "before it; unresolved = path-bearing parameter(s) present but no forward-reach confirmed a sink; no-gadget "
    "= no path-bearing parameter reaches a UNC-capable sink."
)
_CATEGORY_DESC = (
    "What the parameter looks like by name and NDR descriptor: unc, share, location, store, path and file name "
    "a coercible path argument (the path-bearing categories); handle names an opaque handle; other matches none."
)
_SINK_KIND_DESC = (
    "Resource family the reached sink touches: filesystem, unc, certificate and loadlibrary are UNC-capable (an "
    "attacker-chosen remote/UNC path can drive an outbound connection); registry and other are not."
)
_IMPERSONATION_DESC = (
    "Thread identity in effect at the sink: self (reverted to self, i.e. machine/service identity: the "
    "confused-deputy case), client (impersonating the caller), or unknown (not confirmed)."
)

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
        "name": dict(_STR_OR_NULL, description="Parameter name, or null when none was supplied."),
        "ndr_kind": dict(_STR_OR_NULL, description="Normalized NDR descriptor token (lowercased, FC_ prefix "
                         "dropped), or null when none was supplied."),
        "category": {"enum": PARAM_CATEGORIES, "description": _CATEGORY_DESC},
        "path_bearing": {"type": "boolean",
                         "description": "True when the parameter can carry an attacker-controlled path (a "
                         "path-category name not vetoed by a handle/scalar NDR descriptor)."},
        "system_handle": {"type": "boolean",
                          "description": "True when the parameter is an opaque system/context handle, never "
                          "attacker text."},
    },
}

_EDGE_OUT = {
    "type": "object",
    "required": ["param", "sink", "sink_kind", "unc_capable", "strips_remote_path", "impersonation"],
    "properties": {
        "param": dict(_STR_OR_NULL, description="Name of the parameter this edge starts at, or null when none."),
        "sink": dict(_STR_OR_NULL, description="Name of the reached sink, or null when none."),
        "sink_kind": {"enum": SINK_KINDS, "description": _SINK_KIND_DESC},
        "unc_capable": {"type": "boolean",
                        "description": "True when the sink family is UNC-capable and no remote-path stripping "
                        "applies on this edge."},
        "strips_remote_path": {"type": "boolean",
                               "description": "True when a PathIsUNC/canonicalization guard strips the remote "
                               "prefix before the sink on this edge."},
        "impersonation": {"enum": IMPERSONATIONS, "description": _IMPERSONATION_DESC},
    },
}

_ROW_OUT = {
    "type": "object",
    "required": ["opnum", "name", "verdict", "score", "is_gadget", "impersonation", "strips_remote_path",
                 "path_params", "handle_params", "params", "coercion_edges", "stripped_edges", "other_reaches",
                 "reasons"],
    "properties": {
        "opnum": {"type": "integer", "minimum": 0, "description": "The opnum number this row is for."},
        "name": dict(_STR_OR_NULL, description="The method name for this opnum, or null when none was supplied."),
        "verdict": {"enum": VERDICTS, "description": _VERDICT_DESC},
        "score": {"type": "integer", "minimum": 0, "maximum": 100,
                  "description": "Severity ranking 0-100 (rows are ordered by descending score); higher means "
                  "stronger coercion-gadget evidence."},
        "is_gadget": {"type": "boolean",
                      "description": "True when the verdict is coercion-gadget, likely-gadget or caller-context "
                      "(worth a human look)."},
        "impersonation": {"enum": IMPERSONATIONS,
                          "description": "Thread identity attributed to the opnum's gadget edges: " + _IMPERSONATION_DESC},
        "strips_remote_path": {"type": "boolean",
                               "description": "True when the opnum only reaches UNC-capable sinks behind a "
                               "remote-path-stripping guard (no un-stripped gadget edge)."},
        "path_params": {"type": "array", "maxItems": MAX_PARAMS, "items": {"type": "string"},
                        "description": "Names of the opnum's path-bearing parameters."},
        "handle_params": {"type": "array", "maxItems": MAX_PARAMS, "items": {"type": "string"},
                          "description": "Names of the opnum's system/context-handle parameters."},
        "params": {"type": "array", "maxItems": MAX_PARAMS, "items": _PARAM_OUT,
                   "description": "Every classified parameter of the opnum."},
        "coercion_edges": {"type": "array", "maxItems": MAX_REACHES, "items": _EDGE_OUT,
                           "description": "Path-bearing parameter edges that reach a UNC-capable sink with no "
                           "remote-path stripping: the gadget evidence."},
        "stripped_edges": {"type": "array", "maxItems": MAX_REACHES, "items": _EDGE_OUT,
                           "description": "Path-bearing edges to a UNC-capable sink where a "
                           "PathIsUNC/canonicalization guard strips the remote path before the sink."},
        "other_reaches": {"type": "array", "maxItems": MAX_REACHES, "items": _EDGE_OUT,
                          "description": "Reaches that are not path-bearing coercion edges (non-path parameter, "
                          "non-UNC-capable sink, or a parameter not matched to this opnum)."},
        "reasons": {"type": "array", "maxItems": MAX_REASONS, "items": {"type": "string"},
                    "description": "Short human-readable sentences explaining the verdict."},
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
