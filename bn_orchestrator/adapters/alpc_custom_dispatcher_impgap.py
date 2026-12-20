"""Adapter for the alpc-custom-dispatcher-impgap plugin (Custom ALPC Dispatcher Impersonation Gap): a bn_analysis tool.

The plugin names one undocumented post-exploitation surface by composition over
facts a caller read from Binary Ninja: a bespoke ALPC receive loop (a function
that creates or accepts a server port and waits on it), outside the MIDL/NDR
dispatch path, that forward-reaches a privileged-action sink (process creation,
service control, module load, filesystem or registry) with no client-impersonation
call dominating the sink - so the action runs as the server's own (often SYSTEM)
identity for any caller (the confused-deputy impersonation gap). The four inputs
per candidate function are the ALPC/NDR API set, the NDR-path membership flag, the
forward-reach to each sink and the impersonation dominator facts; the core parses
no bytes and reads no file.

The core cannot derive any of those facts from the bytes: the ALPC and NDR API
set comes from the callee names, the NDR-path flag from the call graph, the
forward-reach from the dataflow slice and the dominator fact from control flow. So
this is a ``bn_analysis`` tool: the caller supplies the structured facts and the
core composes the per-dispatcher verdict, never from the file. Addresses are
accepted as an integer or a decimal/``0x`` hex string (a kernel address exceeds the
JSON-safe integer range) and returned as ``0x`` hex strings.

One tool exposes the core:

* ``alpc-custom-dispatcher-impgap.scan`` (bn_analysis): audit every candidate
  dispatcher of one module and return a per-dispatcher impersonation-gap verdict
  (``core.analyze_module`` -> ``core.Report``).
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

PLUGIN_ID = "alpc-custom-dispatcher-impgap"
PACKAGE = "alpc_custom_dispatcher_impgap"

#: Bounds sized for what a model relays in one call, each well below the core's own caps
#: (model.Limits: 65536 dispatchers, 8192 reach edges, 4096 APIs, 4096 impersonation calls, 4096 name
#: characters); the core still re-caps and records "at least N" if a list is larger.
MAX_DISPATCHERS = 4096
MAX_APIS = 1024
MAX_IMP_CALLS = 1024
MAX_REACHES = 2048
MAX_NAME = 1024

#: Output caps, taken from the core's own hard limits so a curated row can never overflow the data_schema.
MAX_APIS_OUT = 4096      # model.Limits.max_apis
MAX_IMP_OUT = 4096       # model.Limits.max_imp_calls
MAX_REACHES_OUT = 8192   # model.Limits.max_reaches
MAX_REASONS_OUT = 16     # the core emits a small fixed set of reasons per row

#: The core's fixed vocabularies (model.py), repeated here for the schemas (the core is imported lazily).
VERDICTS = [
    "impersonation-gap",
    "likely-gap",
    "impersonation-dominated",
    "unresolved-dispatch",
    "ndr-dispatch",
    "no-privileged-sink",
    "not-a-dispatcher",
]
DISPATCHER_KINDS = ["custom", "ndr", "none"]
SINK_KINDS = ["process", "service", "module", "filesystem", "registry", "other"]
DOMINATIONS = ["undominated", "dominated", "unknown"]

# ---------------------------------------------------------------------------
# input schema
# ---------------------------------------------------------------------------

_NAME_IN = {"type": "string", "maxLength": MAX_NAME}
#: A dominator fact the caller may state as a boolean, a canonical word or a free-text note.
_IMP_FACT_IN = {"type": ["string", "boolean"], "maxLength": MAX_NAME}

EDGE_ITEM = object_schema(
    {
        "sink": {
            "type": "string",
            "maxLength": MAX_NAME,
            "description": "Name of the sink the received message reaches (CreateProcessW, StartService, "
            "LoadLibraryW, CreateFileW, RegSetValueEx, ...). From Binary Ninja: the sink name of the "
            "bn_forward_reach / bn_sinks edge. The analyzer folds it to a privileged family.",
        },
        "source": {
            "type": "string",
            "maxLength": MAX_NAME,
            "description": "Name of the message field or parameter the sink argument derives from "
            "(bn_interproc_slice). Optional.",
        },
        "sink_kind": {
            "enum": SINK_KINDS,
            "description": "Override the sink family when the name is not in the built-in table: process, "
            "service, module, filesystem, registry or other. Optional.",
        },
        "impersonation": {
            **_IMP_FACT_IN,
            "description": "Whether a client-impersonation call dominates this sink (bn_dominators): true or "
            "'dominated', false or 'undominated', or a free-text note; omitted falls back to the dispatcher's "
            "impersonation_dominates, then to unknown. Optional.",
        },
    },
    ["sink"],
)

DISPATCHER_ITEM = object_schema(
    {
        "function": {**_NAME_IN, "description": "Name of the candidate function (bn_functions). Optional label."},
        "address": address_schema("Start address of the candidate function (bn_functions). Optional."),
        "alpc_apis": {
            "type": "array",
            "maxItems": MAX_APIS,
            "items": _NAME_IN,
            "description": "Every ALPC/NDR API the function calls, one per entry (folded base names accepted). "
            "From Binary Ninja: the callee names of bn_callees. The analyzer reads the server-port APIs "
            "(NtAlpcCreatePort / NtAlpcAcceptConnectPort), the receive API (NtAlpcSendWaitReceivePort) and the "
            "excluded MIDL/NDR dispatcher (NdrServerCall2) out of this set. Optional.",
        },
        "forward_reach": {
            "type": "array",
            "maxItems": MAX_REACHES,
            "items": EDGE_ITEM,
            "description": "The forward-reach from the received ALPC message to each privileged-action sink, one "
            "edge per entry. From Binary Ninja: bn_forward_reach / bn_sinks / bn_interproc_slice from the message "
            "consumption to the sink. Optional; without it a bespoke dispatcher is reported unresolved.",
        },
        "impersonation_calls": {
            "type": "array",
            "maxItems": MAX_IMP_CALLS,
            "items": _NAME_IN,
            "description": "Client-impersonation primitives named in the handler (NtAlpcImpersonateClientOfPort, "
            "RpcImpersonateClient, CoImpersonateClient, ImpersonateNamedPipeClient, ...), for the report. From "
            "bn_callees. Optional.",
        },
        "ndr_callers": {
            "type": "array",
            "maxItems": MAX_APIS,
            "items": _NAME_IN,
            "description": "Names of functions that reach this handler, used to exclude the MIDL/NDR path when one "
            "is an NdrServerCall. From bn_callers. Optional.",
        },
        "creates_port": {
            "type": "boolean",
            "description": "Override: true when the function creates or accepts an ALPC server port, if the "
            "alpc_apis set does not name it. Optional.",
        },
        "receive_loop": {
            "type": "boolean",
            "description": "Override: true when the function waits on and receives from the ALPC port, if the "
            "alpc_apis set does not name it. Optional.",
        },
        "in_ndr_path": {
            "type": "boolean",
            "description": "True when the handler is reached through rpcrt4!NdrServerCall2 (the standard MIDL/NDR "
            "server, excluded from the bespoke-dispatcher surface). From bn_call_paths / bn_callers. Optional.",
        },
        "impersonation_dominates": {
            **_IMP_FACT_IN,
            "description": "The per-dispatcher default dominator fact used for an edge that states none: true or "
            "'dominated' (a client-impersonation call dominates the sinks), false or 'undominated' (none does, so "
            "the server acts as itself), or a free-text note; anything else is unknown. From bn_dominators. "
            "Optional.",
        },
    },
    [],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "module": {
            **_NAME_IN,
            "description": "Name of the module being audited (the binary name). Optional label.",
        },
        "dispatchers": {
            "type": "array",
            "maxItems": MAX_DISPATCHERS,
            "items": DISPATCHER_ITEM,
            "description": "The candidate functions to audit, one entry each, from the functions that call an ALPC "
            "server-port or receive API (bn_functions + bn_callees). Optional; an empty list yields an empty "
            "report.",
        },
    },
    [],
    description="One module's candidate ALPC dispatchers with their ALPC/NDR API sets, forward-reach to sinks and "
    "impersonation dominator facts, read from Binary Ninja.",
)

# ---------------------------------------------------------------------------
# output schema
# ---------------------------------------------------------------------------

_STR_OR_NULL = {"type": ["string", "null"]}
_HEXADDR_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}

EDGE_OUT = {
    "type": "object",
    "required": ["source", "sink", "sink_kind", "privileged", "domination"],
    "properties": {
        "source": dict(_STR_OR_NULL),
        "sink": dict(_STR_OR_NULL),
        "sink_kind": {"enum": SINK_KINDS},
        "privileged": {"type": "boolean"},
        "domination": {"enum": DOMINATIONS},
    },
}

ROW_OUT = {
    "type": "object",
    "required": ["function", "address", "verdict", "score", "is_gap", "kind", "creates_port", "has_receive_loop",
                 "in_ndr_path", "worst_sink", "alpc_apis", "impersonation_calls", "gap_edges", "unresolved_edges",
                 "guarded_edges", "other_reaches", "reasons"],
    "properties": {
        "function": dict(_STR_OR_NULL),
        "address": dict(_HEXADDR_OR_NULL),
        "verdict": {"enum": VERDICTS},
        "score": {"type": "integer", "minimum": 0},
        "is_gap": {"type": "boolean"},
        "kind": {"enum": DISPATCHER_KINDS},
        "creates_port": {"type": "boolean"},
        "has_receive_loop": {"type": "boolean"},
        "in_ndr_path": {"type": "boolean"},
        "worst_sink": {"type": ["string", "null"], "enum": SINK_KINDS + [None]},
        "alpc_apis": {"type": "array", "maxItems": MAX_APIS_OUT, "items": {"type": "string"}},
        "impersonation_calls": {"type": "array", "maxItems": MAX_IMP_OUT, "items": {"type": "string"}},
        "gap_edges": {"type": "array", "maxItems": MAX_REACHES_OUT, "items": EDGE_OUT},
        "unresolved_edges": {"type": "array", "maxItems": MAX_REACHES_OUT, "items": EDGE_OUT},
        "guarded_edges": {"type": "array", "maxItems": MAX_REACHES_OUT, "items": EDGE_OUT},
        "other_reaches": {"type": "array", "maxItems": MAX_REACHES_OUT, "items": EDGE_OUT},
        "reasons": {"type": "array", "maxItems": MAX_REASONS_OUT, "items": {"type": "string"}},
    },
}

PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": ROW_OUT}, "total": {"type": "integer", "minimum": 0}},
}

DATA_SCHEMA = {
    "type": "object",
    "required": ["module", "dispatchers_seen", "dispatchers_analyzed", "gap_count", "counts", "gap_functions",
                 "rows", "truncated"],
    "properties": {
        "module": dict(_STR_OR_NULL),
        "dispatchers_seen": {"type": "integer", "minimum": 0},
        "dispatchers_analyzed": {"type": "integer", "minimum": 0},
        "gap_count": {"type": "integer", "minimum": 0},
        "counts": {
            "type": "object",
            "required": VERDICTS,
            "properties": {verdict: {"type": "integer", "minimum": 0} for verdict in VERDICTS},
        },
        "gap_functions": {"type": "array", "maxItems": MAX_DISPATCHERS, "items": {"type": "string"}},
        "rows": PAGE,
        "truncated": {"type": "boolean"},
    },
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _addr_out(value: Optional[int]) -> Optional[str]:
    """An address as a 0x hex string, or null when the row names no address."""
    return None if value is None else hex_address(value)


def _text_or_null(value: Any) -> Optional[str]:
    """A name as text, or null when the core left it empty (its absent convention)."""
    return value if isinstance(value, str) and value else None


def _edge_out(edge: Any) -> Dict[str, Any]:
    return {
        "source": _text_or_null(edge.source),
        "sink": _text_or_null(edge.sink),
        "sink_kind": edge.sink_kind.value,
        "privileged": edge.privileged,
        "domination": edge.domination.value,
    }


def _row_out(row: Any) -> Dict[str, Any]:
    return {
        "function": _text_or_null(row.function),
        "address": _addr_out(row.address),
        "verdict": row.verdict.value,
        "score": row.score,
        "is_gap": row.is_gap,
        "kind": row.kind.value,
        "creates_port": row.creates_port,
        "has_receive_loop": row.has_receive_loop,
        "in_ndr_path": row.in_ndr_path,
        "worst_sink": None if row.worst_sink is None else row.worst_sink.value,
        "alpc_apis": list(row.alpc_apis),
        "impersonation_calls": list(row.impersonation_calls),
        "gap_edges": [_edge_out(edge) for edge in row.gap_edges],
        "unresolved_edges": [_edge_out(edge) for edge in row.unresolved_edges],
        "guarded_edges": [_edge_out(edge) for edge in row.guarded_edges],
        "other_reaches": [_edge_out(edge) for edge in row.other_reaches],
        "reasons": list(row.reasons),
    }


def _row_label(row: Any) -> str:
    """A stable label for a gap function: its name, else its address, else an empty string."""
    if isinstance(row.function, str) and row.function:
        return row.function
    return hex_address(row.address) if row.address is not None else ""


# ---------------------------------------------------------------------------
# alpc-custom-dispatcher-impgap.scan
# ---------------------------------------------------------------------------


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)  # re-exports analyze_module, Report and DispatcherError
    ctx.check()
    module = args["analysis"]
    try:
        report = core.analyze_module(
            module,
            treat_unknown_as_gap=args["treat_unknown_as_gap"],
            should_cancel=ctx.should_stop,
        )
    except core.DispatcherError as exc:  # the caller supplied malformed facts; never analysis_failed
        raise InputError(f"the supplied dispatcher facts are malformed: {exc}") from None
    ctx.check()

    for warning in report.warnings:
        ctx.warn(warning)
    analyzed = len(report.rows)
    incomplete = report.truncated or analyzed < report.dispatchers_seen
    if incomplete:
        ctx.mark_truncated(
            f"only {analyzed} of at least {report.dispatchers_seen} candidate dispatchers were analyzed "
            "(input capped or the analysis was cancelled); more may exist"
        )

    # report_to_dict keeps input order; order by score (highest first) so the most dangerous rows page first,
    # breaking ties deterministically by name then address, matching the plugin's own report ordering.
    ordered = sorted(
        report.rows,
        key=lambda row: (-row.score, row.function or "", row.address if row.address is not None else -1),
    )
    counts: Dict[str, int] = {verdict: 0 for verdict in VERDICTS}
    for row in report.rows:
        counts[row.verdict.value] += 1
    gap_functions = [_row_label(row) for row in ordered if row.is_gap]
    rows = [_row_out(row) for row in ordered]

    data = {
        "module": _text_or_null(report.module),
        "dispatchers_seen": report.dispatchers_seen,
        "dispatchers_analyzed": analyzed,
        "gap_count": len(gap_functions),
        "counts": counts,
        "gap_functions": gap_functions,
        "rows": ctx.page(rows, args["offset"], args["limit"]),
        "truncated": incomplete,
    }
    if gap_functions:
        ctx.warn("the verdict is relative to the supplied data: ALPC/NDR APIs, forward-reach edges or dominator "
                 "facts missing from the analysis can hide a gap or a guard.")
    return ToolResult(data)


TOOLS = [
    define_tool(
        name="alpc-custom-dispatcher-impgap.scan",
        title="Audit custom ALPC dispatchers for an impersonation gap",
        description=(
            "Audit one module's bespoke ALPC server dispatchers for the impersonation gap: a custom ALPC receive "
            "loop (it creates or accepts a server port and waits on it), outside the MIDL/NDR dispatch path, that "
            "forward-reaches a privileged-action sink (process creation, service control, module load, filesystem "
            "or registry) with no client-impersonation call dominating the sink, so the action runs as the "
            "server's own (often SYSTEM) identity for any caller. Takes, per candidate function, its ALPC/NDR API "
            "set, the NDR-path flag, the forward-reach to each sink and the impersonation dominator facts, all "
            "from Binary Ninja. Returns one verdict per dispatcher (impersonation-gap, likely-gap, "
            "impersonation-dominated, unresolved-dispatch, ndr-dispatch, no-privileged-sink or not-a-dispatcher) "
            "with a score, the sink edges and the reasons, plus the per-verdict counts and the gap functions. "
            "Detection only: it names the vulnerable surface, it emits no exploit. The result is only as complete "
            "as the supplied data."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "bn_callees", "bn_forward_reach", "bn_sinks", "bn_dominators", "bn_call_paths"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "treat_unknown_as_gap": {
                    "type": "boolean",
                    "default": False,
                    "description": "When true, a reached privileged sink whose dominator fact is unresolved is "
                    "read as the dangerous (undominated) case, a conservative triage mode. Default false (such a "
                    "sink yields the likely-gap verdict instead).",
                },
                "offset": offset_schema("Index of the first dispatcher row to return (rows are ordered by score, "
                                        "highest first)."),
                "limit": limit_schema(50, 1000, "Most dispatcher rows to return (default 50)."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=DATA_SCHEMA,
    )
]
