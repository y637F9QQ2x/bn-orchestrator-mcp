"""Adapter for the wire-identity-trust plugin (Wire-Identity Trust Flagger): bn_analysis and none tools.

The plugin core composes Binary Ninja analysis facts into one named research artifact: a handler makes an
authorization decision whose operand traces to a wire-supplied identity (an [in] PID/SID/string/handle, an
RpcServerInqCallAttributes ClientPID, a GetNamedPipeClientProcessId result or a request-buffer field) AND no
impersonation of the caller token reaches the decision site - the confused-deputy tell (CWE-807, CWE-290,
CWE-441).  The core never parses raw bytes; every tool is bn_analysis (the caller supplies the backward slice
and the call graph from Binary Ninja) or none (classify supplied source-kind or API names, list the reference
table).  There is no raw_bytes tool.

Four tools expose the core:

* ``wire-identity-trust.flag`` (bn_analysis): the full verdict for one handler from a backward slice of the
  authorization-decision operand plus the impersonation sites on the deciding path
  (``core.verdict.flag`` over ``core.slice.analyze_slice``).
* ``wire-identity-trust.classify_calls`` (bn_analysis): the coarse in-view screen - classify a handler's
  callee names into wire-source and impersonation APIs and return a conservative screen verdict
  (``core.apis`` + ``core.verdict.flag``).
* ``wire-identity-trust.classify_sources`` (none): classify supplied source-kind names into wire, local or
  unknown (``core.sources.classify``).
* ``wire-identity-trust.list_source_kinds`` (none): the recognized source-kind reference table
  (``core.sources.canonical_kinds``).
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
)

PLUGIN_ID = "wire-identity-trust"
PACKAGE = "wire_identity_trust"

#: More slice nodes than a model can relay in one call; far below the core's own 100,000-node cap
#: (core.slice.MAX_SLICE_NODES), so a verdict from this adapter is never withheld for a truncated slice.
MAX_SLICE_NODES = 20_000
#: Most impersonation sites accepted and reflected; far below the core's 100,000 cap
#: (core.verdict.MAX_IMPERSONATION_SITES).  The list is capped (not paginated): the paginated list is the
#: wire sources, which is the per-handler research output.
MAX_IMPERSONATION_SITES = 2_000
#: Most callee names the coarse screen accepts for one handler.
MAX_CALLS = 20_000
#: Most source-kind names classify_sources labels in one call.
MAX_KINDS = 1_000
#: Longest identifier (node label, API name, source kind) accepted.
MAX_NAME_CHARS = 1_024
#: Upper bound on the fixed reference table (core.sources has 11 canonical kinds today).
MAX_SOURCE_KINDS = 64

# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

_ADDR_OUT = {"type": ["string", "null"]}
_STR = {"type": "string"}

#: The verdict/screen confidence taxonomy (core.verdict._confidence): the complete closed value set.
_CONFIDENCE = {
    "enum": ["high", "medium", "low", "n/a", "indeterminate"],
    "description": "Strength of the verdict: high/medium/low when a wire-identity-trusted verdict fires, "
    "medium for an impersonation-guarded verdict, n/a for no-wire-identity, and indeterminate when a hard cap "
    "truncated data the verdict depends on and the call was withheld.",
}


def _page(items_schema: dict) -> dict:
    """The uniform envelope page shape (see bn_orchestrator.envelope.page) with a typed ``items`` array."""
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {
            "items": {"type": "array", "items": items_schema,
                      "description": "The items on this page (see the item schema for each item's fields)."},
            "total": {"type": "integer", "minimum": 0,
                      "description": "Total number of items across all pages."},
            "offset": {"type": "integer", "minimum": 0,
                       "description": "Index of the first item on this page."},
            "limit": {"type": "integer", "minimum": 1,
                      "description": "Maximum number of items this page can hold."},
            "returned": {"type": "integer", "minimum": 0,
                         "description": "Number of items actually on this page."},
            "truncated": {"type": "boolean",
                          "description": "True when items outside this page exist (before offset or after it)."},
            "next_offset": {"type": ["integer", "null"], "minimum": 0,
                            "description": "Offset to request the next page, or null when this is the last page."},
        },
    }

_SOURCE_OUT = {
    "type": ["object", "null"],
    "required": ["node", "kind", "category", "severity", "label", "addr", "detail", "is_wire"],
    "properties": {
        "node": _STR,
        "kind": _STR,
        "category": {"enum": ["wire", "local", "unknown"]},
        "severity": {"type": "integer", "minimum": 0, "maximum": 5},
        "label": _STR,
        "addr": dict(_ADDR_OUT),
        "detail": _STR,
        "is_wire": {"type": "boolean"},
    },
}

_IMPERSONATION_OUT = {
    "type": "object",
    "required": ["api", "addr", "on_path"],
    "properties": {"api": _STR, "addr": dict(_ADDR_OUT), "on_path": {"type": "boolean"}},
}

SLICE_NODE_SCHEMA = object_schema(
    {
        "node": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_CHARS,
            "description": "Identifier of this slice node (a variable, parameter or call result). From Binary "
            "Ninja: the node label of bn_backward_slice.",
        },
        "source_kind": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_CHARS,
            "description": "How this node's value originates, named for classification: a wire source such as "
            "in_pid, in_sid, in_string, in_handle, client_pid, named_pipe_client_pid or buffer_field; a local "
            "source such as impersonation_token, server_identity, kernel_verified, constant or local_var; or any "
            "other string (treated as unknown). Many spellings are accepted (see list_source_kinds).",
        },
        "addr": address_schema("Address of this node (optional)."),
        "decision": {
            "type": "boolean",
            "description": "Optional: true marks this node as the authorization-decision site when "
            "authz_decision_site is not given separately.",
        },
    },
    ["node", "source_kind"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "authz_slice": {
            "type": "array",
            "maxItems": MAX_SLICE_NODES,
            "description": "The backward slice of the operand that drives the authorization decision, one node "
            "per entry. From Binary Ninja: run bn_backward_slice on the decision operand and map each node to "
            "{node: its label, source_kind: how its value originates, addr: its address}. Every node is something "
            "the operand can depend on; the tool reports whether any is a wire-supplied identity.",
            "items": SLICE_NODE_SCHEMA,
        },
        "authz_decision_site": object_schema(
            {
                "node": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS,
                         "description": "Label of the decision site (optional)."},
                "addr": address_schema("Address of the decision site (optional)."),
            },
            [],
            description="Optional: the authorization-decision site the slice is rooted at. When omitted, a slice "
            "node flagged decision is used, else the first node.",
        ),
        "impersonation_sites": {
            "type": "array",
            "maxItems": MAX_IMPERSONATION_SITES,
            "description": "Client-impersonation calls on the handler's deciding path, one per entry. From Binary "
            "Ninja: for each impersonation call (RpcImpersonateClient, CoImpersonateClient, "
            "ImpersonateNamedPipeClient, ...) reached on the path to the decision, add {api: its name, addr: its "
            "address, on_path: whether it lies on the deciding path}. A site whose on_path is omitted is treated "
            "as off-path (conservative).",
            "items": object_schema(
                {
                    "api": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS,
                            "description": "Name of the impersonation API."},
                    "addr": address_schema("Address of the call (optional)."),
                    "on_path": {"type": "boolean",
                                "description": "Whether the call lies on the deciding path (optional; default "
                                "false, the conservative reading)."},
                },
                [],
            ),
        },
        "handler": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_CHARS,
            "description": "Name of the handler the verdict is about (optional label).",
        },
        "handler_addr": address_schema("Start address of the handler (optional label)."),
    },
    ["authz_slice"],
    description="The backward slice and impersonation sites for one handler, obtained from Binary Ninja.",
)

CALLS_ANALYSIS_SCHEMA = object_schema(
    {
        "calls": {
            "type": "array",
            "maxItems": MAX_CALLS,
            "description": "The functions the handler calls, one per entry. From Binary Ninja: for the handler "
            "function, bn_callees as {name: the callee's name, address: its start}. The screen classifies each "
            "name into a wire-source or impersonation API.",
            "items": object_schema(
                {
                    "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS,
                             "description": "Name of the called function (decoration such as __imp_ is stripped "
                             "before matching)."},
                    "address": address_schema("Start address of the callee (optional)."),
                },
                ["name"],
            ),
        },
        "handler": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_CHARS,
            "description": "Name of the handler being screened (optional label). From bn_functions.",
        },
        "handler_addr": address_schema("Start address of the handler (optional label)."),
    },
    ["calls"],
    description="The handler's call graph (callee names) obtained from Binary Ninja.",
)

_VERDICT_FIELDS = {
    "handler": _STR,
    "handler_addr": dict(_ADDR_OUT),
    "verdict": {"enum": ["wire-identity-trusted", "impersonation-guarded", "no-wire-identity",
                         "indeterminate-truncated"]},
    "summary": _STR,
    "confidence": dict(_CONFIDENCE),
    "flagged": {"type": "boolean"},
    "indeterminate": {"type": "boolean"},
    "cwe": {"type": "array", "maxItems": 16, "items": _STR},
    "wire_identity_source": _SOURCE_OUT,
    "authz_decision_site": {
        "type": ["object", "null"],
        "required": ["node", "addr"],
        "properties": {"node": {"type": ["string", "null"]}, "addr": dict(_ADDR_OUT)},
    },
    "impersonation_present": {"type": "boolean"},
    "impersonation_present_anywhere": {"type": "boolean"},
    "impersonation_sites_truncated": {"type": "boolean"},
    "slice": {
        "type": "object",
        "required": ["total_nodes", "classified_nodes", "wire_count", "local_count", "unknown_count", "truncated"],
        "properties": {
            "total_nodes": {"type": "integer", "minimum": 0},
            "classified_nodes": {"type": "integer", "minimum": 0},
            "wire_count": {"type": "integer", "minimum": 0},
            "local_count": {"type": "integer", "minimum": 0},
            "unknown_count": {"type": "integer", "minimum": 0},
            "truncated": {"type": "boolean"},
        },
    },
    "wire_sources": _page(_SOURCE_OUT),
    "impersonation_sites": {"type": "array", "maxItems": MAX_IMPERSONATION_SITES, "items": _IMPERSONATION_OUT},
}

FLAG_DATA_SCHEMA = {"type": "object", "required": sorted(_VERDICT_FIELDS), "properties": _VERDICT_FIELDS}

_WIRE_CALL_OUT = {
    "type": "object",
    "required": ["name", "source_kind", "addr"],
    "properties": {
        "name": dict(_STR, description="Name of the called function classified as a wire source."),
        "source_kind": dict(_STR, description="The wire-source kind the call was classified as (for example "
                            "client_pid, named_pipe_client_pid)."),
        "addr": dict(_ADDR_OUT, description="Address of the call site as a 0x hex string, or null when the "
                     "caller supplied none."),
    },
}

CLASSIFY_CALLS_DATA_SCHEMA = {
    "type": "object",
    "required": ["handler", "handler_addr", "wire_source_calls", "impersonation_calls", "screen_verdict",
                 "summary", "confidence", "flagged", "impersonation_present"],
    "properties": {
        "handler": _STR,
        "handler_addr": dict(_ADDR_OUT),
        "wire_source_calls": _page(_WIRE_CALL_OUT),
        "impersonation_calls": {
            "type": "array",
            "maxItems": MAX_CALLS,
            "items": {
                "type": "object",
                "required": ["name", "addr"],
                "properties": {"name": _STR, "addr": dict(_ADDR_OUT)},
            },
        },
        "screen_verdict": {"enum": ["wire-identity-trusted", "impersonation-guarded", "no-wire-identity",
                                    "indeterminate-truncated"]},
        "summary": _STR,
        "confidence": dict(_CONFIDENCE),
        "flagged": {"type": "boolean"},
        "impersonation_present": {"type": "boolean"},
    },
}

_KIND_OUT = {
    "type": "object",
    "required": ["input", "kind", "category", "severity", "label", "is_wire", "detail"],
    "properties": {
        "input": _STR,
        "kind": _STR,
        "category": {"enum": ["wire", "local", "unknown"]},
        "severity": {"type": "integer", "minimum": 0, "maximum": 5},
        "label": _STR,
        "is_wire": {"type": "boolean"},
        "detail": _STR,
    },
}

CLASSIFY_SOURCES_DATA_SCHEMA = {
    "type": "object",
    "required": ["classified", "wire_count", "local_count", "unknown_count"],
    "properties": {
        "classified": _page(_KIND_OUT),
        "wire_count": {"type": "integer", "minimum": 0},
        "local_count": {"type": "integer", "minimum": 0},
        "unknown_count": {"type": "integer", "minimum": 0},
    },
}

_REFERENCE_KIND = {
    "type": "object",
    "required": ["kind", "category", "severity", "label", "is_wire", "detail"],
    "properties": {
        "kind": _STR,
        "category": {"enum": ["wire", "local", "unknown"]},
        "severity": {"type": "integer", "minimum": 0, "maximum": 5},
        "label": _STR,
        "is_wire": {"type": "boolean"},
        "detail": _STR,
    },
}

LIST_SOURCE_KINDS_DATA_SCHEMA = {
    "type": "object",
    "required": ["category", "count", "kinds"],
    "properties": {
        "category": {"enum": ["all", "wire", "local"]},
        "count": {"type": "integer", "minimum": 0},
        "kinds": {"type": "array", "maxItems": MAX_SOURCE_KINDS, "items": _REFERENCE_KIND},
    },
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _hex(value: Optional[int]) -> Optional[str]:
    return None if value is None else hex_address(value)


def _source_out(node: Any) -> Optional[Dict[str, Any]]:
    """A slice node curated as output, or ``None`` when there is no node."""
    if node is None:
        return None
    source = node.source
    return {
        "node": node.node,
        "kind": source.kind,
        "category": source.category,
        "severity": source.severity,
        "label": source.label,
        "addr": _hex(node.addr),
        "detail": source.detail,
        "is_wire": source.is_wire,
    }


def _run_verdict(verdict_mod: Any, data: Dict[str, Any], ctx: CallContext) -> Any:
    """Call ``core.verdict.flag`` with cancellation, mapping its exceptions to the contract's."""
    try:
        return verdict_mod.flag(data, should_cancel=ctx.should_stop)
    except verdict_mod.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except verdict_mod.ParseError as exc:
        raise InputError(f"the supplied handler facts are malformed: {exc}") from None


def _verdict_data(verdict: Any, report_mod: Any, ctx: CallContext, offset: int, limit: int) -> Dict[str, Any]:
    """Build the flag tool's result from a Verdict, paginating the wire sources."""
    analysis = verdict.slice
    wire_sources = [_source_out(node) for node in analysis.wire_sources]
    decision = None
    if verdict.decision_node is not None or verdict.decision_addr is not None:
        decision = {"node": verdict.decision_node, "addr": _hex(verdict.decision_addr)}
    return {
        "handler": verdict.handler,
        "handler_addr": _hex(verdict.handler_addr),
        "verdict": verdict.verdict,
        "summary": report_mod.verdict_summary(verdict.verdict),
        "confidence": verdict.confidence,
        "flagged": verdict.flagged,
        "indeterminate": verdict.indeterminate,
        "cwe": list(verdict.cwe),
        "wire_identity_source": _source_out(verdict.wire_source),
        "authz_decision_site": decision,
        "impersonation_present": verdict.impersonation_present,
        "impersonation_present_anywhere": verdict.impersonation_anywhere,
        "impersonation_sites_truncated": verdict.impersonation_truncated,
        "slice": {
            "total_nodes": analysis.total_nodes,
            "classified_nodes": len(analysis.nodes),
            "wire_count": len(analysis.wire_sources),
            "local_count": len(analysis.local_sources),
            "unknown_count": len(analysis.unknown_sources),
            "truncated": analysis.truncated,
        },
        "wire_sources": ctx.page(wire_sources, offset, limit),
        "impersonation_sites": [{"api": site.api, "addr": _hex(site.addr), "on_path": site.on_path}
                                for site in verdict.impersonation_sites],
    }


# ---------------------------------------------------------------------------
# wire-identity-trust.flag
# ---------------------------------------------------------------------------


def _flag(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    verdict_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "verdict")
    report_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    verdict = _run_verdict(verdict_mod, args["analysis"], ctx)
    data = _verdict_data(verdict, report_mod, ctx, args["offset"], args["limit"])
    return ToolResult(data, warnings=list(verdict.warnings))


# ---------------------------------------------------------------------------
# wire-identity-trust.classify_calls
# ---------------------------------------------------------------------------


def _classify_calls(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    apis = ctx.import_core(PLUGIN_ID, PACKAGE, "apis")
    facts = ctx.import_core(PLUGIN_ID, PACKAGE, "facts")
    verdict_core = ctx.import_core(PLUGIN_ID, PACKAGE, "verdict")
    report_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    analysis = args["analysis"]
    raw_handler = analysis.get("handler")
    handler = raw_handler.strip() if isinstance(raw_handler, str) and raw_handler.strip() else "handler"
    handler_addr = analysis.get("handler_addr")

    authz_slice: List[Dict[str, Any]] = []
    impersonation_sites: List[Dict[str, Any]] = []
    wire_calls: List[Dict[str, Any]] = []
    impersonation_calls: List[Dict[str, Any]] = []
    seen = set()
    for index, call in enumerate(analysis["calls"]):
        if index % 1024 == 0:
            ctx.check()
        name = call["name"]
        key = apis.normalize_api(name)
        if not key or key in seen:
            continue
        seen.add(key)
        addr_raw = call.get("address")
        addr_hex = _hex(facts.as_address(addr_raw))
        kind = apis.wire_source_api(name)
        if kind is not None:
            authz_slice.append({"node": name, "source_kind": kind, "addr": addr_raw})
            wire_calls.append({"name": name, "source_kind": kind, "addr": addr_hex})
        elif apis.impersonation_api(name):
            # The in-view screen cannot prove which path a call lies on, so a present impersonation call is
            # reported as on-path (conservative: it suppresses the flag), exactly as the plugin's screen does.
            impersonation_sites.append({"api": name, "addr": addr_raw, "on_path": True})
            impersonation_calls.append({"name": name, "addr": addr_hex})

    handler_facts = {
        "handler": handler,
        "handler_addr": handler_addr,
        "authz_decision_site": {"node": handler, "addr": handler_addr},
        "authz_slice": authz_slice,
        "impersonation_sites": impersonation_sites,
    }
    verdict = _run_verdict(verdict_core, handler_facts, ctx)
    if not wire_calls:
        ctx.warn("no wire-source API call was found in the supplied call graph; the screen sees only the two "
                 "call-graph tells (RpcServerInqCallAttributes, GetNamedPipeClientProcessId). Feed a real "
                 "backward slice to wire-identity-trust.flag for a path-precise verdict.")
    else:
        ctx.warn("this is the coarse in-view screen: impersonation calls are assumed on-path and a wire source "
                 "is inferred from the call graph only. Confirm with wire-identity-trust.flag over a backward "
                 "slice of the decision operand.")
    data = {
        "handler": verdict.handler,
        "handler_addr": _hex(verdict.handler_addr),
        "wire_source_calls": ctx.page(wire_calls, args["offset"], args["limit"]),
        "impersonation_calls": impersonation_calls,
        "screen_verdict": verdict.verdict,
        "summary": report_mod.verdict_summary(verdict.verdict),
        "confidence": verdict.confidence,
        "flagged": verdict.flagged,
        "impersonation_present": verdict.impersonation_present,
    }
    return ToolResult(data, warnings=list(verdict.warnings))


# ---------------------------------------------------------------------------
# wire-identity-trust.classify_sources
# ---------------------------------------------------------------------------


def _classify_sources(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    sources = ctx.import_core(PLUGIN_ID, PACKAGE, "sources")
    classified: List[Dict[str, Any]] = []
    counts = {"wire": 0, "local": 0, "unknown": 0}
    for index, raw in enumerate(args["kinds"]):
        if index % 1024 == 0:
            ctx.check()
        kind = sources.classify(raw)
        counts[kind.category] += 1
        classified.append({
            "input": raw,
            "kind": kind.kind,
            "category": kind.category,
            "severity": kind.severity,
            "label": kind.label,
            "is_wire": kind.is_wire,
            "detail": kind.detail,
        })
    return {
        "classified": ctx.page(classified, args["offset"], args["limit"]),
        "wire_count": counts["wire"],
        "local_count": counts["local"],
        "unknown_count": counts["unknown"],
    }


# ---------------------------------------------------------------------------
# wire-identity-trust.list_source_kinds
# ---------------------------------------------------------------------------


def _list_source_kinds(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    sources = ctx.import_core(PLUGIN_ID, PACKAGE, "sources")
    category = args["category"]
    if category == "wire":
        kinds = sources.wire_kinds()
    elif category == "local":
        kinds = sources.local_kinds()
    else:
        kinds = sources.canonical_kinds()
    rows = [{"kind": kind.kind, "category": kind.category, "severity": kind.severity, "label": kind.label,
             "is_wire": kind.is_wire, "detail": kind.detail} for kind in kinds]
    return {"category": category, "count": len(rows), "kinds": rows}


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="wire-identity-trust.flag",
        title="Flag a handler that trusts a wire-supplied caller identity",
        description=(
            "Decide whether one handler trusts a wire-supplied identity in an authorization decision without "
            "impersonating the caller - the confused-deputy tell (CWE-807, CWE-290, CWE-441). Takes the backward "
            "slice of the decision operand and the impersonation sites on the deciding path, both from Binary "
            "Ninja. Returns the verdict (wire-identity-trusted, impersonation-guarded, no-wire-identity or "
            "indeterminate-truncated), the strongest wire source found, the decision site, whether impersonation "
            "reaches it, the slice breakdown and a page of the wire sources. The verdict is relative to the "
            "supplied data: calls or nodes missing from the slice can hide a source or a guard."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_backward_slice", "bn_callees", "bn_call_paths"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first wire source to return."),
                "limit": limit_schema(100, 1000, "Most wire sources to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_flag,
        data_schema=FLAG_DATA_SCHEMA,
    ),
    define_tool(
        name="wire-identity-trust.classify_calls",
        title="Classify a handler's identity-related API calls",
        description=(
            "Run the coarse in-view screen for one handler: classify the names of the functions it calls into "
            "wire-source APIs (RpcServerInqCallAttributes, GetNamedPipeClientProcessId) and client-impersonation "
            "APIs (RpcImpersonateClient, CoImpersonateClient, ImpersonateNamedPipeClient and the like), then "
            "report a conservative screen verdict. An impersonation call is assumed to lie on the deciding path "
            "(it suppresses the flag), because the call graph alone cannot prove the path. Returns the wire-source "
            "and impersonation calls found and the screen verdict. Use wire-identity-trust.flag over a backward "
            "slice for a path-precise verdict."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_callees", "bn_functions"],
        input_schema=object_schema(
            {
                "analysis": CALLS_ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first wire-source call to return."),
                "limit": limit_schema(100, 1000, "Most wire-source calls to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_classify_calls,
        data_schema=CLASSIFY_CALLS_DATA_SCHEMA,
    ),
    define_tool(
        name="wire-identity-trust.classify_sources",
        title="Classify authorization source-kind names as wire or local",
        description=(
            "Classify supplied source-kind names into wire-supplied, local or unknown, with the severity and "
            "reason the plugin assigns each. A wire source is caller-controlled (an [in] PID/SID/string/handle, a "
            "ClientPID, a named-pipe client PID, a request-buffer field); a local source is not (an impersonated "
            "caller token, the server's own identity, a kernel-verified identity, a constant). Many spellings and "
            "decorated API names are accepted. Returns a page of classifications and the wire/local/unknown "
            "counts."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "kinds": {
                    "type": "array",
                    "maxItems": MAX_KINDS,
                    "description": "The source-kind names to classify (for example in_pid, ClientPID, "
                    "GetNamedPipeClientProcessId, impersonation_token, a raw node label).",
                    "items": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS},
                },
                "offset": offset_schema("Index of the first classification to return."),
                "limit": limit_schema(100, 1000, "Most classifications to return (default 100)."),
            },
            ["kinds"],
        ),
        impl=_classify_sources,
        data_schema=CLASSIFY_SOURCES_DATA_SCHEMA,
    ),
    define_tool(
        name="wire-identity-trust.list_source_kinds",
        title="List the recognized wire-identity source kinds",
        description=(
            "List the source kinds the plugin recognizes - the reference table behind the classification: the "
            "canonical name, category (wire, local), severity (1 weakest wire tell to 5 strongest) and the reason "
            "each is or is not caller-controlled. Filter to wire or local kinds, or list all."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "category": {
                    "enum": ["all", "wire", "local"],
                    "default": "all",
                    "description": "Which kinds to list: all (default), only wire-supplied, or only local.",
                },
            },
            [],
        ),
        impl=_list_source_kinds,
        data_schema=LIST_SOURCE_KINDS_DATA_SCHEMA,
    ),
]
