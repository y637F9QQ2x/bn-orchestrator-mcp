"""Adapter for the ioctl-amm-pairing plugin (Access-Mode-Mismatch pairing): a bn_analysis tool.

The plugin's named research artifact is the Access-Mode-Mismatch Initiator x Receiver pairing table: it
pairs a forced-access-check file open (an Initiator: a call to IoCreateFile/IoCreateFileEx/ZwCreateFile/
FltCreateFile... whose Options mask forces the I/O-manager access check but omits OBJ_FORCE_ACCESS_CHECK)
with a create/IOCTL dispatch handler that branches on the requestor's previous mode yet never co-tests
SL_FORCE_ACCESS_CHECK (an unguarded Receiver), when a call path connects the two. That pairing is the chain
that turns a standard-user request into a SYSTEM-mode file operation (the CVE-2025-55680 class); a lone
Initiator or a lone unguarded Receiver is only a primitive.

The classifier runs over MLIL/HLIL facts a caller reads from Binary Ninja (call-site flag constants,
previous-mode reads, access-check guards, the call graph and reachability edges), so the single tool is a
``bn_analysis`` tool: the orchestrator never lifts, disassembles or guesses any of this from bytes. The
core (``ioctl_amm_pairing.core.analyze``) validates and bounds the supplied facts itself and reports a
truncated analysis honestly ("at least N"); this adapter only translates the supplied data into the shape
the core consumes and curates the result into bounded JSON.
"""

from __future__ import annotations

from typing import Any, Dict, List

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
    parse_address,
)

PLUGIN_ID = "ioctl-amm-pairing"
PACKAGE = "ioctl_amm_pairing"

# Schema caps, each at or below the core's own bounds (ioctl_amm_pairing.core.model.Limits), and sized for
# what a model can relay in one call. call_sites and prev_mode_refs are capped at the core's max_initiators
# and max_receivers so the found Initiators (one per distinct initiator-shaped call site) and Receivers (one
# per distinct previous-mode function) can never exceed the output caps below.
MAX_CALL_SITES = 4096  # core Limits.max_initiators
MAX_PREV_MODE_REFS = 4096  # core Limits.max_receivers
MAX_GUARDS = 4096
MAX_GRAPH_NODES = 50_000
MAX_EDGES_PER_NODE = 4096
MAX_REACHABILITY = 50_000
MAX_FLAGS_PER_SITE = 256  # core Limits.max_flags_per_site
MAX_NAME = 512  # core Limits.max_name_length
#: Output caps: an Initiator per distinct initiator-shaped call site, a Receiver per distinct previous-mode
#: function, so these equal the matching input caps and the lists never need capping at run time.
MAX_INITIATORS = MAX_CALL_SITES
MAX_RECEIVERS = MAX_PREV_MODE_REFS

NAME = {"type": "string", "minLength": 1, "maxLength": MAX_NAME}
HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}

CALL_SITE_ITEM = object_schema(
    {
        "func": dict(NAME, description="Name of the function that makes the open call (bn_functions)."),
        "callee": dict(NAME, description="Name of the open routine called, e.g. IoCreateFileEx, ZwCreateFile "
                       "(the call target from get_il / decompile_function)."),
        "flag_args": {
            "type": "array",
            "maxItems": MAX_FLAGS_PER_SITE,
            "items": address_schema("One observed flag constant (integer or 0x hex)."),
            "description": "The flag constants observed at the call site: the Options argument and the "
            "OBJECT_ATTRIBUTES.Attributes value (get_il / decompile_function). The classifier ORs them; "
            "IO_FORCE_ACCESS_CHECK (0x1) without OBJ_FORCE_ACCESS_CHECK (0x400) marks an Initiator.",
        },
    },
    ["func", "callee"],
)

PREV_MODE_ITEM = object_schema(
    {
        "func": dict(NAME, description="Name of the handler that reads the requestor's previous mode "
                     "(bn_functions)."),
        "addr": address_schema("Address of the Irp->RequestorMode / ExGetPreviousMode read (optional; "
                               "bn_il_search / get_il)."),
    },
    ["func"],
)

GUARD_ITEM = object_schema(
    {
        "func": dict(NAME, description="Name of the handler performing the bit test (bn_functions)."),
        "bit_tested": address_schema("The IO_STACK_LOCATION.Flags/Control bit tested (integer or 0x hex); "
                                     "a test of SL_FORCE_ACCESS_CHECK (0x1) marks the Receiver guarded "
                                     "(get_il / bn_il_search)."),
    },
    ["func", "bit_tested"],
)

REACHABILITY_ITEM = object_schema(
    {
        "from": dict(NAME, description="Source function of a reachability edge."),
        "to": dict(NAME, description="Target function of a reachability edge."),
    },
    ["from", "to"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "call_sites": {
            "type": "array",
            "maxItems": MAX_CALL_SITES,
            "items": CALL_SITE_ITEM,
            "description": "Resolved calls to NT file-open routines with the flag constants at each site. From "
            "decompile_function / get_il of each function that calls IoCreateFile(Ex), ZwCreateFile, NtCreateFile "
            "or FltCreateFile(Ex/Ex2): one {func, callee, flag_args} per call.",
        },
        "prev_mode_refs": {
            "type": "array",
            "maxItems": MAX_PREV_MODE_REFS,
            "items": PREV_MODE_ITEM,
            "description": "Reads of Irp->RequestorMode or ExGetPreviousMode() that feed a branch. From "
            "bn_il_search / get_il: one {func, addr} per read in a create / IOCTL dispatch handler.",
        },
        "guards": {
            "type": "array",
            "maxItems": MAX_GUARDS,
            "items": GUARD_ITEM,
            "description": "Bit tests of IO_STACK_LOCATION.Flags (or Control) in a handler. From get_il / "
            "bn_il_search: one {func, bit_tested} per tested bit; a test of SL_FORCE_ACCESS_CHECK marks that "
            "handler's Receiver guarded.",
        },
        "call_graph": {
            "type": "object",
            "maxProperties": MAX_GRAPH_NODES,
            "additionalProperties": {"type": "array", "maxItems": MAX_EDGES_PER_NODE, "items": dict(NAME)},
            "description": "Call-graph adjacency as {caller_name: [callee_name, ...]}. From bn_functions plus "
            "bn_callees: for every function, its direct callees by name. Used (with reachability) to compute "
            "whether an Initiator reaches a Receiver.",
        },
        "reachability": {
            "type": "array",
            "maxItems": MAX_REACHABILITY,
            "items": REACHABILITY_ITEM,
            "description": "Extra directed edges {from, to} an attacker-reachable dispatch path touches (bn_call_paths "
            "/ bn_callees). When any are given, only functions reachable from these endpoints are paired; with none, "
            "every supplied function is a pairing root.",
        },
    },
    [],
    description="Windows driver analysis facts obtained from Binary Ninja (all fields optional).",
)

PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"total": {"type": "integer", "minimum": 0}},
}

INITIATOR_REF = {
    "type": "object",
    "required": ["func", "callee", "mask"],
    "properties": {"func": {"type": "string"}, "callee": {"type": "string"}, "mask": HEX},
}

PAIRING = {
    "type": "object",
    "required": ["initiator", "receiver", "direct", "missing_guard"],
    "properties": {
        "initiator": INITIATOR_REF,
        "receiver": {"type": "object", "required": ["func"], "properties": {"func": {"type": "string"}}},
        "direct": {"type": "boolean"},
        "missing_guard": {"type": "string"},
    },
}

INITIATOR_ITEM = {
    "type": "object",
    "required": ["func", "callee", "mask", "forces_access_check", "has_obj_force"],
    "properties": {"func": {"type": "string"}, "callee": {"type": "string"}, "mask": HEX,
                   "forces_access_check": {"type": "boolean"}, "has_obj_force": {"type": "boolean"}},
}

RECEIVER_ITEM = {
    "type": "object",
    "required": ["func", "prev_mode_addrs", "tested_bits", "guarded", "missing_guard"],
    "properties": {
        "func": {"type": "string"},
        "prev_mode_addrs": {"type": "array", "maxItems": MAX_PREV_MODE_REFS, "items": HEX},
        "tested_bits": {"type": "array", "maxItems": MAX_GUARDS, "items": HEX},
        "guarded": {"type": "boolean"},
        "missing_guard": {"type": ["string", "null"]},
    },
}

DATA_SCHEMA = {
    "type": "object",
    "required": ["summary", "pairings", "initiators", "receivers"],
    "properties": {
        "summary": {
            "type": "object",
            "required": ["pairings", "initiators", "receivers", "vulnerable_receivers", "reachable_functions",
                         "truncated"],
            "properties": {
                "pairings": {"type": "integer", "minimum": 0},
                "initiators": {"type": "integer", "minimum": 0},
                "receivers": {"type": "integer", "minimum": 0},
                "vulnerable_receivers": {"type": "integer", "minimum": 0},
                "reachable_functions": {"type": "integer", "minimum": 0},
                "truncated": {"type": "boolean"},
            },
        },
        "pairings": dict(PAGE, properties=dict(PAGE["properties"], items={"type": "array", "items": PAIRING})),
        "initiators": {"type": "array", "maxItems": MAX_INITIATORS, "items": INITIATOR_ITEM},
        "receivers": {"type": "array", "maxItems": MAX_RECEIVERS, "items": RECEIVER_ITEM},
    },
}


def _to_core(analysis: Dict[str, Any]) -> Dict[str, Any]:
    """Translate the supplied analysis object into the mapping ``core.analyze`` consumes.

    Address-valued fields (flag constants, previous-mode read addresses, tested bits) arrive as integers or
    ``0x`` strings and are normalized to the integers the core expects; names and the call graph pass through
    unchanged (the core validates and bounds them).
    """
    mapping: Dict[str, Any] = {}
    if "call_sites" in analysis:
        sites: List[Dict[str, Any]] = []
        for index, site in enumerate(analysis["call_sites"]):
            where = f"$.analysis.call_sites[{index}]"
            flags = [parse_address(flag, f"{where}.flag_args[{position}]")
                     for position, flag in enumerate(site.get("flag_args", []))]
            sites.append({"func": site["func"], "callee": site["callee"], "flag_args": flags})
        mapping["call_sites"] = sites
    if "prev_mode_refs" in analysis:
        refs: List[Dict[str, Any]] = []
        for index, ref in enumerate(analysis["prev_mode_refs"]):
            entry: Dict[str, Any] = {"func": ref["func"]}
            if "addr" in ref:
                entry["addr"] = parse_address(ref["addr"], f"$.analysis.prev_mode_refs[{index}].addr")
            refs.append(entry)
        mapping["prev_mode_refs"] = refs
    if "guards" in analysis:
        mapping["guards"] = [
            {"func": guard["func"], "bit_tested": parse_address(guard["bit_tested"],
                                                                f"$.analysis.guards[{index}].bit_tested")}
            for index, guard in enumerate(analysis["guards"])
        ]
    if "call_graph" in analysis:
        mapping["call_graph"] = analysis["call_graph"]
    if "reachability" in analysis:
        mapping["reachability"] = [{"from": edge["from"], "to": edge["to"]} for edge in analysis["reachability"]]
    return mapping


def _find_pairings(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)  # the core package re-exports analyze
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    mapping = _to_core(args["analysis"])
    try:
        result = core.analyze(mapping, None, should_cancel=ctx.should_stop)
    except errors.LimitError as exc:
        raise LimitExceededError(f"the supplied analysis is too large to pair: {exc}") from None
    except errors.ParseError as exc:
        raise InputError(f"the supplied analysis is malformed: {exc}") from None
    ctx.check()  # the core stops cooperatively on cancellation; surface a stop as timeout/cancelled, never a partial

    pairings = [
        {
            "initiator": {"func": pairing.initiator.func, "callee": pairing.initiator.callee,
                          "mask": hex_address(pairing.initiator.mask)},
            "receiver": {"func": pairing.receiver.func},
            "direct": pairing.direct,
            "missing_guard": pairing.missing_guard,
        }
        for pairing in result.pairings
    ]
    initiators = [
        {"func": initiator.func, "callee": initiator.callee, "mask": hex_address(initiator.mask),
         "forces_access_check": initiator.forces_access_check, "has_obj_force": initiator.has_obj_force}
        for initiator in result.initiators
    ]
    receivers = [
        {"func": receiver.func,
         "prev_mode_addrs": [hex_address(addr) for addr in receiver.prev_mode_addrs],
         "tested_bits": [hex_address(bit) for bit in receiver.tested_bits],
         "guarded": receiver.guarded,
         "missing_guard": receiver.missing_guard or None}
        for receiver in result.receivers
    ]

    vulnerable = len(result.vulnerable_receivers)
    if not result.initiators:
        ctx.warn("No forced-access-check (Initiator) call sites were found in the supplied data; a call site "
                 "whose flag constants or open routine were not supplied can hide one.")
    if not vulnerable:
        ctx.warn("No unguarded previous-mode (Receiver) branches were found in the supplied data; a handler "
                 "whose previous-mode read or guards were not supplied can hide one.")
    elif result.initiators and not result.pairings:
        ctx.warn("Initiators and unguarded Receivers exist but none are connected in the supplied call graph or "
                 "reachability data; a missing edge (indirect call, dispatch table) can hide a real pairing.")

    if result.truncated:
        ctx.mark_truncated()  # the core's own warnings (forwarded below) explain what a cap or skip dropped

    data = {
        "summary": {
            "pairings": len(result.pairings),
            "initiators": len(result.initiators),
            "receivers": len(result.receivers),
            "vulnerable_receivers": vulnerable,
            "reachable_functions": len(result.reachable),
            "truncated": result.truncated,
        },
        "pairings": ctx.page(pairings, args["offset"], args["limit"]),
        "initiators": initiators,
        "receivers": receivers,
    }
    return ToolResult(data, warnings=list(result.warnings))


TOOLS = [
    define_tool(
        name="ioctl-amm-pairing.find_pairings",
        title="Find access-mode-mismatch IOCTL open/handler pairings",
        description=(
            "Pair every reachable forced-access-check file open (an Initiator: IoCreateFile(Ex), ZwCreateFile, "
            "NtCreateFile or FltCreateFile(Ex) called with IO_FORCE_ACCESS_CHECK but not OBJ_FORCE_ACCESS_CHECK) "
            "with every reachable create/IOCTL handler that branches on the requestor's previous mode yet never "
            "co-tests SL_FORCE_ACCESS_CHECK (an unguarded Receiver), from call-graph and flag facts supplied by "
            "the caller. Returns the Initiator x Receiver pairing table (each marked direct when a call path "
            "connects the two), the Initiators and Receivers found, and summary counts. Results are only as "
            "complete as the supplied data."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "bn_callees", "get_il", "bn_il_search", "decompile_function"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first pairing to return."),
                "limit": limit_schema(100, 2000, "Most pairings to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_find_pairings,
        data_schema=DATA_SCHEMA,
    )
]
