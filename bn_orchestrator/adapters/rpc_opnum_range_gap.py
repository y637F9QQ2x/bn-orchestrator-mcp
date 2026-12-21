"""Adapter for the rpc-opnum-range-gap plugin (RPC Opnum Range-Gap Finder): one bn_analysis tool.

An RPC interface registers a dispatch table of ``opnum_count`` procedures (opnums ``0`` to
``opnum_count - 1``).  A security callback may gate a subset of them with range/relation checks on
the ProcNum operand.  When a procedure is added to the dispatch table but the callback's range is
not widened to cover it, that procedure stays reachable without the intended check: the shape of
CVE-2022-30216.  The plugin folds the supplied guard facts into the enforced opnum set and takes the
complement against the dispatch domain to find the opnums that escape the range restriction.

The core never sees a file.  The dispatch-table opnum count and the ProcNum guard facts come from the
research workflow's own deep analysis of the interface and the security callback (for example
``bn_possible_values`` on the dispatch index and ``bn_guards`` on the callback), so the one tool here
is ``bn_analysis``: the caller supplies that structured data and the adapter feeds it to the same core
entry point, with the same combine semantics, as ``rpc_opnum_range_gap/bn_adapter.py`` does inside
Binary Ninja.  It never derives the opnum count or the guards from bytes.
"""

from __future__ import annotations

from typing import Any, Dict

from ..errors import InputError
from .base import (
    BN_ANALYSIS,
    CallContext,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
)

PLUGIN_ID = "rpc-opnum-range-gap"
PACKAGE = "rpc_opnum_range_gap"

# Sized for what an orchestrating model can relay in one call, and never above the core's own caps.
MAX_OPNUMS = 1 << 16  # rpc_opnum_range_gap.core.gap.MAX_OPNUMS: a 16-bit dispatch index
MAX_GUARDS = 4096  # well below the core's rpc_opnum_range_gap.core.guards.MAX_GUARDS (1 << 16)
MAX_INTERVALS = 1 << 16  # rpc_opnum_range_gap.core.intervals.MAX_INTERVALS: the core never reports more
RELATIONS = ("<=", ">=", "==", "range")
COMBINERS = ("union", "intersection")

BN_SOURCES = ("bn_guards", "bn_possible_values")

# ----------------------------------------------------------------- input schema

_GUARD_SCHEMA = object_schema(
    {
        "operand": {
            "type": "string",
            "maxLength": 256,
            "description": "Name of the value the predicate constrains, as the callback analysis labels it "
            "(ProcNum, opnum, proc_num, dwOpnum ...). A guard on anything other than the opnum does not "
            "restrict which procedures reach the dispatch table and is reported as skipped. Omit it to mean "
            "the opnum (the contract default).",
        },
        "relation": {
            "type": "string",
            "enum": list(RELATIONS),
            "description": "How the guard constrains the opnum, as recovered from the callback (bn_guards / "
            "bn_possible_values): '<=' gates [0, hi]; '>=' gates [lo, opnum_count - 1]; '==' gates the single "
            "value in lo (or hi); 'range' gates [lo, hi].",
        },
        "lo": {
            "type": "integer",
            "minimum": 0,
            "maximum": MAX_OPNUMS,
            "description": "Lower bound of the guard: the '>=' bound, the '==' value, or the 'range' low end. "
            "For '<=' it is the fallback bound when 'hi' is absent.",
        },
        "hi": {
            "type": "integer",
            "minimum": 0,
            "maximum": MAX_OPNUMS,
            "description": "Upper bound of the guard: the '<=' bound or the 'range' high end. For '>=' and '==' "
            "it is the fallback when 'lo' is absent.",
        },
    },
    ["relation"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "opnum_count": {
            "type": "integer",
            "minimum": 1,
            "maximum": MAX_OPNUMS,
            "description": "Number of procedures the interface's dispatch table registers (opnums 0 to "
            "opnum_count - 1), recovered from the interface, for example the size of the dispatch table or the "
            "range bn_possible_values gives for the dispatch index.",
        },
        "callback_guards": {
            "type": "array",
            "maxItems": MAX_GUARDS,
            "description": "The range/relation checks the security callback applies to the ProcNum operand, as "
            "extracted from the callback (bn_guards / bn_possible_values): one object per check. Omit or leave "
            "empty when the callback gates nothing (then every opnum is uncovered).",
            "items": _GUARD_SCHEMA,
        },
    },
    ["opnum_count"],
    description="The interface's dispatch cardinality and the callback's ProcNum guards, obtained from Binary "
    "Ninja analysis of the interface and its security callback.",
)

INPUT_SCHEMA = object_schema(
    {
        "analysis": ANALYSIS_SCHEMA,
        "combine": {
            "type": "string",
            "enum": list(COMBINERS),
            "default": "union",
            "description": "How several guards are folded into one enforced set. 'union' (default) treats each "
            "guard as a set of gated opnums and unions them (a callback that gates opnums with several equalities "
            "or ranges); 'intersection' treats them as a conjunction (a single lo <= ProcNum <= hi window "
            "expressed as two bounds).",
        },
        "offset": offset_schema("Index of the first uncovered opnum to return."),
        "limit": limit_schema(256, 4096, "Most uncovered opnums to return (default 256, at most 4096)."),
    },
    ["analysis"],
)

# ----------------------------------------------------------------- data schema

_INTERVAL = {
    "type": "array",
    "minItems": 2,
    "maxItems": 2,
    "items": {"type": "integer", "minimum": 0},
    "description": "An inclusive [lo, hi] opnum range (both ends covered); lo == hi is a single opnum.",
}
_INTERVALS = {"type": "array", "maxItems": MAX_INTERVALS, "items": _INTERVAL}
#: The paged list of uncovered opnums: the envelope page shape, whose items are opnum integers.
_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {
        "items": {
            "type": "array",
            "items": {"type": "integer", "minimum": 0, "maximum": MAX_OPNUMS},
            "description": "The uncovered opnums on this page, each an integer in [0, opnum_count - 1].",
        },
        "total": {"type": "integer", "minimum": 0},
    },
}
_SKIPPED_GUARD = {
    "type": "object",
    "required": ["index", "operand", "reason"],
    "properties": {
        "index": {
            "type": "integer",
            "minimum": 0,
            "description": "Position of this guard in the supplied callback_guards array.",
        },
        "operand": {
            "type": ["string", "null"],
            "description": "The operand the skipped guard constrains, as the callback analysis labelled it; "
            "null when the guard named no operand.",
        },
        "reason": {
            "type": "string",
            "description": "Short English explanation of why the guard did not restrict which opnums reach "
            "the dispatch table (for example it constrains an operand other than the opnum).",
        },
    },
}

DATA_SCHEMA = {
    "type": "object",
    "required": ["opnum_count", "combine", "guard_count", "fully_covered", "enforced", "uncovered", "skipped_guards"],
    "properties": {
        "opnum_count": {
            "type": "integer",
            "minimum": 1,
            "description": "Number of procedures in the dispatch table; opnums run 0 to opnum_count - 1.",
        },
        "combine": {
            "enum": list(COMBINERS),
            "description": "How the guards were folded into the enforced set, echoing the request: 'union' "
            "(each guard is a set of gated opnums, unioned) or 'intersection' (the guards are a conjunction).",
        },
        "guard_count": {
            "type": "integer",
            "minimum": 0,
            "description": "Number of supplied guards that constrained the opnum and were folded into the "
            "enforced set (a guard on another operand is listed in skipped_guards instead of counted here).",
        },
        "fully_covered": {
            "type": "boolean",
            "description": "True when every opnum in [0, opnum_count - 1] is gated by a range check, so the "
            "uncovered set is empty.",
        },
        "enforced": {
            "type": "object",
            "required": ["count", "intervals"],
            "description": "The opnums the folded guards gate (reach the dispatch table only through a range "
            "check).",
            "properties": {
                "count": {"type": "integer", "minimum": 0, "description": "How many opnums the folded guards gate."},
                "intervals": dict(
                    _INTERVALS,
                    description="The enforced (gated) opnums as a compact run-length summary: sorted, disjoint "
                    "inclusive [lo, hi] ranges.",
                ),
            },
        },
        "uncovered": {
            "type": "object",
            "required": ["count", "intervals", "opnums"],
            "description": "The opnums that escape every range check (the gap; the CVE-2022-30216 shape when "
            "non-empty).",
            "properties": {
                "count": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "How many opnums escape every range check.",
                },
                "intervals": dict(
                    _INTERVALS,
                    description="The uncovered (escaping) opnums as a compact run-length summary: sorted, "
                    "disjoint inclusive [lo, hi] ranges.",
                ),
                "opnums": _PAGE,
            },
        },
        "skipped_guards": {
            "type": "array",
            "maxItems": MAX_GUARDS,
            "items": _SKIPPED_GUARD,
            "description": "Supplied guards that did not constrain the opnum and so did not narrow the enforced "
            "set, each with the reason it was skipped.",
        },
    },
}

# ----------------------------------------------------------------- implementation


def _find_gaps(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)  # the core package re-exports rpc_opnum_range_gap and ParseError
    analysis = args["analysis"]
    interface: Dict[str, Any] = {"opnum_count": analysis["opnum_count"], "combine": args["combine"]}
    guards = analysis.get("callback_guards")
    if guards is not None:
        interface["callback_guards"] = guards
    try:
        result = core.rpc_opnum_range_gap(interface)
    except core.ParseError as exc:
        raise InputError(f"the interface description is invalid: {exc}") from None

    for warning in result["warnings"]:
        ctx.warn(warning)
    if result["guard_count"] == 0:
        ctx.warn(
            "no callback guards were supplied, so every opnum is reported as uncovered; an empty guard set says "
            "nothing about the real callback (supply the ProcNum range checks from bn_guards to find the gap)"
        )

    skipped = [
        {"index": entry["index"], "operand": entry.get("operand"), "reason": entry["reason"]}
        for entry in result["skipped_guards"]
    ]
    return {
        "opnum_count": result["opnum_count"],
        "combine": result["combine"],
        "guard_count": result["guard_count"],
        "fully_covered": result["fully_covered"],
        "enforced": {"count": result["enforced_count"], "intervals": result["enforced_intervals"]},
        "uncovered": {
            "count": result["uncovered_count"],
            "intervals": result["uncovered_intervals"],
            "opnums": ctx.page(result["uncovered_opnums"], args["offset"], args["limit"]),
        },
        "skipped_guards": skipped,
    }


TOOLS = [
    define_tool(
        name="rpc-opnum-range-gap.find_gaps",
        title="Find RPC opnums that escape the callback range check",
        description=(
            "Find the opnums of an RPC interface's dispatch table that no security-callback range check gates "
            "(the CVE-2022-30216 shape: a procedure added past the callback's restricted ProcNum range). Folds "
            "the supplied ProcNum range/relation guards into the enforced opnum set and takes the complement "
            "against [0, opnum_count - 1]. Returns the enforced and uncovered opnums as compact intervals with "
            "counts, the uncovered opnums enumerated (paged), whether every opnum is covered, and the guards "
            "that did not constrain the opnum and were skipped."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=list(BN_SOURCES),
        input_schema=INPUT_SCHEMA,
        impl=_find_gaps,
        data_schema=DATA_SCHEMA,
    )
]
