"""Adapter for the double-fetch-userbuffer plugin (User-Buffer Double-Fetch Finder): a bn_analysis tool and two none tools.

The plugin finds the Windows validate-then-reopen double-fetch shape: a kernel routine reads a user-controlled
value once to validate it, then reads the SAME memory a second time and acts on the re-read value, while the
backing bytes stay mappable or mutable by user mode (a METHOD_NEITHER / Type3InputBuffer raw user pointer, an
Irp->UserBuffer, an ALPC or section view mapped into both address spaces, an MDL mapping over probed-and-locked
user pages, or a minifilter name-information buffer).  Its core consumes structured analysis facts about ONE
function (SSA def/use chains, memory base+offset reads, guard dominance, sink classification and base-pointer
origin) and composes them into the (validate-load, use-load, intervening-guard) predicate with a user-buffer
carrier taxonomy and origin ranking.  None of that can be derived from file bytes, so the analysis tool is
bn_analysis: the caller supplies the facts obtained from Binary Ninja (SSA, dataflow, guards, sinks), and the
adapter feeds them to the same core entry point (``detect.analyze_function``) with the same limits as the
plugin's bn_adapter does inside Binary Ninja.

Tools:

``double-fetch-userbuffer.scan`` (bn_analysis)
    Run the detector over one supplied function's facts and return the ranked (validate, re-read, guard) triples,
    each with its carrier, base-pointer origin and sink kind; user-origin, user-mutable carriers rank first.
``double-fetch-userbuffer.classify_carriers`` (none)
    Classify supplied carrier tags into the plugin's taxonomy (canonical name, whether the bytes stay user-mutable).
``double-fetch-userbuffer.list_carriers`` (none)
    List the carrier taxonomy (canonical carriers, their aliases and user-mutability) and the finding rank bands.

Nothing here reads a byte of a binary or derives IL, SSA, guards or sinks from bytes.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..errors import InputError
from .base import (
    BN_ANALYSIS,
    NONE,
    SAFE_INTEGER,
    CallContext,
    ToolResult,
    address_schema,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "double-fetch-userbuffer"
PACKAGE = "double_fetch_userbuffer"

# Bounds on the supplied facts: what an orchestrating model can relay in one call, far below the core's own
# Limits (100k to 200k per list).  A node or base token is a JSON string or integer that identifies an IL value.
MAX_TOKEN_LEN = 4096  # double_fetch_userbuffer.core.model.Limits.max_token_length
MAX_DEFUSE_CHAINS = 20_000
MAX_USES_PER_CHAIN = 4_096
MAX_MEM_ACCESSES = 50_000
MAX_GUARDS = 20_000
MAX_DOMINATED = 20_000
MAX_SINKS = 20_000
MAX_ORIGINS = 50_000
MAX_CARRIERS = 50_000
MAX_CARRIER_TAGS = 256  # classify_carriers: tags per call
MAX_TAXONOMY = 64  # list_carriers: canonical carriers (the core defines 7)
MAX_NOTES = 256  # cap notes (a bounded set of "at least N" cap messages)
MAX_OFFSET_ARG = SAFE_INTEGER

ORIGIN_VALUES = ("user", "kernel", "unknown")

# Rank bands (double_fetch_userbuffer.core.carrier): higher is more suspicious.
_RANK_LABELS = {
    3: "user buffer, user-mutable carrier",
    2: "user buffer, carrier unclassified",
    1: "user buffer, private-copy carrier (likely safe)",
    0: "non-user base (likely safe)",
}


def _rank_label(value: int) -> str:
    return _RANK_LABELS.get(value, _RANK_LABELS[0])


# ---------------------------------------------------------------------------
# input schema
# ---------------------------------------------------------------------------


def _token(description: str) -> Dict[str, Any]:
    """An IL value identity token: a JSON string or a JSON integer in +-(2**53-1); identity is by value."""
    return {
        "type": ["string", "integer"],
        "minimum": -SAFE_INTEGER,
        "maximum": SAFE_INTEGER,
        "maxLength": MAX_TOKEN_LEN,
        "description": description,
    }


def _tokens(description: str, max_items: int) -> Dict[str, Any]:
    return {"type": "array", "maxItems": max_items, "items": _token("An IL value token."), "description": description}


_CARRIER_FIELD = {
    "type": "string",
    "maxLength": MAX_TOKEN_LEN,
    "description": "A carrier tag naming how the value reaches user mode (type3, userbuffer, alpc, mdl, nameinfo, "
    "systembuffer, private, ...); classify it with double-fetch-userbuffer.list_carriers.",
}

FUNCTION_SCHEMA = object_schema(
    {
        "name": {"type": "string", "maxLength": MAX_TOKEN_LEN, "description": "Function name (bn_functions); optional."},
        "address": address_schema("Function start address (bn_functions); optional, echoed back."),
    },
    [],
    description="The analysed function (bn_functions); optional label only.",
)

DEFUSE_SCHEMA = {
    "type": "array",
    "maxItems": MAX_DEFUSE_CHAINS,
    "description": "SSA def/use chains that say which IL value tokens carry the SAME value: one {def, uses} per "
    "SSA definition. From Binary Ninja: for every SSA definition (get_il view=mlil/llil ssa=true, bn_ssa_def) list "
    "the token of the defined value as def and the tokens of its uses (bn_ssa_uses, bn_var_refs) as uses. Two reads "
    "target the same address only when their base tokens are the same value here and their offsets are equal.",
    "items": object_schema(
        {
            "def": _token("Token of the defined SSA value."),
            "uses": _tokens("Tokens that read the defined value (its SSA uses).", MAX_USES_PER_CHAIN),
        },
        ["def"],
    ),
}

MEM_ACCESS_SCHEMA = {
    "type": "array",
    "maxItems": MAX_MEM_ACCESSES,
    "description": "Every memory read in the function as {node, base, offset}: node is the token of the load "
    "expression, base the token of the pointer value it reads through (get_il / bn_possible_values), offset the "
    "byte offset into that pointer (default 0). A base read twice at the same offset is a candidate double fetch.",
    "items": object_schema(
        {
            "node": _token("Token of the load expression (one read)."),
            "base": _token("Token of the pointer value read through."),
            "offset": {
                "type": "integer",
                "minimum": -SAFE_INTEGER,
                "maximum": MAX_OFFSET_ARG,
                "description": "Byte offset read into the base pointer (default 0).",
            },
        },
        ["node", "base"],
    ),
}

GUARDS_SCHEMA = {
    "type": "array",
    "maxItems": MAX_GUARDS,
    "description": "Branch conditions as {on_node, dominates}: on_node is the token of the value the condition is "
    "derived from (the validated first load), dominates the tokens of the IL nodes the taken branch dominates "
    "(bn_guards, bn_dominators). A guard on the first load that dominates the second load is the validate step.",
    "items": object_schema(
        {
            "on_node": _token("Token of the value the branch condition tests."),
            "dominates": _tokens("Tokens of the nodes this guard dominates.", MAX_DOMINATED),
        },
        ["on_node"],
    ),
}

SINKS_SCHEMA = {
    "type": "array",
    "maxItems": MAX_SINKS,
    "description": "Dangerous uses as {node, kind}: node is the token of the value consumed, kind a sink category "
    "such as open, length, copy, index or alloc (bn_sinks). A sink fed by the re-read value completes the triple.",
    "items": object_schema(
        {
            "node": _token("Token of the value the sink consumes."),
            "kind": {"type": "string", "maxLength": MAX_TOKEN_LEN,
                     "description": "Sink category (open, length, copy, index, alloc, ...); default unknown."},
        },
        ["node"],
    ),
}

BASE_ORIGINS_SCHEMA = {
    "type": "array",
    "maxItems": MAX_ORIGINS,
    "description": "The origin of each pointer value as {base, origin, carrier?}: base is a pointer token used in "
    "mem_accesses, origin is user, kernel or unknown (where the pointer comes from, via bn_backward_slice / "
    "bn_possible_values), and carrier optionally names how a user value reaches the kernel. A base appears at most "
    "once. Use the SAME base spelling as in mem_accesses so the origin matches.",
    "items": object_schema(
        {
            "base": _token("A pointer token (as spelled in mem_accesses)."),
            "origin": {"type": "string", "enum": list(ORIGIN_VALUES),
                       "description": "user (attacker-controlled), kernel, or unknown."},
            "carrier": _CARRIER_FIELD,
        },
        ["base", "origin"],
    ),
}

CARRIERS_SCHEMA = {
    "type": "array",
    "maxItems": MAX_CARRIERS,
    "description": "Optional carrier tags per pointer value as {base, carrier}, when the carrier is known "
    "separately from the origin. A base appears at most once; it overrides a carrier given in base_origins.",
    "items": object_schema({"base": _token("A pointer token."), "carrier": _CARRIER_FIELD}, ["base", "carrier"]),
}

ANALYSIS_SCHEMA = object_schema(
    {
        "function": FUNCTION_SCHEMA,
        "ssa_defuse": DEFUSE_SCHEMA,
        "mem_accesses": MEM_ACCESS_SCHEMA,
        "guards": GUARDS_SCHEMA,
        "sinks": SINKS_SCHEMA,
        "base_origins": BASE_ORIGINS_SCHEMA,
        "carriers": CARRIERS_SCHEMA,
    },
    ["mem_accesses"],
    description="Structured analysis facts for one function, obtained from Binary Ninja (SSA def/use, memory "
    "base+offset reads, guard dominance, sink classification and base-pointer origin). Never derived from bytes.",
)

# ---------------------------------------------------------------------------
# output schema
# ---------------------------------------------------------------------------

TOKEN_OUT = {"type": ["string", "integer"]}
PAGE = {"type": "object", "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]}

CARRIER_OUT = {
    "type": "object",
    "required": ["tag", "name", "description", "user_mutable"],
    "properties": {
        "tag": {"type": "string"},
        "name": {"type": "string"},
        "description": {"type": "string"},
        "user_mutable": {"type": ["boolean", "null"]},
    },
}

FINDING_OUT = {
    "type": "object",
    "required": ["base", "offset", "validate_node", "use_node", "guard_on_node", "sink_node", "sink_kind",
                 "origin", "carrier", "rank", "rank_label", "user_mapped"],
    "properties": {
        "base": TOKEN_OUT,
        "offset": {"type": "integer"},
        "validate_node": TOKEN_OUT,
        "use_node": TOKEN_OUT,
        "guard_on_node": TOKEN_OUT,
        "sink_node": TOKEN_OUT,
        "sink_kind": {"type": "string"},
        "origin": {"enum": list(ORIGIN_VALUES)},
        "carrier": CARRIER_OUT,
        "rank": {"type": "integer", "minimum": 0, "maximum": 3},
        "rank_label": {"type": "string"},
        "user_mapped": {"type": "boolean"},
    },
}

SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["function", "findings", "address_classes", "truncated", "notes"],
    "properties": {
        "function": {
            "type": "object",
            "required": ["name", "address"],
            "properties": {"name": {"type": ["string", "null"]},
                           "address": {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}},
        },
        "findings": {**PAGE, "properties": {"items": {"type": "array", "items": FINDING_OUT}}},
        "address_classes": {"type": "integer", "minimum": 0},
        "truncated": {"type": "boolean"},
        "notes": {"type": "array", "maxItems": MAX_NOTES, "items": {"type": "string"}},
    },
}

CLASSIFY_DATA_SCHEMA = {
    "type": "object",
    "required": ["carriers"],
    "properties": {
        "carriers": {
            "type": "array",
            "maxItems": MAX_CARRIER_TAGS,
            "items": {
                "type": "object",
                "required": ["input", "tag", "name", "description", "user_mutable", "recognized"],
                "properties": {
                    "input": {"type": "string"},
                    "tag": {"type": "string"},
                    "name": {"type": "string"},
                    "description": {"type": "string"},
                    "user_mutable": {"type": ["boolean", "null"]},
                    "recognized": {"type": "boolean"},
                },
            },
        }
    },
}

LIST_DATA_SCHEMA = {
    "type": "object",
    "required": ["carriers", "ranks"],
    "properties": {
        "carriers": {
            "type": "array",
            "maxItems": MAX_TAXONOMY,
            "items": {
                "type": "object",
                "required": ["name", "description", "user_mutable", "aliases"],
                "properties": {
                    "name": {"type": "string"},
                    "description": {"type": "string"},
                    "user_mutable": {"type": ["boolean", "null"]},
                    "aliases": {"type": "array", "items": {"type": "string"}},
                },
            },
        },
        "ranks": {
            "type": "array",
            "maxItems": 4,
            "items": {
                "type": "object",
                "required": ["rank", "label", "meaning"],
                "properties": {"rank": {"type": "integer", "minimum": 0, "maximum": 3},
                               "label": {"type": "string"}, "meaning": {"type": "string"}},
            },
        },
    },
}


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------


def _function_label(analysis: Dict[str, Any]) -> Tuple[str, Optional[int]]:
    """``(name, address)`` of the supplied function; the address is parsed to an int for the core."""
    raw = analysis.get("function") or {}
    name = raw.get("name", "") or ""
    address = parse_address(raw["address"], "$.analysis.function.address") if "address" in raw else None
    return name, address


def _origin_map(entries: List[Dict[str, Any]]) -> Dict[Any, Any]:
    """Build the core ``base_origin`` map from the {base, origin, carrier?} entries, rejecting a repeated base."""
    out: Dict[Any, Any] = {}
    for index, entry in enumerate(entries):
        base = entry["base"]
        if base in out:
            raise InputError(f"$.analysis.base_origins[{index}]: base {base!r} is listed more than once")
        if "carrier" in entry:
            out[base] = {"origin": entry["origin"], "carrier": entry["carrier"]}
        else:
            out[base] = entry["origin"]
    return out


def _carrier_map(entries: List[Dict[str, Any]]) -> Dict[Any, Any]:
    """Build the core ``carriers`` map from the {base, carrier} entries, rejecting a repeated base."""
    out: Dict[Any, Any] = {}
    for index, entry in enumerate(entries):
        base = entry["base"]
        if base in out:
            raise InputError(f"$.analysis.carriers[{index}]: base {base!r} is listed more than once")
        out[base] = entry["carrier"]
    return out


def _record(analysis: Dict[str, Any], name: str, address: Optional[int]) -> Dict[str, Any]:
    """The function record in the core's shape (``model.parse_function`` input)."""
    return {
        "function": {"name": name, "address": address},
        "ssa_defuse": analysis.get("ssa_defuse", []),
        "mem_accesses": analysis.get("mem_accesses", []),
        "guards": analysis.get("guards", []),
        "sinks": analysis.get("sinks", []),
        "base_origin": _origin_map(analysis.get("base_origins", [])),
        "carriers": _carrier_map(analysis.get("carriers", [])),
    }


def _finding(finding: Any) -> Dict[str, Any]:
    carrier = finding.carrier
    return {
        "base": finding.base,
        "offset": finding.offset,
        "validate_node": finding.validate_node,
        "use_node": finding.use_node,
        "guard_on_node": finding.guard_on_node,
        "sink_node": finding.sink_node,
        "sink_kind": finding.sink_kind,
        "origin": finding.origin,
        "carrier": {"tag": carrier.tag, "name": carrier.name, "description": carrier.description,
                    "user_mutable": carrier.user_mutable},
        "rank": finding.rank,
        "rank_label": _rank_label(finding.rank),
        "user_mapped": finding.user_mapped,
    }


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)  # the core package re-exports analyze_function and ParseError
    analysis = args["analysis"]
    name, address = _function_label(analysis)
    record = _record(analysis, name, address)
    try:
        result = core.analyze_function(record)
    except core.ParseError as exc:
        raise InputError(f"the supplied analysis is inconsistent: {exc}") from None

    findings = [_finding(item) for item in result.findings]
    notes = list(result.notes or [])[:MAX_NOTES]
    if result.truncated:
        ctx.mark_truncated("the detector reached a work or output cap; some results may be missing (see data.notes)")
    for note in notes:
        ctx.warn(note)
    if not analysis.get("mem_accesses"):
        ctx.warn("no memory accesses were supplied; nothing was analysed (an empty result says nothing about the "
                 "binary)")
    elif result.address_classes == 0:
        ctx.warn("no address was read twice in the supplied data; a double fetch needs two reads of the same base "
                 "and offset (reads missing from the supplied facts can hide one)")
    elif not findings:
        ctx.warn("an address was read more than once, but no validate-then-reopen triple was found; a guard tying "
                 "the first load to a dominated second load, or a sink on the re-read value, may be missing from the "
                 "supplied facts")

    data = {
        "function": {"name": name or None, "address": None if address is None else f"0x{address:x}"},
        "findings": ctx.page(findings, args["offset"], args["limit"]),
        "address_classes": result.address_classes,
        "truncated": bool(result.truncated),
        "notes": notes,
    }
    return ToolResult(data)


# ---------------------------------------------------------------------------
# classify_carriers / list_carriers
# ---------------------------------------------------------------------------


def _classify_carriers(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)
    carriers = []
    for tag in args["tags"]:
        carrier = core.classify_carrier(tag)
        carriers.append({
            "input": tag,
            "tag": carrier.tag,
            "name": carrier.name,
            "description": carrier.description,
            "user_mutable": carrier.user_mutable,
            "recognized": carrier.name != "unknown",
        })
    return {"carriers": carriers}


def _list_carriers(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)
    taxonomy = core.CARRIER_TAXONOMY  # tag (canonical or alias) -> canonical name
    carriers = []
    for name in sorted(set(taxonomy.values())):
        carrier = core.classify_carrier(name)
        aliases = sorted(tag for tag, canonical in taxonomy.items() if canonical == name and tag != name)
        carriers.append({"name": name, "description": carrier.description,
                         "user_mutable": carrier.user_mutable, "aliases": aliases})
    ranks = [
        {"rank": 3, "label": _rank_label(3), "meaning": "user origin on a user-mutable carrier (the dangerous case)"},
        {"rank": 2, "label": _rank_label(2), "meaning": "user origin, carrier unknown or unclassified"},
        {"rank": 1, "label": _rank_label(1), "meaning": "user origin on a private kernel-copy carrier (likely safe)"},
        {"rank": 0, "label": _rank_label(0), "meaning": "non-user (kernel or unknown) origin (likely safe)"},
    ]
    return {"carriers": carriers, "ranks": ranks}


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="double-fetch-userbuffer.scan",
        title="Find validate-then-reopen user-buffer double fetches",
        description=(
            "Find the Windows validate-then-reopen double-fetch shape in one function from facts supplied by the "
            "caller: a value validated by a first load, re-read by a second load the guard dominates, and the "
            "re-read value fed to a sink, while the backing bytes stay user-mutable (Type3InputBuffer, "
            "Irp->UserBuffer, an ALPC or section view, an MDL mapping, a minifilter name buffer). Returns the "
            "(validate, re-read, guard) triples most suspicious first, each with its base+offset, sink kind, "
            "base-pointer origin and carrier; user-origin, user-mutable carriers rank highest and a private "
            "kernel-copy carrier lowest. Results only cover the supplied facts."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_ssa_def", "bn_ssa_uses", "bn_var_refs", "get_il", "bn_guards", "bn_dominators",
                    "bn_sinks", "bn_possible_values", "bn_backward_slice"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first finding to return."),
                "limit": limit_schema(100, 1000, "Most findings to return (default 100, at most 1000)."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=SCAN_DATA_SCHEMA,
    ),
    define_tool(
        name="double-fetch-userbuffer.classify_carriers",
        title="Classify user-buffer carrier tags",
        description=(
            "Classify supplied carrier tags into the plugin's user-buffer taxonomy: for each tag, the canonical "
            "carrier name, a description, whether the carrier leaves the bytes user-mutable (true for a "
            "Type3InputBuffer, Irp->UserBuffer, ALPC/section view, MDL mapping or minifilter name buffer; false "
            "for a METHOD_BUFFERED system buffer or a private kernel copy; null when unknown), and whether the tag "
            "was recognised. Aliases such as method_neither, mmmaplockedpages or associatedirp are accepted."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "tags": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_CARRIER_TAGS,
                    "items": {"type": "string", "maxLength": MAX_TOKEN_LEN, "description": "A carrier tag to classify."},
                    "description": "Carrier tags to classify (canonical names or aliases).",
                }
            },
            ["tags"],
        ),
        impl=_classify_carriers,
        data_schema=CLASSIFY_DATA_SCHEMA,
    ),
    define_tool(
        name="double-fetch-userbuffer.list_carriers",
        title="List the user-buffer carrier taxonomy",
        description=(
            "List the plugin's user-buffer carrier taxonomy: each canonical carrier with its description, whether "
            "it leaves the bytes user-mutable, and its accepted alias tags; and the four finding rank bands the "
            "scan tool orders by (user origin on a user-mutable carrier highest, a private kernel copy lowest). "
            "Use it to learn the tags double-fetch-userbuffer.scan understands in analysis.base_origins and carriers."
        ),
        requirement=NONE,
        input_schema=object_schema({}),
        impl=_list_carriers,
        data_schema=LIST_DATA_SCHEMA,
    ),
]
