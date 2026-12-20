"""Adapter for the trust-boundary-provenance plugin (Trust-Boundary Provenance Map): a bn_analysis tool.

The plugin core composes the facts the research workflow reads from Binary Ninja for one component into a
reusable per-handler trust-tier and boundary-read map. For each handler it classifies every input source
into one of four ordered trust tiers (wire-untrusted, authenticated-caller, locally-derived, constant),
plus an explicit unknown for a source whose provenance is not established, then forward-reaches each source
to its consuming operations and records, per edge, whether a revalidation (an access check, a
re-authentication, a sanitizer, or a bounds / canonicalization check) intervenes. A boundary-tier source
consumed with no intervening revalidation is a boundary read, and the per-handler exposure verdict is drawn
from a fixed taxonomy. The core parses no bytes and reads no file.

The core cannot build any of those facts from a file: the sources and their provenance signals come from
backward slices and type / NDR descriptors, the forward-reach edges from forward-reach dataflow, and the
revalidation guards from guard extraction. So this is a bn_analysis tool: the caller supplies the structured
per-handler sources and forward-reach edges, and the core composes the map, never from the bytes.

One tool exposes the core:

* ``trust-boundary-provenance.scan`` (bn_analysis): build the per-handler trust-tier and boundary-read map
  for one whole component from its handlers, each with its input sources and forward-reach edges
  (``core.report.build_provenance_map``).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..errors import InputError, LimitExceededError
from .base import (
    BN_ANALYSIS,
    CallContext,
    ToolResult,
    address_schema,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
)

PLUGIN_ID = "trust-boundary-provenance"
PACKAGE = "trust_boundary_provenance"

#: Bounds sized for what a model can relay in one call, each well below the core's own caps
#: (trust_boundary_provenance.core.model.Limits: 65536 handlers, 4096 sources, 8192 reaches), so a map from
#: this adapter is never withheld for a truncated input. The core still re-caps and records any truncation.
MAX_HANDLERS = 2_000
MAX_SOURCES = 1_024
MAX_REACHES = 2_048
MAX_GUARDS = 256
MAX_NAME_CHARS = 1_024

#: The core's fixed vocabularies (trust_boundary_provenance.core.model), repeated here for the schemas.
TRUST_TIERS = ["wire-untrusted", "authenticated-caller", "locally-derived", "constant", "unknown"]
OPERATION_KINDS = ["comparison", "arithmetic", "index", "allocation", "copy", "format", "external-call",
                   "store", "return", "other"]
EXPOSURES = ["unvalidated-wire", "unvalidated-caller", "unresolved", "revalidated", "trusted-only", "no-source"]

# ---------------------------------------------------------------------------
# input schema
# ---------------------------------------------------------------------------

SOURCE_ITEM = object_schema(
    {
        "name": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_CHARS,
            "description": "Identifier of this input source (a parameter, a request-buffer field, a local "
            "variable). A forward-reach edge names its source by this name.",
        },
        "kind": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "Optional type or NDR descriptor of the source (for example conformant_string, "
            "LPWSTR, byte_array, in_param). From Binary Ninja: the variable's type or the NDR argument kind.",
        },
        "origin": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "Optional free-text descriptor of where the value came from (a wire receive "
            "buffer, an authenticated-caller query, a local computation, a literal). From a backward slice of "
            "the source.",
        },
        "tier": {
            "enum": TRUST_TIERS,
            "description": "Optional explicit trust tier the caller already decided; it wins over the origin "
            "and kind signals when given.",
        },
        "value": {
            "type": ["string", "integer", "number", "boolean", "null"],
            "maxLength": MAX_NAME_CHARS,
            "description": "Optional constant value attached to the source (a weak constant hint of last "
            "resort when no wire origin is given).",
        },
    },
    ["name"],
)

REACH_ITEM = object_schema(
    {
        "source": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_CHARS,
            "description": "Name of the input source this forward-reach edge starts from; it matches a "
            "sources[].name (a name absent from sources is treated as an unknown-tier source).",
        },
        "operation": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_CHARS,
            "description": "Name of the consuming operation the source reaches (for example memcpy, cmp, "
            "index, sprintf). From the forward-reach of the source.",
        },
        "op_kind": {
            "enum": OPERATION_KINDS,
            "description": "Optional coarse family of the operation; it wins over the name when it names a "
            "known family. Descriptive metadata only (it does not drive the verdict).",
        },
        "revalidated": {
            "type": "boolean",
            "description": "Optional: set true when a revalidation (an access check, re-authentication, "
            "sanitizer or bounds / canonicalization check) dominates the path from the source to this "
            "operation. When omitted, the guards list is consulted instead.",
        },
        "revalidation": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "Optional name of the revalidation that intervened on this edge (for example "
            "SeAccessCheck, RtlDosPathNameToNtPathName).",
        },
        "guards": {
            "type": "array",
            "maxItems": MAX_GUARDS,
            "description": "Optional names of the guard operations between the source and the operation; any "
            "one the core recognizes as a revalidation marks the edge revalidated. From guard extraction on "
            "the path.",
            "items": {"type": "string", "maxLength": MAX_NAME_CHARS},
        },
    },
    ["source", "operation"],
)

HANDLER_ITEM = object_schema(
    {
        "name": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "Optional name of the handler. From bn_functions.",
        },
        "address": address_schema("Optional start address of the handler (bn_functions)."),
        "sources": {
            "type": "array",
            "maxItems": MAX_SOURCES,
            "description": "The handler's input sources, one per entry, each {name, kind, origin, tier, "
            "value}. From Binary Ninja: the function's parameters and request-buffer fields with their "
            "provenance signals (a backward slice establishes each origin).",
            "items": SOURCE_ITEM,
        },
        "reaches": {
            "type": "array",
            "maxItems": MAX_REACHES,
            "description": "The forward-reach edges from each source to a consuming operation, one per entry, "
            "each {source, operation, op_kind, revalidated, revalidation, guards}. From Binary Ninja: the "
            "forward-reach of each source, with any revalidation guard on the path.",
            "items": REACH_ITEM,
        },
    },
    [],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "handlers": {
            "type": "array",
            "maxItems": MAX_HANDLERS,
            "description": "The component's handlers, one per entry, each {name, address, sources, reaches}. "
            "From Binary Ninja: for every handler function, its input sources and the forward-reach of each.",
            "items": HANDLER_ITEM,
        },
        "name": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "Optional name of the component (an interface, a module) the handlers belong to.",
        },
        "binary": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "Optional name of the binary or module the component was read from.",
        },
    },
    ["handlers"],
    description="One component's handlers, each with its input sources and forward-reach edges, read from "
    "Binary Ninja.",
)

# ---------------------------------------------------------------------------
# output schema
# ---------------------------------------------------------------------------

_STR = {"type": "string"}
_STR_OR_NULL = {"type": ["string", "null"]}
_STR_LIST = {"type": "array", "items": _STR}

SOURCE_OUT = {
    "type": "object",
    "required": ["name", "kind", "origin", "tier", "is_boundary", "reasons"],
    "properties": {
        "name": _STR,
        "kind": dict(_STR_OR_NULL),
        "origin": dict(_STR_OR_NULL),
        "tier": {"enum": TRUST_TIERS},
        "is_boundary": {"type": "boolean"},
        "reasons": dict(_STR_LIST),
    },
}

EDGE_OUT = {
    "type": "object",
    "required": ["source", "tier", "operation", "op_kind", "revalidated", "revalidation", "is_boundary_read"],
    "properties": {
        "source": _STR,
        "tier": {"enum": TRUST_TIERS},
        "operation": _STR,
        "op_kind": {"enum": OPERATION_KINDS},
        "revalidated": {"type": "boolean"},
        "revalidation": dict(_STR_OR_NULL),
        "is_boundary_read": {"type": "boolean"},
    },
}

_EDGE_LIST = {"type": "array", "maxItems": MAX_REACHES, "items": EDGE_OUT}

ROW_OUT = {
    "type": "object",
    "required": ["name", "address", "exposure", "score", "is_exposed", "worst_tier", "sources",
                 "boundary_reads", "revalidated_reads", "trusted_reads", "unresolved_sources", "reasons"],
    "properties": {
        "name": dict(_STR_OR_NULL),
        "address": {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"},
        "exposure": {"enum": EXPOSURES},
        "score": {"type": "integer", "minimum": 0, "maximum": 100},
        "is_exposed": {"type": "boolean"},
        "worst_tier": {"enum": TRUST_TIERS},
        "sources": {"type": "array", "maxItems": MAX_SOURCES, "items": SOURCE_OUT},
        "boundary_reads": dict(_EDGE_LIST),
        "revalidated_reads": dict(_EDGE_LIST),
        "trusted_reads": dict(_EDGE_LIST),
        "unresolved_sources": {"type": "array", "maxItems": MAX_SOURCES, "items": _STR},
        "reasons": dict(_STR_LIST),
    },
}

ROWS_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {
        "items": {"type": "array", "maxItems": MAX_HANDLERS, "items": ROW_OUT},
        "total": {"type": "integer", "minimum": 0},
    },
}

_COUNT = {"type": "integer", "minimum": 0}

DATA_SCHEMA = {
    "type": "object",
    "required": ["component", "binary", "handlers_seen", "handlers_analyzed", "exposure_counts",
                 "tier_counts", "exposed_handlers", "rows"],
    "properties": {
        "component": dict(_STR_OR_NULL),
        "binary": dict(_STR_OR_NULL),
        "handlers_seen": dict(_COUNT),
        "handlers_analyzed": dict(_COUNT),
        "exposure_counts": {
            "type": "object",
            "required": EXPOSURES,
            "properties": {exposure: dict(_COUNT) for exposure in EXPOSURES},
        },
        "tier_counts": {"type": "object", "additionalProperties": dict(_COUNT)},
        "exposed_handlers": {"type": "array", "maxItems": MAX_HANDLERS, "items": _STR},
        "rows": ROWS_PAGE,
    },
}

# ---------------------------------------------------------------------------
# curation helpers
# ---------------------------------------------------------------------------


def _source_out(source: Dict[str, Any]) -> Dict[str, Any]:
    """One classified source curated as output (an empty kind / origin becomes null)."""
    return {
        "name": source["name"],
        "kind": source["kind"] or None,
        "origin": source["origin"] or None,
        "tier": source["tier"],
        "is_boundary": source["is_boundary"],
        "reasons": list(source["reasons"]),
    }


def _edge_out(edge: Dict[str, Any]) -> Dict[str, Any]:
    """One forward-reach edge curated as output (an empty revalidation name becomes null)."""
    return {
        "source": edge["source"],
        "tier": edge["tier"],
        "operation": edge["operation"],
        "op_kind": edge["op_kind"],
        "revalidated": edge["revalidated"],
        "revalidation": edge["revalidation"] or None,
        "is_boundary_read": edge["is_boundary_read"],
    }


def _row_out(row: Dict[str, Any]) -> Dict[str, Any]:
    """One handler row curated as output (an absent name / address becomes null)."""
    return {
        "name": row["name"] or None,
        "address": row["address"] or None,
        "exposure": row["exposure"],
        "score": row["score"],
        "is_exposed": row["is_exposed"],
        "worst_tier": row["worst_tier"],
        "sources": [_source_out(source) for source in row["sources"]],
        "boundary_reads": [_edge_out(edge) for edge in row["boundary_reads"]],
        "revalidated_reads": [_edge_out(edge) for edge in row["revalidated_reads"]],
        "trusted_reads": [_edge_out(edge) for edge in row["trusted_reads"]],
        "unresolved_sources": list(row["unresolved_sources"]),
        "reasons": list(row["reasons"]),
    }


# ---------------------------------------------------------------------------
# trust-boundary-provenance.scan
# ---------------------------------------------------------------------------


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)  # core.__init__ re-exports build_provenance_map and ParseError
    ctx.check()
    treat_unknown = args["treat_unknown_as_untrusted"]
    try:
        report = core.build_provenance_map(args["analysis"], treat_unknown_as_untrusted=treat_unknown)
    except core.LimitError as exc:  # a core hard cap the schema cannot express (the aggregate work budget)
        raise LimitExceededError(f"the supplied analysis exceeds a core limit: {exc}") from None
    except core.ParseError as exc:  # the caller supplied malformed facts; never analysis_failed
        raise InputError(f"the supplied analysis data is malformed: {exc}") from None
    ctx.check()
    rows = [_row_out(row) for row in report["rows"]]
    warnings: List[str] = list(report["warnings"])
    if report["truncated"]:
        ctx.mark_truncated("the supplied analysis exceeded a core limit and was truncated; at least "
                           f"{report['handlers_seen']} handlers were present")
    data: Dict[str, Any] = {
        "component": report["component"] or None,
        "binary": report["binary"] or None,
        "handlers_seen": report["handlers_seen"],
        "handlers_analyzed": report["handlers_analyzed"],
        "exposure_counts": dict(report["exposure_counts"]),
        "tier_counts": dict(report["tier_counts"]),
        "exposed_handlers": list(report["exposed_handlers"]),
        "rows": ctx.page(rows, args["offset"], args["limit"]),
    }
    return ToolResult(data, warnings=warnings)


TOOLS = [
    define_tool(
        name="trust-boundary-provenance.scan",
        title="Map a component's per-handler input trust tiers and boundary reads",
        description=(
            "Build the per-handler trust-tier and boundary-read map for one component from the caller's "
            "Binary Ninja facts: each handler's input sources (with their provenance signals) and the "
            "forward-reach of each source to its consuming operations. Classifies every source into a trust "
            "tier (wire-untrusted, authenticated-caller, locally-derived, constant, or unknown), flags a "
            "boundary read (a boundary-tier source consumed with no intervening revalidation), and emits a "
            "per-handler exposure verdict with a 0-100 score. Returns the component totals, per-exposure and "
            "per-tier counts, the exposed handlers, and a page of handler rows. Detection only: it maps where "
            "untrusted data is consumed without revalidation and emits no exploit. The map is relative to the "
            "supplied data: sources or edges missing from the input can hide a boundary read."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "bn_backward_slice", "bn_forward_reach", "bn_guards"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "treat_unknown_as_untrusted": {
                    "type": "boolean",
                    "default": True,
                    "description": "Whether a source whose provenance is not established is treated "
                    "conservatively as a boundary (untrusted) tier. Default true.",
                },
                "offset": offset_schema("Index of the first handler row to return."),
                "limit": limit_schema(50, 500, "Most handler rows to return (default 50)."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=DATA_SCHEMA,
    )
]
