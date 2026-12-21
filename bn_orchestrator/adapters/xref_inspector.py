"""Adapter for the xref-inspector plugin (Xref Inspector): three bn_analysis tools.

Xref Inspector classifies how the code at each cross-reference uses the referenced address (``READ``,
``WRITE``, ``ADDR_TAKEN``, ``CALL`` or ``UNKNOWN``).  Its core never sees a file: the plugin turns Binary
Ninja IL instructions into bounded expression trees (``iltree.build_tree`` with a *describe* callback),
searches them for the expressions that point into the target (``iltree.find_references`` /
``iltree.find_field_accesses``) and classifies each one from its chain of ``(operation, operand role)``
pairs (``classifier.classify_reference``).  None of that can be computed from raw bytes, so every tool
here is ``bn_analysis``: the caller supplies the IL expression trees exactly as Binary Ninja's Python API
describes them, and the adapter feeds them to the same core entry points, with the same tier order, site
attribution and limits, as ``xref_inspector/bn_adapter.py`` does inside Binary Ninja.

Tools:

``xref-inspector.classify_xrefs``
    Mirrors ``bn_adapter.collect_xrefs`` / ``classify_site``: constants in MLIL, then LLIL, then (with
    data flow) data-flow values in MLIL, then LLIL; a site whose IL holds nothing that matches is
    ``UNKNOWN`` with its disassembly; pointers in data are ``ADDR_TAKEN``.
``xref-inspector.classify_field_xrefs``
    Mirrors ``bn_adapter.collect_type_field_xrefs``: structure member accesses at an offset, HLIL first,
    then MLIL.
``xref-inspector.classify_paths``
    The classifier alone, for callers that already have the ``(operation, role)`` chain of a reference.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..errors import InputError, LimitExceededError
from .base import (
    BN_ANALYSIS,
    SAFE_INTEGER,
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

PLUGIN_ID = "xref-inspector"
PACKAGE = "xref_inspector"

# ----------------------------------------------------------------- limits
# Sized for what an orchestrating model can relay in one call, and never above the core's own caps.
MAX_SITES = 2000
MAX_DATA_REFS = 2000
MAX_INSTRUCTIONS_PER_SITE = 32
MAX_NODES_PER_INSTRUCTION = 2048  # xref_inspector.core.iltree.TreeLimits().max_nodes
MAX_OPERANDS_PER_NODE = 256  # TreeLimits().max_children
MAX_INTS_PER_NODE = 16  # xref_inspector.core.iltree.MAX_INTS_PER_NODE
MAX_TOTAL_NODES = 200_000  # across one call; a hard cap the schema cannot express
MAX_FUNCTIONS = 10_000
MAX_LAYOUT_MEMBERS = 4096  # bn_adapter.MAX_LAYOUT_MEMBERS
MAX_RANGE_LENGTH = 1 << 32  # bn_adapter.MAX_RANGE_LENGTH: the largest range Show References accepts
MAX_REFERENCES = 5000
MAX_PATH_STEPS = 256  # xref_inspector.core.classifier.MAX_PATH_LENGTH
MAX_LABEL = 256  # xref_inspector.core.iltree.MAX_LABEL
MAX_TEXT = 4096  # instruction text in; the core keeps at most MAX_EXPR_TEXT (1024) characters
MAX_NAME = 1024  # xref_inspector.core.models.MAX_NAME_TEXT
MAX_FILTER_TEXT = 4096  # xref_inspector.core.filters.MAX_FILTER_TEXT
MAX_SUMMARY_ROWS = 50  # xref_inspector.core.report.MAX_SUMMARY_ROWS
MAX_SIZE = 1 << 16  # xref_inspector.core.models.MAX_ACCESS_SIZE
MAX_SAFE_INTEGER = (1 << 53) - 1  # the page offset is echoed back as a JSON number

ACCESS_NAMES = ("read", "write", "addr_taken", "call", "unknown")
SORT_KEYS = ("address", "function", "access", "text")  # xref_inspector.core.filters.SORT_KEYS
IL_LEVEL_NAMES = ("mlil", "llil", "hlil", "mlil_data_flow", "llil_data_flow", "disassembly", "data", "unknown")
_INT_PATTERN = r"^-?(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$"
_INT_RE = re.compile(_INT_PATTERN)
_MIN_INT = -(1 << 63)
_MAX_INT = (1 << 64) - 1

# ----------------------------------------------------------------- input schemas


def _int_schema(description: str) -> Dict[str, Any]:
    """An IL integer: a decimal/0x string, signed, in -2**63 .. 2**64-1, or a JSON integer within +-(2**53-1)."""
    return {
        "type": ["integer", "string"],
        "minimum": -SAFE_INTEGER,
        "maximum": SAFE_INTEGER,
        "pattern": _INT_PATTERN,
        "description": description,
    }


def _text_schema(description: str, limit: int) -> Dict[str, Any]:
    return {"type": "string", "maxLength": limit, "description": description}


NODE_SCHEMA = object_schema(
    {
        "op": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_LABEL,
            "description": "The expression's operation name as Binary Ninja reports it (expr.operation.name), "
            "for example MLIL_LOAD, MLIL_CONST_PTR, LLIL_STORE, HLIL_DEREF_FIELD.",
        },
        "operands": {
            "type": "array",
            "maxItems": MAX_OPERANDS_PER_NODE,
            "description": "The IL sub-expression operands, in operand order: one {role, node} per child. A list "
            "operand (call parameters) gives one entry per element, all with the same role.",
            "items": object_schema(
                {
                    "role": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_LABEL,
                        "description": "Operand name from expr.detailed_operands: src, dest, params, left, right, "
                        "output ...",
                    },
                    "node": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_NODES_PER_INSTRUCTION - 1,
                        "description": "Index of the child in this instruction's nodes; always greater than the "
                        "index of this node (list the nodes in pre-order), and each node is the operand of at most "
                        "one expression (IL expressions form a tree).",
                    },
                },
                ["role", "node"],
            ),
        },
        "ints": {
            "type": "array",
            "maxItems": MAX_INTS_PER_NODE,
            "description": "The integer operands from expr.detailed_operands, by operand name: constant (of a "
            "CONST, CONST_PTR, EXTERN_PTR, IMPORT, or the address a CONST_DATA was read from), offset (of an "
            "EXTERN_PTR, LOAD_STRUCT, STORE_STRUCT or field access) ...",
            "items": object_schema(
                {
                    "name": {"type": "string", "minLength": 1, "maxLength": MAX_LABEL, "description": "Operand name."},
                    "value": _int_schema("The integer; negative values are read as two's complement."),
                },
                ["name", "value"],
            ),
        },
        "address": address_schema(
            "Address of the instruction the expression was generated from (expr.address). Expressions from "
            "another instruction are not attributed to the site."
        ),
        "value": _int_schema(
            "Run-time value Binary Ninja's data flow knows for this expression (expr.value or possible_values when "
            "it is a ConstantValue, ConstantPointerValue or ExternalPointerValue). Only read by the data-flow tier, "
            "and only on variables, registers, arithmetic and loads."
        ),
        "size": {
            "type": "integer",
            "minimum": 0,
            "maximum": MAX_SIZE,
            "description": "Width of the expression in bytes (expr.size); the access size of a load or store.",
        },
        "label": _text_schema("Intrinsic name of an *_INTRINSIC expression (expr.intrinsic.name).", MAX_LABEL),
    },
    ["op"],
)


def _instruction_schema(levels: Sequence[str], purpose: str) -> Dict[str, Any]:
    return object_schema(
        {
            "il_level": {
                "type": "string",
                "enum": list(levels),
                "description": f"The IL the instruction comes from; {purpose}",
            },
            "text": _text_schema("The instruction's text as Binary Ninja prints it (one get_il line).", MAX_TEXT),
            "nodes": {
                "type": "array",
                "minItems": 1,
                "maxItems": MAX_NODES_PER_INSTRUCTION,
                "description": "The instruction's expression tree, flattened in pre-order: nodes[0] is the root "
                "instruction and every child index is greater than its parent's.",
                "items": NODE_SCHEMA,
            },
        },
        ["il_level", "nodes"],
    )


def _sites_schema(
    levels: Sequence[str], purpose: str, source: str, extra: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    fields: Dict[str, Any] = {
        "address": address_schema("Address of the referencing instruction."),
        "function": address_schema("Start address of the containing function; omit when there is none."),
        "disassembly": _text_schema(
            "Disassembly of the instruction (fetch_disassembly); shown when the IL holds nothing that matches.",
            MAX_TEXT,
        ),
        "instructions": {
            "type": "array",
            "maxItems": MAX_INSTRUCTIONS_PER_SITE,
            "description": "The IL instructions mapped from the site.",
            "items": _instruction_schema(levels, purpose),
        },
    }
    fields.update(extra or {})
    return {
        "type": "array",
        "maxItems": MAX_SITES,
        "description": f"The code references to classify: {source} For each site give the IL instructions Binary "
        f"Ninja maps the site's instruction to ({purpose}). A site listed twice is classified once.",
        "items": object_schema(fields, ["address", "instructions"]),
    }


FUNCTIONS_SCHEMA = {
    "type": "array",
    "maxItems": MAX_FUNCTIONS,
    "description": "Optional {address, name} pairs from bn_functions: they label the results and resolve the "
    "names of function_filter.",
    "items": object_schema(
        {
            "address": address_schema("Function start address."),
            "name": {"type": "string", "maxLength": MAX_NAME, "description": "Function name."},
        },
        ["address", "name"],
    ),
}

LAYOUT_SCHEMA = object_schema(
    {
        "base": address_schema("Start address of the data variable that contains the target start."),
        "width": {"type": "integer", "minimum": 0, "maximum": MAX_RANGE_LENGTH, "description": "Its width in bytes."},
        "members": {
            "type": "array",
            "maxItems": MAX_LAYOUT_MEMBERS,
            "description": "Structure members (get_type_info): {name, offset, width}.",
            "items": object_schema(
                {
                    "name": {"type": "string", "maxLength": MAX_NAME, "description": "Member name."},
                    "offset": {"type": "integer", "minimum": 0, "maximum": MAX_RANGE_LENGTH,
                               "description": "Member offset in bytes."},
                    "width": {"type": "integer", "minimum": 0, "maximum": MAX_RANGE_LENGTH,
                              "description": "Member width in bytes."},
                },
                ["name", "offset", "width"],
            ),
        },
        "element_width": {"type": "integer", "minimum": 1, "maximum": MAX_RANGE_LENGTH,
                          "description": "For an array variable: the element width in bytes."},
        "count": {"type": "integer", "minimum": 1, "maximum": MAX_RANGE_LENGTH,
                  "description": "For an array variable: the number of elements."},
    },
    ["base", "width"],
    description="Optional type of the data variable containing the target, to name the field each access "
    "touches (a structure: members; an array: element_width and count).",
)

ADDRESS_BITS_SCHEMA = {
    "type": "integer",
    "minimum": 1,
    "maximum": 64,
    "description": "Address width of the binary in bits (bn_binary_info: the architecture's address size times "
    "8); negative constants are read as unsigned values of this width. Default 64.",
}

XREF_ANALYSIS_SCHEMA = object_schema(
    {
        "address_bits": ADDRESS_BITS_SCHEMA,
        "sites": _sites_schema(
            ("MLIL", "LLIL"),
            "MLIL instructions are searched first, then LLIL",
            "list them with bn_xrefs (kind=code) on the target, then read each site's IL with get_il.",
        ),
        "data_refs": {
            "type": "array",
            "maxItems": MAX_DATA_REFS,
            "description": "Pointers in data that point into the target (bn_xrefs kind=data): {address, value, "
            "text}; each is reported as ADDR_TAKEN.",
            "items": object_schema(
                {
                    "address": address_schema("Address of the pointer in data."),
                    "value": address_schema("The pointer's value (bn_bytes_at), to compute the offset into the target."),
                    "text": _text_schema("Optional description, for example the data variable's name.", MAX_TEXT),
                },
                ["address"],
            ),
        },
        "functions": FUNCTIONS_SCHEMA,
        "layout": LAYOUT_SCHEMA,
    },
    ["sites"],
    description="Cross-references to the target and their IL expression trees, obtained from Binary Ninja.",
)

FIELD_ANALYSIS_SCHEMA = object_schema(
    {
        "sites": _sites_schema(
            ("HLIL", "MLIL"),
            "HLIL instructions are searched first, then MLIL",
            "list them with get_xrefs_to_field on the structure member, then read each site's IL with get_il.",
            {
                "size": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_SIZE,
                    "description": "Access width Binary Ninja records for the type-field reference "
                    "(TypeFieldReference.size); used when the IL access has no size, and for an unresolved site.",
                }
            },
        ),
        "functions": FUNCTIONS_SCHEMA,
    },
    ["sites"],
    description="Code references to one structure member and their IL expression trees, obtained from Binary Ninja.",
)

PATHS_ANALYSIS_SCHEMA = object_schema(
    {
        "references": {
            "type": "array",
            "maxItems": MAX_REFERENCES,
            "description": "One entry per reference: the chain of (operation, operand role) pairs from the IL "
            "expression that directly contains the referenced constant up to the root instruction, read from the "
            "IL of the site (get_il, bn_il_search).",
            "items": object_schema(
                {
                    "address": address_schema("Address of the referencing instruction (echoed back)."),
                    "function": address_schema("Start address of the containing function (echoed back)."),
                    "leaf_op": {
                        "type": "string",
                        "maxLength": MAX_LABEL,
                        "description": "Operation of the expression that matched (MLIL_CONST_PTR, MLIL_IMPORT, "
                        "HLIL_DEREF_FIELD ...); an IMPORT or CONST_DATA leaf is a read.",
                    },
                    "path": {
                        "type": "array",
                        "maxItems": MAX_PATH_STEPS,
                        "description": "Innermost first: path[0] is the expression that directly contains the "
                        "reference, the last entry the root instruction.",
                        "items": object_schema(
                            {
                                "op": {"type": "string", "minLength": 1, "maxLength": MAX_LABEL,
                                       "description": "Operation name of this expression (MLIL_LOAD ...)."},
                                "role": {"type": "string", "maxLength": MAX_LABEL,
                                         "description": "Role of the child operand in this expression (src, dest ...)."},
                                "position": {
                                    "type": "integer",
                                    "minimum": 0,
                                    "maximum": MAX_OPERANDS_PER_NODE,
                                    "description": "Position of the child among the operands with that role (the "
                                    "parameter number for call and intrinsic parameters).",
                                },
                                "label": _text_schema("Intrinsic name, for an *_INTRINSIC step.", MAX_LABEL),
                            },
                            ["op", "role"],
                        ),
                    },
                },
                ["path"],
            ),
        }
    },
    ["references"],
    description="IL operation/role chains of references, obtained from Binary Ninja's IL.",
)


def _page_offset_schema(description: str) -> Dict[str, Any]:
    """A paging offset; it is echoed back in the page, so it stays a JSON-safe integer."""
    return dict(offset_schema(description), maximum=MAX_SAFE_INTEGER)


def _filter_arguments() -> Dict[str, Dict[str, Any]]:
    return {
        "access_kinds": {
            "type": "array",
            "maxItems": len(ACCESS_NAMES),
            "uniqueItems": True,
            "items": {"type": "string", "enum": list(ACCESS_NAMES)},
            "description": "Only list rows with these access kinds (default: all). The summary counts every row.",
        },
        "function_filter": _text_schema(
            "Only list rows inside these functions: the plugin's comma-separated list of function names and 0x "
            "start addresses (names are resolved against analysis.functions).",
            MAX_FILTER_TEXT,
        ),
        "offsets": _text_schema(
            "Only list rows at these offsets into the target or fields: comma-separated offsets, low-high ranges "
            "(inclusive) and field names, as in the plugin's filter dialog.",
            MAX_FILTER_TEXT,
        ),
        "text": _text_schema("Only list rows whose IL text contains this (case insensitive).", MAX_FILTER_TEXT),
        "unresolved_only": {
            "type": "boolean",
            "default": False,
            "description": "Only list the code references whose IL held nothing that matched.",
        },
        "sort": {
            "type": "string",
            "enum": list(SORT_KEYS),
            "default": "address",
            "description": "Row order: address, function (by name), access (READ, WRITE, ADDR_TAKEN, CALL, "
            "UNKNOWN) or text. Default address.",
        },
        "descending": {"type": "boolean", "default": False, "description": "Reverse the row order."},
        "offset": _page_offset_schema("Index of the first row to return."),
        "limit": limit_schema(100, 1000, "Most rows to return (default 100, at most 1000)."),
    }


# ----------------------------------------------------------------- data schemas

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
}
COUNTS = {
    "type": "object",
    "required": list(ACCESS_NAMES),
    "properties": {name: {"type": "integer", "minimum": 0} for name in ACCESS_NAMES},
    "additionalProperties": False,
}
ROW = {
    "type": "object",
    "required": ["address", "function", "function_name", "access", "text", "offset", "size", "field", "il_level"],
    "properties": {
        "address": HEX,
        "function": HEX_OR_NULL,
        "function_name": {"type": ["string", "null"]},
        "access": {"enum": list(ACCESS_NAMES)},
        "text": {"type": "string"},
        "offset": {"type": ["integer", "null"], "minimum": 0},
        "size": {"type": ["integer", "null"], "minimum": 1},
        "field": {"type": ["string", "null"]},
        "il_level": {"enum": list(IL_LEVEL_NAMES)},
    },
}
SUMMARY_ROW = {
    "type": "object",
    "required": ["total", "counts", "strongest"],
    "properties": {"total": {"type": "integer"}, "counts": COUNTS, "strongest": {"enum": list(ACCESS_NAMES) + [None]}},
}
COLLECTION_DATA_SCHEMA = {
    "type": "object",
    "required": ["target", "sites", "summary", "shown", "functions", "fields", "filter", "rows", "complete"],
    "properties": {
        "target": {
            "type": "object",
            "required": ["kind", "name", "start", "last", "length"],
            "properties": {
                "kind": {"type": "string", "enum": ["address", "type_field"],
                         "description": "address: an address range; type_field: a structure member."},
                "name": {"type": "string", "description": "Display name of the target."},
                "start": {**HEX_OR_NULL, "description": "First address of the target (null for a type_field)."},
                "last": {**HEX_OR_NULL, "description": "Last address of the target, inclusive (null for a type_field)."},
                "length": {"type": "integer", "minimum": 0, "description": "Length of the target in bytes."},
                "type_name": {"type": "string", "description": "type_field only: the structure type name."},
                "member": {"type": ["string", "null"],
                           "description": "type_field only: the member path, or null for the whole type."},
                "field_offset": {"type": "integer", "minimum": 0,
                                 "description": "type_field only: offset of the member from the start of the type, in bytes."},
            },
        },
        "sites": {
            "type": "object",
            "required": ["code", "data", "unresolved", "data_flow", "pruned", "duplicates"],
            "properties": {
                "code": {"type": "integer", "minimum": 0, "description": "Code reference sites classified."},
                "data": {"type": "integer", "minimum": 0, "description": "Data pointer sites (each reported as address taken)."},
                "unresolved": {"type": "integer", "minimum": 0,
                               "description": "Code sites whose IL matched nothing (reported as unknown)."},
                "data_flow": {"type": "integer", "minimum": 0, "description": "Sites resolved only by the data-flow tier."},
                "pruned": {"type": "integer", "minimum": 0,
                           "description": "Sites whose IL exceeded the tree limits and was not searched completely."},
                "duplicates": {"type": "integer", "minimum": 0, "description": "Sites listed more than once (classified once)."},
            },
        },
        "summary": {"type": "object", "required": ["total", "counts"],
                    "properties": {"total": {"type": "integer", "minimum": 0, "description": "Rows before filtering."},
                                   "counts": COUNTS}},
        "shown": {"type": "object", "required": ["total", "counts"],
                  "properties": {"total": {"type": "integer", "minimum": 0, "description": "Rows after filtering."},
                                 "counts": COUNTS}},
        "functions": {
            "type": "object",
            "required": ["total", "items"],
            "properties": {
                "items": {
                    "type": "array",
                    "maxItems": MAX_SUMMARY_ROWS,
                    "items": {**SUMMARY_ROW, "required": SUMMARY_ROW["required"] + ["function", "name"]},
                }
            },
        },
        "fields": {
            "type": "object",
            "required": ["total", "items"],
            "properties": {
                "items": {
                    "type": "array",
                    "maxItems": MAX_SUMMARY_ROWS,
                    "items": {**SUMMARY_ROW, "required": SUMMARY_ROW["required"] + ["field"]},
                }
            },
        },
        "filter": {"type": "array", "maxItems": 8, "items": {"type": "string"}},
        "rows": {**PAGE, "properties": {"items": {"type": "array", "items": ROW}}},
        "complete": {"type": "boolean"},
    },
}
PATHS_DATA_SCHEMA = {
    "type": "object",
    "required": ["summary", "references"],
    "properties": {
        "summary": {"type": "object", "required": ["total", "counts", "unknown_ops"],
                    "properties": {
                        "total": {"type": "integer", "minimum": 0, "description": "References classified."},
                        "counts": COUNTS,
                        "unknown_ops": {"type": "integer", "minimum": 0,
                                        "description": "Distinct operation names seen that have no classifier rule."},
                    }},
        "references": {
            **PAGE,
            "properties": {
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["index", "address", "function", "access", "kinds", "decisive_step", "unknown_ops"],
                        "properties": {
                            "index": {"type": "integer", "minimum": 0,
                                      "description": "Position of the reference in the request."},
                            "address": {**HEX_OR_NULL, "description": "Address of the referencing instruction, or null."},
                            "function": {**HEX_OR_NULL, "description": "Start address of the containing function, or null."},
                            "access": {"enum": list(ACCESS_NAMES),
                                       "description": "The decided access kind (kinds[0])."},
                            "kinds": {"type": "array", "minItems": 1, "maxItems": 2,
                                      "items": {"enum": list(ACCESS_NAMES)},
                                      "description": "The access kinds (two for an atomic read-modify-write)."},
                            "decisive_step": {
                                "type": ["object", "null"],
                                "required": ["index", "op", "role"],
                                "properties": {
                                    "index": {"type": "integer", "minimum": 0,
                                              "description": "Index within the path of the step that decided the access."},
                                    "op": {"type": ["string", "null"], "description": "Normalized operation of that step."},
                                    "role": {"type": ["string", "null"], "description": "Normalized operand role of that step."},
                                },
                                "description": "The path step that decided the access, or null when none did.",
                            },
                            # the leaf operation plus every step of the path
                            "unknown_ops": {"type": "array", "maxItems": MAX_PATH_STEPS + 1,
                                            "items": {"type": "string"},
                                            "description": "Operation names on this reference's path that have no classifier rule."},
                        },
                    },
                }
            },
        },
    },
}

# ----------------------------------------------------------------- core access


def _core(ctx: CallContext) -> SimpleNamespace:
    """The core modules this adapter uses, imported lazily (a missing plugin answers plugin_unavailable)."""
    names = ("models", "classifier", "iltree", "filters", "layout", "export", "errors")
    return SimpleNamespace(**{name: ctx.import_core(PLUGIN_ID, PACKAGE, name) for name in names})


def _access_name(kind: Any) -> str:
    return str(kind.value).lower()


def _level_name(level: str) -> str:
    return level.lower().replace(" ", "_") if level else "unknown"


def _parse_int(value: Any, where: str) -> int:
    """An IL integer argument (JSON integer or decimal/0x string, optionally negative; shape checked by the schema)."""
    if isinstance(value, int) and not isinstance(value, bool):
        number = value
    elif isinstance(value, str) and _INT_RE.fullmatch(value):
        negative = value.startswith("-")
        digits = value[1:] if negative else value
        number = int(digits, 16) if digits[:2] in ("0x", "0X") else int(digits, 10)
        number = -number if negative else number
    else:  # pragma: no cover - the input schema admits only the two forms above
        raise InputError(f"{where} must be an integer or a decimal/0x string")
    if not _MIN_INT <= number <= _MAX_INT:
        raise InputError(f"{where} does not fit in 64 bits")
    return number


# ----------------------------------------------------------------- IL trees


@dataclass(frozen=True)
class _Instruction:
    level: str
    text: str
    plain: Tuple[Any, ...]  # iltree.NodeInfo without data-flow values (bn_adapter.describe_il)
    valued: Tuple[Any, ...]  # with values on value-source expressions (bn_adapter.describe_il_values)


@dataclass(frozen=True)
class _Site:
    address: int
    function: int
    disassembly: str
    instructions: Tuple[_Instruction, ...]
    size: Optional[int] = None  # a type-field reference's recorded access width


class _Budget:
    def __init__(self) -> None:
        self.nodes = 0

    def spend(self, count: int) -> None:
        self.nodes += count
        if self.nodes > MAX_TOTAL_NODES:
            raise LimitExceededError(
                f"the supplied IL holds more than {MAX_TOTAL_NODES} expression nodes in one call; split the sites "
                "over several calls",
                details={"max_total_nodes": MAX_TOTAL_NODES},
            )


def _parse_instruction(core: SimpleNamespace, raw: Dict[str, Any], where: str, budget: _Budget) -> _Instruction:
    nodes = raw["nodes"]
    budget.spend(len(nodes))
    plain: List[Any] = []
    valued: List[Any] = []
    parents: Dict[int, int] = {}
    for index, node in enumerate(nodes):
        here = f"{where}.nodes[{index}]"
        children = []
        for position, operand in enumerate(node.get("operands", [])):
            child = operand["node"]
            if not index < child < len(nodes):
                raise InputError(
                    f"{here}.operands[{position}].node is {child}, but a child must be a later node of the same "
                    f"instruction (index {index + 1} .. {len(nodes) - 1}); the node list looks truncated or is not "
                    "in pre-order",
                    details={"path": f"{here}.operands[{position}].node"},
                )
            if child in parents:
                # A shared sub-expression would be expanded once per use: a few hundred nodes could stand for
                # an exponentially large tree.  Binary Ninja IL expressions always form a tree.
                raise InputError(
                    f"{here}.operands[{position}].node is {child}, which is already an operand of node "
                    f"{parents[child]}; every node is the operand of at most one expression (IL expressions form "
                    "a tree: list a repeated sub-expression once per use)",
                    details={"path": f"{here}.operands[{position}].node"},
                )
            parents[child] = index
            children.append((operand["role"], child))
        ints = tuple(
            (item["name"], _parse_int(item["value"], f"{here}.ints[{position}].value"))
            for position, item in enumerate(node.get("ints", []))
        )
        address = parse_address(node["address"], f"{here}.address") if "address" in node else None
        value = _parse_int(node["value"], f"{here}.value") if "value" in node else None
        info = core.iltree.NodeInfo(
            node["op"], tuple(children), ints, address, None, node.get("size"), node.get("label", "")
        )
        plain.append(info)
        # bn_adapter.describe_il(values=True) records a data-flow value only on value-source expressions.
        source = core.classifier.normalize_op(node["op"]) in core.classifier.VALUE_SOURCE_OPS
        valued.append(replace(info, value=value) if source and value is not None else info)
    text = core.models.clean_text(raw.get("text", ""), core.models.MAX_EXPR_TEXT)
    return _Instruction(raw["il_level"], text, tuple(plain), tuple(valued))


def _parse_sites(core: SimpleNamespace, sites: Sequence[Dict[str, Any]], ctx: CallContext) -> List[_Site]:
    budget = _Budget()
    parsed = []
    for index, site in enumerate(sites):
        ctx.check()
        where = f"$.analysis.sites[{index}]"
        function = (
            parse_address(site["function"], f"{where}.function") if "function" in site else core.models.NO_FUNCTION
        )
        instructions = tuple(
            _parse_instruction(core, raw, f"{where}.instructions[{position}]", budget)
            for position, raw in enumerate(site["instructions"])
        )
        parsed.append(
            _Site(
                parse_address(site["address"], f"{where}.address"),
                function,
                core.models.clean_text(site.get("disassembly", ""), core.models.MAX_EXPR_TEXT),
                instructions,
                site.get("size"),
            )
        )
    return parsed


def _tree(core: SimpleNamespace, instruction: _Instruction, valued: bool) -> Any:
    nodes = instruction.valued if valued else instruction.plain
    return core.iltree.build_tree(0, nodes.__getitem__, core.iltree.DEFAULT_LIMITS)


# ----------------------------------------------------------------- collection


@dataclass(frozen=True)
class _Access:
    """bn_adapter.SiteAccess: one way the instruction at a site uses the target."""

    kind: Any
    text: str
    offset: Optional[int]
    size: Optional[int]
    level: str


class _Collection:
    """bn_adapter.Collection + _Collector: results de-duplicated by XrefResult.key, sites visited once."""

    def __init__(self) -> None:
        self.results: List[Any] = []
        self.seen: set = set()
        self.visited: set = set()
        self.code = 0
        self.data = 0
        self.unresolved = 0
        self.data_flow = 0
        self.pruned = 0
        self.duplicates = 0

    def visit(self, kind: str, function: int, address: int) -> bool:
        key = (kind, function, address)
        if key in self.visited:
            self.duplicates += 1
            return False
        self.visited.add(key)
        return True

    def add(self, result: Any) -> None:
        if result.key not in self.seen:
            self.seen.add(result.key)
            self.results.append(result)


def _site_accesses(
    core: SimpleNamespace, site: _Site, target: Any, bits: int, data_flow: bool
) -> Tuple[List[_Access], bool, bool]:
    """bn_adapter.classify_site: the accesses, whether the IL matched, whether an IL tree was pruned."""
    iltree = core.iltree
    mlil = [item for item in site.instructions if item.level == "MLIL"]
    llil = [item for item in site.instructions if item.level == "LLIL"]
    tiers = [(iltree.TIER_CONSTANT, mlil, "MLIL"), (iltree.TIER_CONSTANT, llil, "LLIL")]
    if data_flow:
        tiers += [(iltree.TIER_VALUE, mlil, "MLIL data flow"), (iltree.TIER_VALUE, llil, "LLIL data flow")]
    accesses: List[_Access] = []
    seen: set = set()
    pruned = False
    for tier, roots, level in tiers:
        for instruction in roots:
            tree = _tree(core, instruction, tier == iltree.TIER_VALUE)
            result = iltree.find_references(
                tree,
                target.start,
                target.end,
                address_bits=bits,
                site=site.address,
                strict_site=True,
                limits=iltree.DEFAULT_LIMITS,
                tier=tier,
            )
            pruned = pruned or result.truncated
            for reference in result.references:
                for kind in reference.kinds:
                    offset = reference.value - target.start
                    if (kind, offset) not in seen:
                        seen.add((kind, offset))
                        accesses.append(_Access(kind, instruction.text, offset, reference.access_size, level))
        if accesses:
            return accesses, True, pruned
    unknown = core.models.AccessKind.UNKNOWN
    return [_Access(unknown, site.disassembly, None, None, "disassembly")], False, pruned


def _field_accesses(core: SimpleNamespace, site: _Site, field_offset: int) -> Tuple[List[_Access], bool]:
    """bn_adapter._classify_field_site: member accesses at the offset, HLIL first, then MLIL."""
    accesses: List[_Access] = []
    seen: set = set()
    pruned = False
    for level in ("HLIL", "MLIL"):
        for instruction in (item for item in site.instructions if item.level == level):
            tree = _tree(core, instruction, False)
            result = core.iltree.find_field_accesses(
                tree, field_offset, site=site.address, strict_site=True, limits=core.iltree.DEFAULT_LIMITS
            )
            pruned = pruned or result.truncated
            for reference in result.references:
                for kind in reference.kinds:
                    if (kind, 0) not in seen:
                        seen.add((kind, 0))
                        accesses.append(_Access(kind, instruction.text, 0, reference.access_size, level))
        if accesses:
            break
    return accesses, pruned


def _layout(core: SimpleNamespace, raw: Optional[Dict[str, Any]]) -> Tuple[Any, int]:
    """bn_adapter._target_layout: the layout (only a structure or an array names fields) and the variable start."""
    if raw is None:
        return None, 0
    base = parse_address(raw["base"], "$.analysis.layout.base")
    layout_module = core.layout
    members = raw.get("members", [])
    if members and "element_width" in raw:
        raise InputError("$.analysis.layout describes either a structure (members) or an array (element_width), not both")
    if members:
        built = tuple(
            layout_module.Member(
                core.models.clean_text(item["name"], core.models.MAX_NAME_TEXT),
                item["offset"],
                layout_module.Layout(item["width"]),
            )
            for item in members
        )
        layout = layout_module.Layout(raw["width"], built)
    elif "element_width" in raw:
        if "count" not in raw:
            raise InputError("$.analysis.layout.element_width needs count (the number of array elements)")
        layout = layout_module.Layout(raw["width"], element=layout_module.Layout(raw["element_width"]), count=raw["count"])
    else:
        return None, 0
    return layout, base


def _names(core: SimpleNamespace, functions: Sequence[Dict[str, Any]]) -> Dict[int, str]:
    names: Dict[int, str] = {}
    for index, item in enumerate(functions):
        address = parse_address(item["address"], f"$.analysis.functions[{index}].address")
        names.setdefault(address, core.models.clean_text(item["name"], core.models.MAX_NAME_TEXT))
    return names


def _function_set(core: SimpleNamespace, text: Optional[str], names: Dict[int, str], ctx: CallContext) -> Any:
    """bn_adapter.resolve_function_filter, against the supplied functions: start addresses, unmatched items warned."""
    if text is None:
        return None, ()
    try:
        spec = core.filters.parse_function_filter(text.strip())
    except core.errors.ParseError as exc:
        raise InputError(f"function_filter is malformed: {exc}") from None
    if spec.empty:  # plugin._function_list: an empty list means every function
        return None, ()
    starts = set(spec.addresses)
    by_name: Dict[str, set] = {}
    for address, name in names.items():
        by_name.setdefault(name, set()).add(address)
    missing = []
    for name in spec.names:
        if by_name.get(name):
            starts |= by_name[name]
        else:
            missing.append(name)
    if missing:
        ctx.warn(
            "function_filter names that match no function of analysis.functions: " + ", ".join(missing[:20])
            + (" ..." if len(missing) > 20 else "")
        )
    labels = tuple(core.models.format_address(address) for address in spec.addresses) + spec.names
    return frozenset(starts), labels


def _counts(summary: Dict[Any, int]) -> Dict[str, int]:
    return {_access_name(kind): count for kind, count in summary.items()}


def _summary_rows(core: SimpleNamespace, grouped: Dict[Any, Dict[Any, int]]) -> List[Tuple[Any, Dict[Any, int], int]]:
    rows = [(key, counts, sum(counts.values())) for key, counts in grouped.items()]
    rows.sort(key=lambda row: (-row[2], row[0]))  # most rows first; keys of one summary share a type
    return rows


def _strongest(core: SimpleNamespace, counts: Dict[Any, int]) -> Optional[str]:
    kind = core.filters.strongest_kind(kind for kind, count in counts.items() if count)
    return _access_name(kind) if kind is not None else None


def _report(
    core: SimpleNamespace,
    args: Dict[str, Any],
    ctx: CallContext,
    collection: _Collection,
    target_data: Dict[str, Any],
    names: Dict[int, str],
) -> Dict[str, Any]:
    """Summaries over every row, then the filtered, sorted, paginated rows (bn_adapter.search_info + the plugin's view)."""
    filters = core.filters
    models = core.models
    results = collection.results
    kinds = frozenset(models.AccessKind.parse(name) for name in args.get("access_kinds", ACCESS_NAMES))
    functions, labels = _function_set(core, args.get("function_filter"), names, ctx)
    try:
        offsets = filters.parse_offset_filter(args.get("offsets", "").strip())
    except core.errors.ParseError as exc:
        raise InputError(f"offsets is malformed: {exc}") from None
    text = args.get("text", "")
    if text and not models.is_clean_text(text):
        raise InputError("text contains control characters")
    chosen = filters.XrefFilter(
        kinds=kinds,
        functions=functions,
        function_labels=labels,
        offsets=offsets,
        text=text,
        unresolved_only=args["unresolved_only"],
    )
    shown = filters.sort_xrefs(chosen.apply(results), args["sort"], reverse=args["descending"], names=names)

    function_rows = _summary_rows(core, filters.function_counts(results))
    field_rows = _summary_rows(core, filters.field_counts(results))
    for label, rows in (("functions", function_rows), ("fields", field_rows)):
        if len(rows) > MAX_SUMMARY_ROWS:
            ctx.mark_truncated(
                f"the {label} summary lists the {MAX_SUMMARY_ROWS} {label} with the most rows of {len(rows)}"
            )

    def function_item(row: Tuple[Any, Dict[Any, int], int]) -> Dict[str, Any]:
        start, counts, total = row
        inside = start != models.NO_FUNCTION
        return {
            "function": hex_address(start) if inside else None,
            "name": names.get(start) if inside else None,
            "total": total,
            "counts": _counts(counts),
            "strongest": _strongest(core, counts),
        }

    def row_item(result: Any) -> Dict[str, Any]:
        inside = result.in_function
        return {
            "address": hex_address(result.addr),
            "function": hex_address(result.func_addr) if inside else None,
            "function_name": names.get(result.func_addr) if inside else None,
            "access": _access_name(result.access),
            "text": result.il_expr_text,
            "offset": result.offset,
            "size": result.size,
            "field": result.field or None,
            "il_level": _level_name(result.il_level),
        }

    complete = collection.pruned == 0  # every supplied IL tree was searched completely
    if collection.pruned:
        ctx.mark_truncated(
            f"the IL of {collection.pruned} site(s) was larger than the core's tree limits and was not searched "
            "completely; accesses in the cut part are missing"
        )
    if collection.unresolved:
        ctx.warn(
            f"{collection.unresolved} code reference(s) held no IL expression matching the target in the supplied "
            "IL; they are reported as unknown with their disassembly (supply MLIL and LLIL, with data-flow values, "
            "to resolve them)"
        )
    if collection.duplicates:
        ctx.warn(f"{collection.duplicates} site(s) were listed more than once and were classified once")
    if not results:
        ctx.warn("no references were supplied; nothing was classified (an empty result says nothing about the binary)")
    return {
        "target": target_data,
        "sites": {
            "code": collection.code,
            "data": collection.data,
            "unresolved": collection.unresolved,
            "data_flow": collection.data_flow,
            "pruned": collection.pruned,
            "duplicates": collection.duplicates,
        },
        "summary": {"total": len(results), "counts": _counts(filters.summarize(results))},
        "shown": {"total": len(shown), "counts": _counts(filters.summarize(shown))},
        "functions": {"total": len(function_rows), "items": [function_item(row) for row in function_rows[:MAX_SUMMARY_ROWS]]},
        "fields": {
            "total": len(field_rows),
            "items": [
                {"field": name, "total": total, "counts": _counts(counts), "strongest": _strongest(core, counts)}
                for name, counts, total in field_rows[:MAX_SUMMARY_ROWS]
            ],
        },
        "filter": chosen.describe(),
        "rows": ctx.page([row_item(result) for result in shown], args["offset"], args["limit"]),
        "complete": complete,
    }


def _classify_xrefs(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _core(ctx)
    models = core.models
    analysis = args["analysis"]
    start = parse_address(args["start"], "start")
    end = parse_address(args["end"], "end") if "end" in args else start + 1
    if not start < end <= models.MAX_ADDRESS + 1:
        raise InputError("end must be greater than start (the target is [start, end), end exclusive)")
    if end - start > MAX_RANGE_LENGTH:
        raise InputError(f"the target is longer than {MAX_RANGE_LENGTH} bytes (the plugin's largest selection)")
    # bn_adapter._target_name: the symbol name, else the start address (also for a name that cleans to nothing)
    name = models.clean_text(args.get("target_name", ""), models.MAX_NAME_TEXT) or models.format_address(start)
    target = core.export.Target(start, end, name)
    bits = analysis.get("address_bits", 64)
    data_flow = args["data_flow"]
    names = _names(core, analysis.get("functions", []))
    layout, base = _layout(core, analysis.get("layout"))
    sites = _parse_sites(core, analysis["sites"], ctx)

    def field_name(offset: Optional[int], size: Optional[int]) -> str:
        if layout is None or offset is None:
            return ""
        return core.layout.field_label(layout, target.start + offset - base, size)

    collection = _Collection()
    for site in sites:
        ctx.check()
        if not collection.visit("code", site.function, site.address):
            continue
        collection.code += 1
        accesses, matched, pruned = _site_accesses(core, site, target, bits, data_flow)
        if not matched:
            collection.unresolved += 1
        elif accesses[0].level.endswith("data flow"):
            collection.data_flow += 1
        if pruned:
            collection.pruned += 1
        for access in accesses:
            collection.add(
                models.XrefResult(
                    site.address,
                    site.function,
                    access.kind,
                    access.text,
                    access.offset,
                    access.size,
                    field_name(access.offset, access.size),
                    access.level,
                )
            )
    for index, item in enumerate(analysis.get("data_refs", [])):
        pointer = parse_address(item["address"], f"$.analysis.data_refs[{index}].address")
        if not collection.visit("data", models.NO_FUNCTION, pointer):
            continue
        collection.data += 1
        value = parse_address(item["value"], f"$.analysis.data_refs[{index}].value") if "value" in item else None
        offset = value - target.start if value is not None and target.start <= value < target.end else None
        text = models.clean_text(item.get("text") or "pointer in data", models.MAX_EXPR_TEXT)
        collection.add(
            models.XrefResult(
                pointer, models.NO_FUNCTION, models.AccessKind.ADDR_TAKEN, text, offset, None, field_name(offset, None), "data"
            )
        )
    target_data = {
        "kind": "address",
        "name": target.name,
        "start": hex_address(target.start),
        "last": hex_address(target.end - 1),
        "length": target.length,
    }
    if layout is None and "layout" in analysis:
        ctx.warn("analysis.layout has neither members nor an array element; fields are not named")
    return ToolResult(_report(core, args, ctx, collection, target_data, names))


def _classify_field_xrefs(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _core(ctx)
    models = core.models
    analysis = args["analysis"]
    field_offset = args["field_offset"]
    width = args.get("width", 1)
    member = models.clean_text(args.get("member", ""), models.MAX_NAME_TEXT)  # optional: the whole type
    type_name = models.clean_text(args["type_name"], models.MAX_NAME_TEXT)
    if not type_name:
        raise InputError("type_name is empty after removing control characters")
    # bn_adapter.TypeField.target
    label = models.clean_text(f"{type_name}.{member}" if member else type_name, models.MAX_NAME_TEXT)
    target = core.export.Target(field_offset, field_offset + max(1, width), label, "type-field")
    names = _names(core, analysis.get("functions", []))
    sites = _parse_sites(core, analysis["sites"], ctx)
    collection = _Collection()
    for site in sites:
        ctx.check()
        if not collection.visit("code", site.function, site.address):
            continue
        collection.code += 1
        accesses, pruned = _field_accesses(core, site, field_offset)
        if pruned:
            collection.pruned += 1
        if not accesses:
            collection.unresolved += 1
            accesses = [_Access(models.AccessKind.UNKNOWN, site.disassembly, 0, site.size, "disassembly")]
        for access in accesses:
            # bn_adapter.collect_type_field_xrefs: the IL access width, else the reference's recorded width
            collection.add(
                models.XrefResult(
                    site.address, site.function, access.kind, access.text, 0, access.size or site.size, member,
                    access.level,
                )
            )
    target_data = {
        "kind": "type_field",
        "name": target.name,
        "start": None,
        "last": None,
        "length": target.length,
        "type_name": type_name,
        "member": member or None,
        "field_offset": field_offset,
    }
    return ToolResult(_report(core, args, ctx, collection, target_data, names))


def _classify_paths(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _core(ctx)
    classifier = core.classifier
    models = core.models
    rows = []
    totals = {kind: 0 for kind in models.ACCESS_KINDS}
    all_unknown: Dict[str, None] = {}  # insertion-ordered set: O(1) membership over many references
    shown_ops: Dict[str, str] = {}  # raw operation name -> clean display text (no controls or bidi overrides)

    def display(op: str) -> str:
        if op not in shown_ops:
            shown_ops[op] = models.clean_text(op, MAX_LABEL) or "�"
        return shown_ops[op]

    for index, item in enumerate(args["analysis"]["references"]):
        if index % 256 == 0:
            ctx.check()
        where = f"$.analysis.references[{index}]"
        steps = item["path"]
        path = [(step["op"], step["role"]) for step in steps]
        positions = [step.get("position", -1) for step in steps]
        labels = [step.get("label", "") for step in steps]
        leaf = item.get("leaf_op", "")
        kinds = classifier.classify_reference(path, leaf_op=leaf, positions=positions, labels=labels)
        decisive = classifier.decisive_step(path)
        unknown: Dict[str, None] = {}
        for op in ([leaf] if leaf else []) + [step["op"] for step in steps]:
            if not classifier.is_known_op(op):
                unknown[display(op)] = None
        all_unknown.update(unknown)
        totals[kinds[0]] += 1
        rows.append(
            {
                "index": index,
                "address": hex_address(parse_address(item["address"], f"{where}.address")) if "address" in item else None,
                "function": hex_address(parse_address(item["function"], f"{where}.function"))
                if "function" in item
                else None,
                "access": _access_name(kinds[0]),
                "kinds": [_access_name(kind) for kind in kinds],
                "decisive_step": None
                if decisive < 0
                else {
                    "index": decisive,
                    "op": classifier.normalize_op(path[decisive][0]) or None,
                    "role": classifier.normalize_role(path[decisive][1]) or None,
                },
                "unknown_ops": list(unknown),
            }
        )
    if all_unknown:
        shown = ", ".join(op[:64] for op in list(all_unknown)[:20])
        ctx.warn(
            f"operation names without a classifier rule (classified conservatively, usually as unknown): {shown}"
            + (" ..." if len(all_unknown) > 20 else "")
        )
    if not rows:
        ctx.warn("no references were supplied; nothing was classified")
    return ToolResult(
        {
            "summary": {"total": len(rows), "counts": _counts(totals), "unknown_ops": len(all_unknown)},
            "references": ctx.page(rows, args["offset"], args["limit"]),
        }
    )


# ----------------------------------------------------------------- tools

_XREF_ARGUMENTS = {
    "analysis": XREF_ANALYSIS_SCHEMA,
    "start": address_schema("Start address of the target (the data variable, function or range inspected)."),
    "end": address_schema("End of the target, exclusive; default start + 1 (a single address)."),
    "target_name": {"type": "string", "maxLength": MAX_NAME, "description": "Display name of the target (optional)."},
    "data_flow": {
        "type": "boolean",
        "default": True,
        "description": "Allow the data-flow tier (expressions whose supplied value lies in the target), as the "
        "plugin's setting does. Default true.",
    },
    **_filter_arguments(),
}

_FIELD_ARGUMENTS = {
    "analysis": FIELD_ANALYSIS_SCHEMA,
    "type_name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME,
                  "description": "Name of the structure type (get_type_info)."},
    "member": {"type": "string", "maxLength": MAX_NAME,
               "description": "Path of the member inside the type (timeout, inner.y)."},
    "field_offset": {"type": "integer", "minimum": 0, "maximum": MAX_RANGE_LENGTH,
                     "description": "Offset of the member from the start of the type, in bytes."},
    "width": {"type": "integer", "minimum": 1, "maximum": MAX_SIZE,
              "description": "Width of the member in bytes (default 1)."},
    **_filter_arguments(),
}

_PATH_ARGUMENTS = {
    "analysis": PATHS_ANALYSIS_SCHEMA,
    "offset": _page_offset_schema("Index of the first reference to return."),
    "limit": limit_schema(100, 1000, "Most references to return (default 100, at most 1000)."),
}

TOOLS = [
    define_tool(
        name="xref-inspector.classify_xrefs",
        title="Classify cross-references by access type",
        description=(
            "Classify how each code reference to an address range uses it (read, write, address taken, call or "
            "unknown) from the IL expression trees of the referencing instructions, exactly as the Xref Inspector "
            "plugin does: constants in MLIL, then LLIL, then data-flow values; pointers in data are address taken. "
            "Returns per-kind counts, per-function and per-field summaries, and the filtered, sorted rows with "
            "offset into the target, access size, field name and the IL level that decided each row."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_xrefs", "get_il", "bn_il_search", "fetch_disassembly", "bn_functions", "get_type_info",
                    "bn_bytes_at", "bn_binary_info"],
        input_schema=object_schema(_XREF_ARGUMENTS, ["analysis", "start"]),
        impl=_classify_xrefs,
        data_schema=COLLECTION_DATA_SCHEMA,
    ),
    define_tool(
        name="xref-inspector.classify_field_xrefs",
        title="Classify references to a structure member",
        description=(
            "Classify how each code reference to one structure member uses it (p->field = x is a write, x = "
            "p->field a read) from the HLIL, then MLIL, expression trees of the referencing instructions, as the "
            "Xref Inspector plugin does. Returns per-kind counts, per-function summaries and the filtered, sorted "
            "rows with access size and the IL level that decided each row."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["get_xrefs_to_field", "get_il", "bn_il_search", "fetch_disassembly", "bn_functions",
                    "get_type_info"],
        input_schema=object_schema(_FIELD_ARGUMENTS, ["analysis", "type_name", "field_offset"]),
        impl=_classify_field_xrefs,
        data_schema=COLLECTION_DATA_SCHEMA,
    ),
    define_tool(
        name="xref-inspector.classify_paths",
        title="Classify IL operation chains of references",
        description=(
            "Classify references from their chains of (IL operation, operand role) pairs, innermost first, with "
            "the Xref Inspector rules: loads read, store destinations write, call destinations and jumps call, "
            "values and call parameters take the address, intrinsics by name and parameter (memcpy, memset, "
            "atomics), pointer arithmetic looked through. Returns each reference's access kinds (two for an "
            "atomic read-modify-write), the step that decided it and the operation names without a rule."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["get_il", "bn_il_search", "bn_xrefs"],
        input_schema=object_schema(_PATH_ARGUMENTS, ["analysis"]),
        impl=_classify_paths,
        data_schema=PATHS_DATA_SCHEMA,
    ),
]
