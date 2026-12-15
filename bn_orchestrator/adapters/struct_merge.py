"""Adapter for the struct-merge plugin (Struct Merge): three bn_analysis tools.

The plugin's core works on structure definitions -- names, sizes, members with
offsets, sizes and types, inline structures, base structures and typedefs --
that the plugin reads from a Binary Ninja view's type list.  The orchestrator
has no Binary Ninja, so the caller supplies those definitions in the
``analysis`` argument (as a Binary Ninja MCP server lists them) and the
adapter turns them into the core's model exactly as the plugin's
``bn_adapter`` does: ``StructDef``/``Member``/``BaseRef`` objects, a
``TypeGraph`` holding the structures and typedefs, and a ``TypeCanon`` over it.
Nothing is derived from file bytes.

Tools:

* ``struct-merge.find_duplicates`` -- ``compare.scan_duplicates``: identical,
  same-layout and similar groups of merge candidates.
* ``struct-merge.diff`` -- ``compare.compare_structs`` and
  ``compare.similarity_score``: two structures member by member.
* ``struct-merge.merge`` -- ``compare.referenced_duplicates``,
  ``merge.merge_structs`` and ``rewriter.build_rewrite_plan``: a merge preview
  (the merged definition, every conflict and choice, and the type-list places
  the merge would retype).  Nothing is changed anywhere.
"""

from __future__ import annotations

import functools
import hashlib
import re
from bisect import bisect_right
from typing import Any, Dict, List, Optional, Tuple

from ..errors import InputError
from .base import BN_ANALYSIS, CallContext, ToolResult, define_tool, limit_schema, object_schema, offset_schema

PLUGIN_ID = "struct-merge"
PACKAGE = "struct_merge"

# Limits of the core (struct_merge.core.limits) the schemas and outputs rely on.
MAX_NAME_LENGTH = 4096  # limits.MAX_NAME_LENGTH
MAX_TYPE_TEXT_LENGTH = 16384  # limits.MAX_TYPE_TEXT_LENGTH
MAX_STRUCT_SIZE = 1 << 32  # limits.MAX_STRUCT_SIZE
MAX_MERGE_INPUTS = 64  # limits.MAX_MERGE_INPUTS: structures one merge accepts
MAX_MERGE_UNITS = 64  # limits.MAX_MERGE_UNITS: merges done in one operation (chosen one plus cascade)
MAX_SHARED_ROWS = 50  # report.MAX_SHARED_ROWS: shared member places shown per similar group
MAX_EXPR_DEPTH = 64  # limits.MAX_EXPR_DEPTH: levels of a type expression (pointer of array of ...)

# Bounds sized for what an orchestrating model can relay in one call (far below the core's own limits).
MAX_STRUCTURES = 2000
MAX_MEMBERS = 4096
MAX_TYPEDEFS = 5000
MAX_BASES = 64
INLINE_LEVELS = 3  # levels of inline (anonymous) structures/unions the schema describes
MAX_DECISIONS = 1000
MAX_DECISION_PASSES = 8

# Output caps (every cut is reported through meta.truncated and a warning).
MAX_GROUP_NAMES = 256
MAX_SUBSETS = 32
MAX_LISTED = 256
MAX_EQUIVALENT = 64
MAX_MERGED_MEMBERS = 8192
MAX_CHOICES = 200
MAX_SITES = 500
MAX_SUBSTITUTIONS = MAX_MERGE_UNITS * MAX_MERGE_INPUTS
MAX_REPORT_CHARS = 100_000

POLICIES = ("prefer_named", "prefer_wider", "union_on_conflict")
KINDS = ("struct", "union", "class")

BN_SOURCES = ("get_type_info", "list_local_types", "search_types", "get_user_defined_type")

# A type text that names one type, optionally through pointers and arrays: ``struct Node*``, ``Foo[0x4]``.
_SIMPLE_TYPE = re.compile(
    r"\s*(?:(struct|union|class|enum)\s+)?(?:const\s+)?([A-Za-z_$?@][A-Za-z0-9_$?@:]*)\s*"
    r"((?:\*\s*(?:const\s*)?)*)((?:\[\s*(?:0[xX][0-9a-fA-F]+|[0-9]+)\s*\]\s*)*)"
)
_DIMENSION = re.compile(r"0[xX][0-9a-fA-F]+|[0-9]+")
_QUALIFIERS = ("const", "volatile")
# The declarator of a function pointer text: ``*``, ``**``, ``* const``, optionally followed by a name.
_FUNCTION_DECLARATOR = re.compile(r"\s*((?:\*\s*(?:const\b\s*)?)+)(?:[A-Za-z_$?@][A-Za-z0-9_$?@:]*)?\s*")
# A parameter text ending in a name (``struct Foo* item``); the name follows a space, ``*`` or ``&``.
_PARAMETER_NAME = re.compile(r"(.*[\s*&])([A-Za-z_][A-Za-z0-9_]*)")
# Words that end a parameter type rather than name the parameter (``unsigned int``, ``struct Foo const``).
_C_TYPE_WORDS = frozenset({"int", "char", "short", "long", "signed", "unsigned", "float", "double", "void", "bool",
                           "_Bool", "const", "volatile", "wchar_t"})

# Paging offsets stay inside JSON's exactly representable integers (an echoed offset above 2**53 cannot be returned).
MAX_OFFSET = (1 << 53) - 1

# ---------------------------------------------------------------------------
# input schema
# ---------------------------------------------------------------------------

_SIZE_FIELD = {"type": "integer", "minimum": 0, "maximum": MAX_STRUCT_SIZE}


def _member_schema(level: int) -> Dict[str, Any]:
    properties: Dict[str, Any] = {
        "name": {
            "type": "string",
            "maxLength": MAX_NAME_LENGTH,
            "description": "Member name as Binary Ninja shows it (get_type_info members[].name); empty when unnamed.",
        },
        "type": {
            "type": "string",
            "maxLength": MAX_TYPE_TEXT_LENGTH,
            "description": "Member type text as Binary Ninja prints it (get_type_info members[].type), for example "
            "'uint32_t', 'struct Node*' or 'char[0x10]'.",
        },
        "offset": dict(_SIZE_FIELD, description="Byte offset of the member (get_type_info members[].offset)."),
        "size": dict(
            _SIZE_FIELD,
            description="Width of the member in bytes (the width of its type; 0 for a flexible array). When "
            "omitted it is taken as the distance to the next member's offset, or to the end of the structure, "
            "and a warning says so: give it whenever it is known. A bit field is sized by the bytes its bits "
            "touch, as the plugin does (its size, when given, is the storage type the bits must fit).",
        ),
        "bit_position": {
            "type": "integer",
            "minimum": 0,
            "maximum": 7,
            "description": "Bit fields only: first bit inside the byte at offset (Binary Ninja keeps it in 0..7).",
        },
        "bit_width": {
            "type": "integer",
            "minimum": 0,
            "maximum": 8 * MAX_STRUCT_SIZE,
            "description": "Bit fields only: number of bits (0 or absent for an ordinary member).",
        },
        "is_padding": {
            "type": "boolean",
            "description": "Whether the member is filler; default: decided from its name and type as the plugin does "
            "(for example __padding_8 of type char[4]).",
        },
    }
    if level < INLINE_LEVELS:
        properties["inline"] = object_schema(
            {
                "kind": {"type": "string", "enum": ["struct", "union"], "default": "struct",
                         "description": "Whether the inline type is a structure or a union."},
                "members": {
                    "type": "array",
                    "maxItems": MAX_MEMBERS,
                    "description": "Members of the inline type, offsets relative to the start of this member.",
                    "items": _member_schema(level + 1),
                },
            },
            ["members"],
            description="Only for an inline (anonymous) structure or union: its members. Its size is the member's size.",
        )
    return object_schema(properties, ["name", "type", "offset"])


_STRUCTURE_SCHEMA = object_schema(
    {
        "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LENGTH,
                 "description": "Structure name (get_type_info name)."},
        "kind": {"type": "string", "enum": list(KINDS), "default": "struct",
                 "description": "struct, union or class (get_type_info kind)."},
        "size": dict(
            _SIZE_FIELD,
            description="Width of the structure in bytes. Default: the end of its last member, which then needs a size.",
        ),
        "members": {
            "type": "array",
            "maxItems": MAX_MEMBERS,
            "description": "The members (get_type_info members), each {name, type, offset, size}.",
            "items": _member_schema(1),
        },
        "bases": {
            "type": "array",
            "maxItems": MAX_BASES,
            "description": "C++ base structures, if Binary Ninja lists any: {name, offset, width}.",
            "items": object_schema(
                {
                    "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LENGTH,
                             "description": "Name of the base structure."},
                    "offset": dict(_SIZE_FIELD, description="Where the base lies inside this structure."),
                    "width": dict(_SIZE_FIELD, description="Width of the base in bytes; default: its supplied size."),
                },
                ["name", "offset"],
            ),
        },
    },
    ["name", "members"],
)

_TYPEDEF_SCHEMA = object_schema(
    {
        "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LENGTH, "description": "Typedef name."},
        "type": {"type": "string", "minLength": 1, "maxLength": MAX_TYPE_TEXT_LENGTH,
                 "description": "The type it names: get_type_info decl for a type name that is not a structure (kind "
                 "int, pointer, typedef...; underlying when given), for example 'uint16_t', 'WCHAR*' or 'struct _FOO'."},
        "size": dict(_SIZE_FIELD, description="Width of the type in bytes, when known."),
    },
    ["name", "type"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "structures": {
            "type": "array",
            "maxItems": MAX_STRUCTURES,
            "description": "Structure and union definitions from Binary Ninja: list the names with list_local_types "
            "(or search_types) and call get_type_info for each struct/union/class; add one {name, kind, size, "
            "members: [{name, type, offset, size}]} per type. Names must be unique.",
            "items": _STRUCTURE_SCHEMA,
        },
        "typedefs": {
            "type": "array",
            "maxItems": MAX_TYPEDEFS,
            "description": "Optional typedefs: for a member type name that is not a structure (USHORT, PWCH), call "
            "get_type_info and add {name, type: its decl, size}. They let the core compare types canonically "
            "(USHORT equals uint16_t, FOO equals struct _FOO).",
            "items": _TYPEDEF_SCHEMA,
        },
    },
    ["structures"],
    description="Type definitions obtained from Binary Ninja.",
)

_REPORT_ARGUMENT = {
    "type": "boolean",
    "default": False,
    "description": "Also return the plugin's Markdown report (as shown inside Binary Ninja); default false.",
}

# ---------------------------------------------------------------------------
# output schema fragments
# ---------------------------------------------------------------------------

_NULLABLE_INT = {"type": ["integer", "null"], "minimum": 0}
MEMBER_OUT = {
    "type": "object",
    "required": ["offset", "name", "type", "size", "bit_position", "bit_width", "padding", "inline"],
    "properties": {
        "offset": {"type": "integer", "minimum": 0},
        "name": {"type": "string"},
        "type": {"type": "string"},
        "size": {"type": "integer", "minimum": 0},
        "bit_position": _NULLABLE_INT,
        "bit_width": _NULLABLE_INT,
        "padding": {"type": "boolean"},
        "inline": {"type": ["string", "null"], "enum": ["struct", "union", None]},
    },
}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
}
NAMES = {"type": "array", "items": {"type": "string"}}
STRUCT_SUMMARY = {
    "type": "object",
    "required": ["name", "kind", "size", "member_count"],
    "properties": {
        "name": {"type": "string"},
        "kind": {"enum": list(KINDS)},
        "size": {"type": "integer", "minimum": 0},
        "member_count": {"type": "integer", "minimum": 0},
    },
}
REPORT_OUT = {"type": ["string", "null"]}

FIND_DATA_SCHEMA = {
    "type": "object",
    "required": ["scanned", "considered", "counts", "similar_searched", "threshold", "exhaustive", "groups", "report"],
    "properties": {
        "scanned": {"type": "integer", "minimum": 0},
        "considered": {"type": "integer", "minimum": 0},
        "counts": {
            "type": "object",
            "required": ["identical", "layout", "similar"],
            "properties": {k: {"type": "integer", "minimum": 0} for k in ("identical", "layout", "similar")},
        },
        "similar_searched": {"type": "boolean"},
        "threshold": {"type": "number", "minimum": 0, "maximum": 1},
        "exhaustive": {"type": "boolean"},
        "groups": dict(PAGE, properties={"items": {"type": "array", "items": {
            "type": "object",
            "required": ["number", "kind", "names", "names_total", "size", "min_size", "member_count", "score",
                         "identical_subsets", "shared", "mergeable"],
            "properties": {
                "number": {"type": "integer", "minimum": 1},
                "kind": {"enum": ["identical", "layout", "similar"]},
                "names": dict(NAMES, maxItems=MAX_GROUP_NAMES),
                "names_total": {"type": "integer", "minimum": 2},
                "score": {"type": ["number", "null"], "minimum": 0, "maximum": 1},
                "identical_subsets": {"type": "array", "maxItems": MAX_SUBSETS,
                                      "items": dict(NAMES, maxItems=MAX_GROUP_NAMES)},
                "shared": {"type": "array", "maxItems": MAX_SHARED_ROWS, "items": {
                    "type": "object", "required": ["member", "count"],
                    "properties": {"member": MEMBER_OUT, "count": {"type": "integer", "minimum": 2}},
                }},
                "mergeable": {"type": "boolean"},
            },
        }}}),
        "report": REPORT_OUT,
    },
}

PAIR_OUT = {
    "type": "object",
    "required": ["offset", "kind", "first", "second"],
    "properties": {
        "offset": {"type": "integer", "minimum": 0},
        "kind": {"enum": ["name", "type", "layout"]},
        "first": MEMBER_OUT,
        "second": MEMBER_OUT,
    },
}
DIFF_DATA_SCHEMA = {
    "type": "object",
    "required": ["first", "second", "identical", "similarity", "similarity_score", "same_bases", "exhaustive",
                 "counts", "conflicts", "matching", "first_only", "second_only", "equivalent", "report"],
    "properties": {
        "first": STRUCT_SUMMARY,
        "second": STRUCT_SUMMARY,
        "identical": {"type": "boolean"},
        "similarity": {"type": "number", "minimum": 0, "maximum": 1},
        "similarity_score": {"type": ["number", "null"], "minimum": 0, "maximum": 1},
        "same_bases": {"type": "boolean"},
        "exhaustive": {"type": "boolean"},
        "counts": {
            "type": "object",
            "required": ["matching", "conflicts", "first_only", "second_only", "equivalent"],
            "properties": {k: {"type": "integer", "minimum": 0}
                           for k in ("matching", "conflicts", "first_only", "second_only", "equivalent")},
        },
        "conflicts": dict(PAGE, properties={"items": {"type": "array", "items": PAIR_OUT}}),
        "matching": {"type": "array", "maxItems": MAX_LISTED, "items": {
            "type": "object", "required": ["first", "second"],
            "properties": {"first": MEMBER_OUT, "second": MEMBER_OUT},
        }},
        "first_only": {"type": "array", "maxItems": MAX_LISTED, "items": MEMBER_OUT},
        "second_only": {"type": "array", "maxItems": MAX_LISTED, "items": MEMBER_OUT},
        "equivalent": {"type": "array", "maxItems": MAX_EQUIVALENT, "items": {
            "type": "object", "required": ["first", "second"],
            "properties": {"first": {"type": "array", "items": MEMBER_OUT},
                           "second": {"type": "array", "items": MEMBER_OUT}},
        }},
        "report": REPORT_OUT,
    },
}

CONFLICT_OUT = {
    "type": "object",
    "required": ["offset", "kind", "reconciled", "resolution", "kept", "other", "kept_from", "other_from"],
    "properties": {
        "offset": {"type": "integer", "minimum": 0},
        "kind": {"enum": ["name", "type", "layout", "duplicate_name", "base", "inline"]},
        "reconciled": {"type": "boolean"},
        "resolution": {"type": "string"},
        "kept": MEMBER_OUT,
        "other": MEMBER_OUT,
        "kept_from": {"type": ["string", "null"]},
        "other_from": {"type": ["string", "null"]},
    },
}
MERGE_DATA_SCHEMA = {
    "type": "object",
    "required": ["target", "sources", "policy", "merged", "conflict_counts", "conflicts", "choices", "cascade",
                 "rewrite", "report"],
    "properties": {
        "target": {"type": "string"},
        "sources": dict(NAMES, maxItems=MAX_MERGE_INPUTS),
        "policy": {"enum": list(POLICIES)},
        "merged": {
            "type": "object",
            "required": ["name", "kind", "size", "member_count", "members", "members_total"],
            "properties": {
                "name": {"type": "string"},
                "kind": {"enum": ["struct", "union"]},
                "size": {"type": "integer", "minimum": 0},
                "member_count": {"type": "integer", "minimum": 0},
                "members": {"type": "array", "maxItems": MAX_MERGED_MEMBERS, "items": MEMBER_OUT},
                "members_total": {"type": "integer", "minimum": 0},
            },
        },
        "conflict_counts": {
            "type": "object",
            "required": ["real", "reconciled"],
            "properties": {"real": {"type": "integer", "minimum": 0}, "reconciled": {"type": "integer", "minimum": 0}},
        },
        "conflicts": dict(PAGE, properties={"items": {"type": "array", "items": CONFLICT_OUT}}),
        "choices": {"type": "array", "maxItems": MAX_CHOICES, "items": {
            "type": "object",
            "required": ["choice_id", "structure", "offset", "kind", "member", "options", "default", "chosen"],
            "properties": {
                "choice_id": {"type": "string", "pattern": "^[0-9a-f]{16}$"},
                "structure": {"type": "string"},
                "offset": {"type": "integer", "minimum": 0},
                "kind": {"enum": ["variant", "name"]},
                "member": {"type": ["string", "null"]},
                "options": NAMES,
                "default": {"type": "integer", "minimum": 0},
                "chosen": {"type": "integer", "minimum": 0},
            },
        }},
        "cascade": {"type": "array", "maxItems": MAX_MERGE_UNITS - 1, "items": {
            "type": "object",
            "required": ["target", "sources", "size", "member_count", "conflicts_real", "conflicts_reconciled"],
            "properties": {
                "target": {"type": "string"},
                "sources": dict(NAMES, maxItems=MAX_MERGE_INPUTS),
                "size": {"type": "integer", "minimum": 0},
                "member_count": {"type": "integer", "minimum": 0},
                "conflicts_real": {"type": "integer", "minimum": 0},
                "conflicts_reconciled": {"type": "integer", "minimum": 0},
            },
        }},
        "rewrite": {
            "type": "object",
            "required": ["substitutions", "removals", "sites", "sites_total", "usages_planned"],
            "properties": {
                "substitutions": {"type": "array", "maxItems": MAX_SUBSTITUTIONS, "items": {
                    "type": "object", "required": ["old", "new"],
                    "properties": {"old": {"type": "string"}, "new": {"type": "string"}},
                }},
                "removals": dict(NAMES, maxItems=MAX_SUBSTITUTIONS),
                "sites": {"type": "array", "maxItems": MAX_SITES, "items": {
                    "type": "object",
                    "required": ["kind", "owner", "location", "old_type", "new_type", "by_value", "size_delta"],
                    "properties": {
                        "kind": {"enum": ["member", "base", "typedef"]},
                        "owner": {"type": "string"},
                        "location": {"type": "string"},
                        "old_type": {"type": "string"},
                        "new_type": {"type": "string"},
                        "by_value": {"type": "boolean"},
                        "size_delta": {"type": "integer"},
                    },
                }},
                "sites_total": {"type": "integer", "minimum": 0},
                "usages_planned": {"type": "boolean", "const": False},
            },
        },
        "report": REPORT_OUT,
    },
}

# ---------------------------------------------------------------------------
# building the core model from the supplied analysis
# ---------------------------------------------------------------------------


class _Core:
    """The plugin core modules one call uses (imported lazily, at call time)."""

    def __init__(self, ctx: CallContext, *modules: str) -> None:
        for module in ("errors", "models", "naming", "typeexpr", "typegraph", "canon") + modules:
            setattr(self, module, ctx.import_core(PLUGIN_ID, PACKAGE, module))


class _Model:
    """The supplied definitions as core objects."""

    def __init__(self) -> None:
        self.structs: List[Any] = []
        self.by_name: Dict[str, Any] = {}
        self.graph: Any = None
        self.canon: Any = None
        self.inferred = 0


# Significant digits of an array count literal worth converting: any longer count is far beyond the core's
# MAX_ARRAY_COUNT (1 << 32), which refuses it anyway, and a huge literal would trip Python's integer
# string-conversion limit (a ValueError) here or when the core formats its refusal.
_MAX_DIMENSION_DIGITS = 24


def _parse_dimension(text: str) -> Optional[int]:
    """The count of one array dimension literal, or None when it is implausibly long."""
    base = 16 if text[:2] in ("0x", "0X") else 10
    digits = (text[2:] if base == 16 else text).lstrip("0")
    if len(digits) > _MAX_DIMENSION_DIGITS:
        return None
    return int(digits or "0", base)


def _type_expr(core: _Core, text: str, size: int, widths: Dict[str, int]) -> Optional[Any]:
    """A type expression for ``text`` when it names a supplied type (through pointers and arrays), else None.

    The plugin gives every member a type expression from Binary Ninja's type
    object; here only the type text is known.  The core needs expressions to see
    references to other structures (linked duplicate families, referenced
    duplicates, typedef resolution); for every other type the core compares the
    text itself, which gives the same canonical form.
    """
    match = _SIMPLE_TYPE.fullmatch(text)
    if match is None:
        return _function_pointer_expr(core, text, size, widths)
    if match.group(2) not in widths:
        return None
    name = match.group(2)
    TypeExpr = core.typeexpr.TypeExpr
    stars = match.group(3).count("*")
    dimensions = [_parse_dimension(item) for item in _DIMENSION.findall(match.group(4))]
    if None in dimensions:
        return None  # an implausible array count: the text alone is compared
    try:
        expr = TypeExpr.named(name, match.group(1) or "", widths[name])
        if stars:
            count = 1
            for dimension in dimensions:
                count *= dimension
            pointer_width = size // count if count and size % count == 0 and size // count in (2, 4, 8) else 8
            for _ in range(stars):
                expr = TypeExpr.pointer(expr, pointer_width)
        for dimension in reversed(dimensions):
            expr = TypeExpr.array(expr, dimension)
    except core.errors.ModelError:
        return None  # an implausible array count: the text alone is compared
    return expr


def _param_expr(core: _Core, text: str, pointer_width: int, widths: Dict[str, int]) -> Any:
    """The expression of one function parameter as Binary Ninja prints it (``struct Foo* item``, ``int32_t``)."""
    words = _PARAMETER_NAME.fullmatch(text)
    if words is not None and words.group(2) not in _C_TYPE_WORDS:
        text = words.group(1).rstrip()  # drop the parameter name: the plugin's expression has none
    return _type_expr(core, text, pointer_width, widths) or core.typeexpr.TypeExpr.leaf(text, 0)


def _function_pointer_expr(core: _Core, text: str, size: int, widths: Dict[str, int]) -> Optional[Any]:
    """The expression of a function pointer text ``RET (*)(PARAMS)`` as the plugin's ``expr_from_bn`` builds it.

    The plugin sees a pointer to a function type whose return and parameter types
    are expressions, so a parameter ``struct_2*`` is a reference to ``struct_2``
    (a place a merge retypes) and parameter names do not take part in comparisons.
    Only the plain shape (no parentheses inside the return or parameter types) is
    recognized; anything else is compared by its text, as before.
    """
    if text.count("(") != 2 or text.count(")") != 2:
        return None
    opened = text.index("(")
    closed = text.find(")", opened)
    if closed < 0:
        return None  # ``)`` before ``(``: not a function pointer
    rest = text[closed + 1:].strip()
    ret = text[:opened].strip()
    declarator = _FUNCTION_DECLARATOR.fullmatch(text[opened + 1:closed])
    if not ret or declarator is None or not rest.startswith("(") or not rest.endswith(")"):
        return None
    pointer_width = size if size in (2, 4, 8) else 8
    params = [part.strip() for part in rest[1:-1].split(",")]
    if params in ([""], ["void"]):
        params = []
    if any(not part or not 0 <= _suffix_levels(core.canon.normalize_type_text(part)) <= MAX_EXPR_DEPTH
           for part in params + [ret]):
        return None
    TypeExpr = core.typeexpr.TypeExpr
    try:
        expr = TypeExpr.function(
            _type_expr(core, ret, pointer_width, widths) or TypeExpr.leaf(ret, 0),
            [_param_expr(core, part, pointer_width, widths) for part in params if part != "..."],
        )
        for _ in range(declarator.group(1).count("*")):
            expr = TypeExpr.pointer(expr, pointer_width)
    except core.errors.ModelError:
        return None
    return expr


def _suffix_levels(text: str) -> int:
    """Pointer and array levels at the end of a type text (``int**[2][3]`` has four); a backwards scan.

    -1 when a ``]`` has no ``[`` before it (the core's ranking peels the levels the same way).
    """
    end = len(text)
    levels = 0
    while True:
        while end and text[end - 1].isspace():
            end -= 1
        if not end:
            return levels
        last = text[end - 1]
        if last == "*":
            levels += 1
            end -= 1
        elif last == "]":
            start = text.rfind("[", 0, end)
            if start < 0:
                return -1
            levels += 1
            end = start
        else:
            for word in _QUALIFIERS:
                begin = end - len(word)
                if begin >= 0 and text.startswith(word, begin) and (begin == 0 or not (text[begin - 1].isalnum()
                                                                       or text[begin - 1] in "_$?@")):
                    end = begin
                    break
            else:
                return levels


def _check_type_text(core: _Core, text: str, where: str) -> None:
    """Refuse a type text the core cannot rank: too many pointer/array levels, or a ``]`` without its ``[``.

    The plugin never sees such a type (Binary Ninja's type objects stay below the
    core's ``MAX_EXPR_DEPTH`` and print balanced brackets).  The core ranks a type
    text by peeling those levels off its canonical form one at a time, so an
    absurdly deep text would exhaust the interpreter stack and a stray ``]``
    would fail inside the core instead of being reported.
    """
    levels = _suffix_levels(core.canon.normalize_type_text(text))
    if levels < 0:
        raise InputError(f"{where}: the type text has a ']' without its '['", details={"path": where})
    if levels > MAX_EXPR_DEPTH:
        raise InputError(f"{where}: the type text has more than {MAX_EXPR_DEPTH} pointer/array levels",
                         details={"path": where})


def _bit_field(item: Dict[str, Any], where: str) -> Tuple[int, int, Optional[int]]:
    """``(bit position, bit width, size)`` of a member, as the plugin's ``_bits`` reads them.

    Binary Ninja keeps ``bit_position`` in 0..7 by moving the offset forward, so the
    storage type of a bit field can reach past the structure; the plugin therefore
    sizes a bit field by the bytes its bits touch, not by its storage type.
    """
    position = item.get("bit_position", 0)
    bit_width = item.get("bit_width", 0)
    size = item.get("size")
    if bit_width == 0:
        if position:
            raise InputError(f"{where}: bit_position is set but bit_width is 0 (not a bit field)",
                             details={"path": where})
        return 0, 0, size
    if size is not None and position + bit_width > 8 * max(size, 1):
        raise InputError(f"{where}: the bit field (bits {position}..{position + bit_width - 1}) does not fit its "
                         f"{size}-byte storage type", details={"path": where})
    return position, bit_width, (position + bit_width + 7) // 8


def _members(core: _Core, items: List[Dict[str, Any]], container: Optional[int], path: str,
             widths: Dict[str, int], model: _Model) -> List[Any]:
    offsets = sorted({item["offset"] for item in items})
    result = []
    for index, item in enumerate(items):
        where = f"{path}[{index}]"
        offset = item["offset"]
        _check_type_text(core, item["type"], where)
        position, bit_width, size = _bit_field(item, where)
        if size is None:
            later = bisect_right(offsets, offset)
            if later < len(offsets):
                size = offsets[later] - offset
            elif container is not None and container >= offset:
                size = container - offset
            else:
                raise InputError(
                    f"{where} has no size and is the last member: give its size or the size of the structure",
                    details={"path": where},
                )
            model.inferred += 1
        nested = None
        if "inline" in item:
            inline = item["inline"]
            inner = _members(core, inline["members"], size, f"{where}.inline.members", widths, model)
            try:
                nested = core.models.StructDef("", size, inner, inline.get("kind", "struct") == "union")
            except core.errors.ModelError as exc:
                raise InputError(f"{where}.inline: {exc}", details={"path": f"{where}.inline"}) from None
        name, text = item["name"], item["type"]
        padding = item.get("is_padding")
        if padding is None:
            padding = core.naming.looks_like_padding(name, text)
        try:
            member = core.models.Member(offset, name, text, size, padding, position, bit_width, nested,
                                        _type_expr(core, text, size, widths))
        except core.errors.ModelError as exc:
            raise InputError(f"{where}: {exc}", details={"path": where}) from None
        result.append(member)
    return result


def _build_model(core: _Core, analysis: Dict[str, Any], ctx: CallContext) -> _Model:
    model = _Model()
    raw_structs = analysis["structures"]
    raw_typedefs = analysis.get("typedefs", [])
    widths: Dict[str, int] = {}
    sizes: Dict[str, Optional[int]] = {}
    for index, raw in enumerate(raw_structs):
        if raw["name"] in widths:
            where = f"$.analysis.structures[{index}]"
            raise InputError(f"{where}: the structure {raw['name']!r} is supplied twice", details={"path": where})
        widths[raw["name"]] = raw.get("size", 0)
        sizes[raw["name"]] = raw.get("size")
    for raw in raw_typedefs:
        widths.setdefault(raw["name"], raw.get("size", 0))
    for index, raw in enumerate(raw_structs):
        where = f"$.analysis.structures[{index}]"
        name = raw["name"]
        members = _members(core, raw["members"], raw.get("size"), f"{where}.members", widths, model)
        bases = []
        for number, base in enumerate(raw.get("bases", [])):
            spot = f"{where}.bases[{number}]"
            width = base.get("width", sizes.get(base["name"]))
            if width is None:
                raise InputError(f"{spot}: give the width of the base {base['name']!r} (no supplied structure of "
                                 "that name has a size)", details={"path": spot})
            try:
                bases.append(core.models.BaseRef(base["name"], base["offset"], width))
            except core.errors.ModelError as exc:
                raise InputError(f"{spot}: {exc}", details={"path": spot}) from None
        size = raw.get("size")
        if size is None:
            size = max([0] + [m.end for m in members] + [b.end for b in bases])
        kind = raw.get("kind", "struct")
        try:
            struct = core.models.StructDef(name, size, members, kind == "union", tuple(bases))
        except core.errors.ModelError as exc:
            raise InputError(f"{where}: {exc}", details={"path": where}) from None
        model.structs.append(struct)
        model.by_name[name] = struct
        ctx.check()
    graph = core.typegraph.TypeGraph()
    for raw, struct in zip(raw_structs, model.structs):
        graph.add(core.typegraph.NamedType(struct.name, raw.get("kind", "struct"),
                                           core.models.structdef_to_expr(struct), struct.size))
    TypeExpr = core.typeexpr.TypeExpr
    for index, raw in enumerate(raw_typedefs):
        where = f"$.analysis.typedefs[{index}]"
        name, size = raw["name"], raw.get("size", 0)
        _check_type_text(core, raw["type"], where)
        definition = _type_expr(core, raw["type"], size, widths)
        if name in graph:
            if name in model.by_name and definition is not None and definition.kind == "named" \
                    and definition.name == name:
                continue  # ``typedef struct Foo Foo``: the structure itself
            raise InputError(f"{where}: the type {name!r} is defined twice", details={"path": where})
        try:
            graph.add(core.typegraph.NamedType(name, "typedef", definition or TypeExpr.leaf(raw["type"], size), size))
        except core.errors.ModelError as exc:
            raise InputError(f"{where}: {exc}", details={"path": where}) from None
    model.graph = graph
    model.canon = core.canon.TypeCanon(graph)
    if model.inferred:
        ctx.warn(f"{model.inferred} member size(s) were not supplied and were taken as the distance to the next "
                 "member (or to the end of the structure); supply sizes for exact results")
    return model


def _inherited(core: _Core, model: _Model, name: str) -> List[Any]:
    """Members ``name`` inherits from its supplied base structures (as the plugin's ``inherited_members``)."""
    result: List[Any] = []
    struct = model.by_name[name]
    stack = [(base, 0, 1) for base in reversed(struct.bases)]
    seen = {name}
    while stack:
        base, outer, depth = stack.pop()
        resolved = model.graph.resolve(base.name) or base.name
        definition = model.by_name.get(resolved)
        if definition is None or resolved in seen or depth > 16:
            continue
        seen.add(resolved)
        offset = outer + base.offset
        for member in definition.data_members:
            if offset + member.end <= MAX_STRUCT_SIZE:
                result.append(core.models.Member(
                    offset + member.offset, member.name, member.type_str, member.size, False,
                    member.bit_position, member.bit_width, member.nested, member.type_expr,
                ))
        stack.extend((inner, offset, depth + 1) for inner in reversed(definition.bases))
    return result


# ---------------------------------------------------------------------------
# output helpers
# ---------------------------------------------------------------------------


def _member_out(member: Any) -> Dict[str, Any]:
    nested = member.nested
    return {
        "offset": member.offset,
        "name": member.name,
        "type": member.type_str,
        "size": member.size,
        "bit_position": member.bit_position if member.bit_width else None,
        "bit_width": member.bit_width or None,
        "padding": member.is_padding,
        "inline": None if nested is None else ("union" if nested.is_union else "struct"),
    }


def _kind(struct: Any, model: _Model) -> str:
    named = model.graph.get(struct.name)
    return named.kind if named is not None and named.kind in KINDS else ("union" if struct.is_union else "struct")


def _summary(struct: Any, model: _Model) -> Dict[str, Any]:
    return {"name": struct.name, "kind": _kind(struct, model), "size": struct.size,
            "member_count": len(struct.data_members)}


def _capped(ctx: CallContext, items: List[Any], cap: int, what: str) -> List[Any]:
    if len(items) > cap:
        ctx.mark_truncated(f"{what}: only the first {cap} of {len(items)} are listed")
        return items[:cap]
    return items


def _report(ctx: CallContext, enabled: bool, build: Any) -> Optional[str]:
    if not enabled:
        return None
    text = build().markdown()
    if len(text) > MAX_REPORT_CHARS:
        ctx.mark_truncated(f"the report was cut to its first {MAX_REPORT_CHARS} characters")
        text = text[:MAX_REPORT_CHARS]
    return text


def _struct_named(model: _Model, name: str, argument: str) -> Any:
    struct = model.by_name.get(name)
    if struct is None:
        raise InputError(f"{argument} {name!r} is not one of the supplied structures", details={"argument": argument})
    return struct


# ---------------------------------------------------------------------------
# struct-merge.find_duplicates
# ---------------------------------------------------------------------------


def _find_duplicates(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _Core(ctx, "compare", "report")
    model = _build_model(core, args["analysis"], ctx)
    # The plugin scans the structures sorted by name (bn_adapter.read_all_structures); the core orders groups, and
    # the names inside a group (the first one is the kept structure), by position, so the order decides the numbering.
    structs = sorted(model.structs, key=lambda struct: (struct.name.casefold(), struct.name))
    try:
        scan = core.compare.scan_duplicates(structs, canon=model.canon, similar=args["similar"],
                                            threshold=args["threshold"])
    except core.errors.StructMergeError as exc:
        raise InputError(f"the duplicate search rejected the supplied structures: {exc}") from None
    ctx.check()
    if scan.truncated:
        ctx.mark_truncated("the similarity search stopped at the core's limit of compared pairs; some similar "
                           "structures may be missing")
    considered = sum(1 for s in model.structs if s.data_members)
    if considered < len(model.structs):
        ctx.warn(f"{len(model.structs) - considered} structure(s) without data members were not considered "
                 "(empty or opaque structures are no evidence of duplication)")
    if not scan.groups:
        ctx.warn("no duplicate or similar structures were found among the supplied structures; structures that "
                 "were not supplied cannot be compared")
    groups = []
    for number, group in enumerate(scan.groups, 1):
        groups.append((number, group))
    page = ctx.page(groups, args["offset"], args["limit"])
    items = []
    for number, group in page["items"]:
        names = list(group.names)
        subsets = [list(subset) for subset in group.identical]
        shared = list(group.shared)
        items.append({
            "number": number,
            "kind": group.kind,
            "names": _capped(ctx, names, MAX_GROUP_NAMES, f"group {number} names"),
            "names_total": len(names),
            "size": group.size,
            "min_size": group.min_size,
            "member_count": group.member_count,
            "score": None if group.score is None else float(group.score),
            "identical_subsets": [
                _capped(ctx, subset, MAX_GROUP_NAMES, f"group {number} identical subset names")
                for subset in _capped(ctx, subsets, MAX_SUBSETS, f"group {number} identical subsets")
            ],
            "shared": [{"member": _member_out(member), "count": count}
                       for member, count in _capped(ctx, shared, MAX_SHARED_ROWS, f"group {number} shared members")],
            "mergeable": len(names) <= MAX_MERGE_INPUTS,
        })
    page["items"] = items
    if any(item["kind"] == "similar" for item in items):
        ctx.warn("similar groups are merge candidates, not proven duplicates: check their shared members (and "
                 "struct-merge.diff) before merging")
    counts = scan.counts()
    data = {
        "scanned": scan.scanned,
        "considered": considered,
        "counts": {kind: counts.get(kind, 0) for kind in ("identical", "layout", "similar")},
        "similar_searched": scan.similar,
        "threshold": float(args["threshold"]),
        "exhaustive": not scan.truncated,
        "groups": page,
        "report": _report(ctx, args["include_report"], lambda: core.report.duplicates_report(scan, structs)),
    }
    return ToolResult(data)


# ---------------------------------------------------------------------------
# struct-merge.diff
# ---------------------------------------------------------------------------


def _pair(conflict: Any) -> Dict[str, Any]:
    return {"offset": conflict.offset, "kind": conflict.kind,
            "first": _member_out(conflict.member_a), "second": _member_out(conflict.member_b)}


def _diff(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _Core(ctx, "compare", "report")
    model = _build_model(core, args["analysis"], ctx)
    first = _struct_named(model, args["first"], "first")
    second = _struct_named(model, args["second"], "second")
    if first is second:
        raise InputError("first and second name the same structure; choose two different structures")
    try:
        result = core.compare.compare_structs(first, second, model.canon)
        score = core.compare.similarity_score(first, second, model.canon)
    except core.errors.StructMergeError as exc:
        raise InputError(f"the comparison rejected the supplied structures: {exc}") from None
    if result.truncated:
        ctx.mark_truncated("the comparison stopped at a core limit (overlap checks or conflicts); the result is "
                           "incomplete")
    if first.is_union != second.is_union:
        ctx.warn("one of the two is a union and the other a structure: they cannot be merged")
    data = {
        "first": _summary(first, model),
        "second": _summary(second, model),
        "identical": result.identical,
        "similarity": float(result.similarity),
        "similarity_score": None if score is None else float(score),
        "same_bases": result.same_bases,
        "exhaustive": not result.truncated,
        "counts": {
            "matching": len(result.matching),
            "conflicts": len(result.conflicts),
            "first_only": len(result.a_only),
            "second_only": len(result.b_only),
            "equivalent": len(result.equivalent),
        },
        "conflicts": ctx.page([_pair(c) for c in result.conflicts], args["offset"], args["limit"]),
        "matching": [{"first": _member_out(a), "second": _member_out(b)}
                     for a, b in _capped(ctx, list(result.matching), MAX_LISTED, "matching members")],
        "first_only": [_member_out(m) for m in _capped(ctx, list(result.a_only), MAX_LISTED, "members only in first")],
        "second_only": [_member_out(m)
                        for m in _capped(ctx, list(result.b_only), MAX_LISTED, "members only in second")],
        "equivalent": [{"first": [_member_out(m) for m in a], "second": [_member_out(m) for m in b]}
                       for a, b in _capped(ctx, list(result.equivalent), MAX_EQUIVALENT, "equivalent places")],
        "report": _report(ctx, args["include_report"], lambda: core.report.compare_report(first, second, result)),
    }
    return ToolResult(data)


# ---------------------------------------------------------------------------
# struct-merge.merge
# ---------------------------------------------------------------------------


def _choice_id(target: str, key: Any) -> str:
    return hashlib.sha256(f"{target}\0{key!r}".encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _merge_all(core: _Core, model: _Model, units: List[Tuple[str, List[str]]], policy: Any,
               decisions: Dict[str, Dict[Any, int]]) -> List[Tuple[str, List[str], Any, list, list]]:
    """Merge every unit as the plugin's ``_merge_units`` does: ``[(target, names, merged, conflicts, choices)]``."""
    aliases = {old: target for target, names in units[1:] for old in names if old != target}
    done = []
    for target, names in units:
        choices: list = []
        merged, conflicts = core.merge.merge_structs(
            [model.by_name[name] for name in names],
            policy,
            name=target,
            aliases=aliases,
            canon=model.canon,
            inherited=_inherited(core, model, names[0]),
            decisions=decisions.get(target, {}),
            choices=choices,
        )
        done.append((target, names, merged, conflicts, choices))
    return done


def _merge(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _Core(ctx, "compare", "merge", "rewriter", "report")
    model = _build_model(core, args["analysis"], ctx)
    names = list(dict.fromkeys(args["names"]))
    for name in names:
        _struct_named(model, name, "names entry")
    if len(names) < 2:
        raise InputError("names must list at least two different structures (the kept one first)")
    target = args.get("name", names[0])
    if target in model.by_name and target not in names:
        raise InputError(f"name {target!r} is another supplied structure that is not being merged; choose a new "
                         "name or one of names")
    if target not in names and target in model.graph:
        raise InputError(f"name {target!r} is a supplied typedef; choose a new name or one of names")
    wanted: Dict[str, int] = {}
    for index, decision in enumerate(args["decisions"]):
        if decision["choice_id"] in wanted:
            raise InputError(f"decisions[{index}] repeats the choice {decision['choice_id']}")
        wanted[decision["choice_id"]] = decision["option"]
    policy = args["policy"]
    try:
        cascade = []
        if args["cascade"]:
            cascade = core.compare.referenced_duplicates(model.by_name, names, canon=model.canon,
                                                         limit=MAX_MERGE_UNITS - 1)
        units = [(target, names)] + [(unit_target, list(unit)) for unit_target, unit in cascade]
        # Choices inside inline structures can appear only once an outer decision was applied, so decisions
        # are resolved in passes; every pass that adopts a decision is followed by a fresh merge.
        decisions: Dict[str, Dict[Any, int]] = {}
        seen: Dict[str, int] = {}
        done = _merge_all(core, model, units, policy, decisions)
        for _ in range(MAX_DECISION_PASSES):
            added = False
            for unit_target, _names, _merged, _conflicts, choices in done:
                for choice in choices:
                    cid = _choice_id(unit_target, choice.key)
                    seen[cid] = len(choice.options)
                    if cid in wanted and choice.key not in decisions.get(unit_target, {}):
                        option = wanted[cid]
                        if option >= len(choice.options):
                            raise InputError(f"the choice {cid} has {len(choice.options)} options; option {option} "
                                             "does not exist")
                        decisions.setdefault(unit_target, {})[choice.key] = option
                        added = True
            if not added:
                break
            ctx.check()
            done = _merge_all(core, model, units, policy, decisions)
        unknown = sorted(set(wanted) - set(seen))
        if unknown:
            raise InputError("unknown choice_id(s) in decisions (take them from a previous call's choices with the "
                             "same analysis and names): " + ", ".join(unknown[:10]))
        ctx.check()
        primary = done[0]
        plan = core.rewriter.build_rewrite_plan(
            primary[2], primary[1], model.graph, (), extra=[(item[2], item[1]) for item in done[1:]],
        )
    except core.errors.StructMergeError as exc:
        raise InputError(f"the merge cannot be done: {exc}") from None
    for warning in plan.warnings:
        ctx.warn(warning)
    ctx.warn("this is a preview: nothing was changed. Only the supplied type list was planned; data variables, "
             "parameters, return values and local variables that use the merged structures were not supplied "
             "and are not covered")
    labels = {index: name for index, name in enumerate(primary[1])}
    real, reconciled = core.models.split_conflicts(primary[3])
    conflict_items = [{
        "offset": c.offset,
        "kind": c.kind,
        "reconciled": c.reconciled,
        "resolution": c.resolution,
        "kept": _member_out(c.member_a),
        "other": _member_out(c.member_b),
        "kept_from": labels.get(c.source_a),
        "other_from": labels.get(c.source_b),
    } for c in real + reconciled]
    if real:
        ctx.warn(f"{len(real)} real conflict(s): members were dropped, renamed or combined; review them (and the "
                 "choices) before applying the merge")
    choices = [{
        "choice_id": _choice_id(unit_target, choice.key),
        "structure": unit_target,
        "offset": choice.offset,
        "kind": choice.kind,
        "member": choice.member or None,
        "options": [str(option) for option in choice.options],
        "default": choice.default,
        "chosen": choice.chosen,
    } for unit_target, _n, _m, _c, unit_choices in done for choice in unit_choices]
    merged = primary[2]
    members = [_member_out(m) for m in merged.sorted_members()]
    sites = [{
        "kind": site.kind,
        "owner": site.owner,
        "location": site.location,
        "old_type": site.old_type,
        "new_type": site.new_type,
        "by_value": site.by_value,
        "size_delta": site.size_delta,
    } for site in plan.sites + plan.embeds]
    cascade_out = []
    for unit_target, unit_names, unit_merged, unit_conflicts, _choices in done[1:]:
        unit_real, unit_reconciled = core.models.split_conflicts(unit_conflicts)
        cascade_out.append({"target": unit_target, "sources": unit_names, "size": unit_merged.size,
                            "member_count": len(unit_merged.data_members), "conflicts_real": len(unit_real),
                            "conflicts_reconciled": len(unit_reconciled)})
    if cascade_out:
        ctx.warn(f"{len(cascade_out)} group(s) of referenced duplicates are merged in the same step (cascade); pass "
                 "cascade=false to merge only the named structures")
    used = sum(1 for _t, _n, _m, _c, unit_choices in done for choice in unit_choices
               if choice.chosen != choice.default)

    def build_report() -> Any:
        return core.report.merge_report(
            [model.by_name[name] for name in primary[1]], merged, primary[3], plan,
            core.merge.MergePolicy.coerce(policy).label, chosen=used,
            others=[([model.by_name[n] for n in item[1]], item[2], item[3]) for item in done[1:]],
        )

    data = {
        "target": merged.name,
        "sources": primary[1],
        "policy": policy,
        "merged": {
            "name": merged.name,
            "kind": "union" if merged.is_union else "struct",
            "size": merged.size,
            "member_count": len(merged.data_members),
            "members": _capped(ctx, members, MAX_MERGED_MEMBERS, "merged members"),
            "members_total": len(members),
        },
        "conflict_counts": {"real": len(real), "reconciled": len(reconciled)},
        "conflicts": ctx.page(conflict_items, args["offset"], args["limit"]),
        "choices": _capped(ctx, choices, MAX_CHOICES, "choices"),
        "cascade": cascade_out,
        "rewrite": {
            "substitutions": [{"old": old, "new": new} for old, new in plan.substitutions],
            "removals": list(plan.removals),
            "sites": _capped(ctx, sites, MAX_SITES, "rewrite sites"),
            "sites_total": len(sites),
            "usages_planned": False,
        },
        "report": _report(ctx, args["include_report"], build_report),
    }
    return ToolResult(data)


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

_NAME_ARGUMENT = {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LENGTH}


def _offset(description: str) -> Dict[str, Any]:
    return dict(offset_schema(description), maximum=MAX_OFFSET)


def _contained(impl: Any) -> Any:
    """``impl`` with a stack overflow inside the core reported as an input error (the input was too deep).

    The type-text check keeps every known deep input out; this is the last line
    against a core recursion that a future input shape might still reach.
    """

    @functools.wraps(impl)
    def run(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
        try:
            return impl(args, ctx)
        except RecursionError:
            raise InputError("the supplied definitions are nested too deeply for the core to process") from None

    return run

TOOLS = [
    define_tool(
        name="struct-merge.find_duplicates",
        title="Find duplicate and similar structures",
        description=(
            "Sort the supplied structure definitions into disjoint groups of merge candidates, as the Struct Merge "
            "plugin's Find Duplicate Structures command does: identical (same layout, names and types, references "
            "to identical structures included), same layout (same size, offsets, sizes and bit fields) and "
            "similar (compatible members with a similarity score of at least threshold). Returns the groups "
            "(paginated) with sizes, scores, identical subsets and shared member places."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=BN_SOURCES,
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "similar": {"type": "boolean", "default": True,
                            "description": "Also search for similar (not only identical or same-layout) structures; "
                            "default true."},
                "threshold": {"type": "number", "minimum": 0, "maximum": 1, "default": 0.5,
                              "description": "Lowest similarity score (0..1) of two structures of a similar group; "
                              "default 0.5 (the plugin's default)."},
                "include_report": dict(_REPORT_ARGUMENT),
                "offset": _offset("Index of the first group to return."),
                "limit": limit_schema(50, 500, "Most groups to return (default 50)."),
            },
            ["analysis"],
        ),
        impl=_contained(_find_duplicates),
        data_schema=FIND_DATA_SCHEMA,
    ),
    define_tool(
        name="struct-merge.diff",
        title="Compare two structures member by member",
        description=(
            "Compare two of the supplied structures member by member, as the plugin's Compare Structures command "
            "does: members that match, name/type/layout conflicts (paginated), members only one side has, places "
            "written inline on one side and member by member on the other, the share of matching members, and the "
            "core's similarity score (null when the two cannot be one object)."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=BN_SOURCES,
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "first": dict(_NAME_ARGUMENT, description="Name of the first structure (one of analysis.structures)."),
                "second": dict(_NAME_ARGUMENT, description="Name of the second structure (one of analysis.structures)."),
                "include_report": dict(_REPORT_ARGUMENT),
                "offset": _offset("Index of the first conflict to return."),
                "limit": limit_schema(100, 1000, "Most conflicts to return (default 100)."),
            },
            ["analysis", "first", "second"],
        ),
        impl=_contained(_diff),
        data_schema=DIFF_DATA_SCHEMA,
    ),
    define_tool(
        name="struct-merge.merge",
        title="Preview a merge of several structures",
        description=(
            "Merge several of the supplied structures into one definition, as the plugin's Merge Structures "
            "command previews it, without changing anything: the merged members (padding included), every conflict "
            "with its resolution (paginated), the choices a policy made (pass decisions to override them), "
            "referenced duplicates merged in the same step, and the type-list places the merge would retype."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=BN_SOURCES,
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "names": {
                    "type": "array",
                    "minItems": 2,
                    "maxItems": MAX_MERGE_INPUTS,
                    "items": dict(_NAME_ARGUMENT, description="A structure name."),
                    "description": "The structures to merge (names from analysis.structures); the first one is kept: "
                    "it decides the kind, the base structures and (by default) the name.",
                },
                "name": dict(_NAME_ARGUMENT, description="Name of the merged structure; default: the first of names."),
                "policy": {"type": "string", "enum": list(POLICIES), "default": "prefer_named",
                           "description": "How members that disagree are resolved: prefer_named (default), "
                           "prefer_wider or union_on_conflict."},
                "cascade": {"type": "boolean", "default": True,
                            "description": "Also merge duplicates that the merged structures refer to at the same "
                            "places (struct_2.next -> struct_3, struct_7.next -> struct_8), as the plugin offers; "
                            "default true."},
                "decisions": {
                    "type": "array",
                    "maxItems": MAX_DECISIONS,
                    "default": [],
                    "description": "Individual choices overriding the policy: {choice_id, option} from a previous "
                    "call's choices (same analysis and names).",
                    "items": object_schema(
                        {
                            "choice_id": {"type": "string", "pattern": "^[0-9a-f]{16}$",
                                          "description": "choice_id of an entry of a previous result's choices."},
                            "option": {"type": "integer", "minimum": 0, "maximum": 1000,
                                       "description": "Index into that choice's options."},
                        },
                        ["choice_id", "option"],
                    ),
                },
                "include_report": dict(_REPORT_ARGUMENT),
                "offset": _offset("Index of the first conflict to return."),
                "limit": limit_schema(100, 1000, "Most conflicts to return (default 100)."),
            },
            ["analysis", "names"],
        ),
        impl=_contained(_merge),
        data_schema=MERGE_DATA_SCHEMA,
    ),
]
