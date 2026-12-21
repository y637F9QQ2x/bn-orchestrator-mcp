"""Adapter for the quick-actions plugin (Quick Actions).

Quick Actions is a set of key-bound commands that act on the constant or variable under
the cursor in Binary Ninja.  Its pure core holds the decisions those commands make, and
these tools expose the parts that do not need a live view:

* ``quick-actions.parse_value`` (none): evaluate what a user types into Edit Constant
  (literals, character constants, C expressions) and report symbolic expressions in the
  form Binary Ninja's own expression parser reads.
* ``quick-actions.render_displays`` (none): how a constant reads in each integer display
  of the cycle, and which display the Cycle Constant Display commands step to next.
* ``quick-actions.find_immediates`` (raw_bytes) and ``quick-actions.plan_edit`` (none):
  the in-place step of Edit Constant -- the byte-aligned immediate fields of one
  instruction that hold a value, and the re-encodings of that instruction with a new value.
  The bytes come from the file at a file offset, or from the arguments.
* ``quick-actions.compute_nop_padding`` (none): the NOPs that fill the gap when a
  re-assembled instruction is shorter than the original.
* ``quick-actions.find_next_use`` (bn_analysis): the next or previous use of a variable,
  from the variable references Binary Ninja reports.

Not exposed, honestly: the bit-field edit (``bitfield.plan_bitfield_edit``) needs a
disassembler to probe every flipped bit, and re-assembly needs an assembler; neither
exists outside Binary Ninja, and no tool guesses what a disassembler would say.  Edit
candidates are therefore reported as unverified.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..errors import InputError
from .base import (
    BN_ANALYSIS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    address_schema,
    bytes_preview,
    define_tool,
    hex_address,
    hex_bytes_schema,
    object_schema,
    parse_address,
    parse_hex_bytes,
)

PLUGIN_ID = "quick-actions"
PACKAGE = "quick_actions"

MAX_TEXT = 256  # quick_actions.core.literals.MAX_LITERAL_LENGTH: longer input is refused by the core
MAX_INSTRUCTION = 64  # quick_actions.core.immediate.MAX_INSTRUCTION_LENGTH
MAX_FIELDS = 256  # a 64-byte instruction has at most 64 + 63 + 61 + 57 = 245 aligned 1/2/4/8-byte fields
MAX_PAD = 4096  # quick_actions.core.immediate.MAX_PAD_LENGTH
MAX_LENGTH_ARG = 1 << 20  # instruction lengths in compute_nop_padding; the core caps the gap at MAX_PAD
DISPLAY_COUNT = 15  # len(quick_actions.core.display_cycle.ALL_DISPLAYS)
MAX_ORDER_NAMES = 60  # quick_actions.core.display_cycle.parse_display_order reads at most 4 * 15 names
MAX_USES = 20_000
MAX_SAFE = (1 << 53) - 1
SIZES = [0, 1, 2, 4, 8]

DISPLAY_NAMES = [
    "default",
    "hex",
    "signed_hex",
    "signed",
    "unsigned",
    "complement_hex",
    "complement_dec",
    "char",
    "inverted_char",
    "binary",
    "octal",
    "signed_octal",
    "float",
    "double",
    "pointer",
    "enum",
]  # "default" plus quick_actions.core.display_cycle.ALL_DISPLAYS

#: The 15 non-default display names (quick_actions.core.display_cycle.ALL_DISPLAYS). "default" (DISPLAY_NAMES[0])
#: is only the current/echoed display, never a row of the displays table nor a step of the cycle.
CYCLE_DISPLAYS = DISPLAY_NAMES[1:]
#: The Binary Ninja IntegerDisplayType member each non-default display applies
#: (quick_actions.core.display_cycle.BN_DISPLAY_TYPE_NAMES values), in ALL_DISPLAYS order. The displays table
#: only ever reports these; it never reports DefaultIntegerDisplayType.
BN_DISPLAY_TYPES = [
    "UnsignedHexadecimalDisplayType",
    "SignedHexadecimalDisplayType",
    "SignedDecimalDisplayType",
    "UnsignedDecimalDisplayType",
    "UnsignedComplementHexadecimalDisplayType",
    "UnsignedComplementDecimalDisplayType",
    "CharacterConstantDisplayType",
    "InvertedCharacterConstantDisplayType",
    "BinaryDisplayType",
    "UnsignedOctalDisplayType",
    "SignedOctalDisplayType",
    "FloatDisplayType",
    "DoubleDisplayType",
    "PointerDisplayType",
    "EnumerationDisplayType",
]

UNVERIFIED = (
    "edit candidates are not verified by disassembly: the plugin re-disassembles every candidate and keeps only "
    "those that read as the original instruction with the new constant; do the same (for example with Binary Ninja) "
    "before writing one"
)
NOT_ALIGNED = (
    "the value is not stored in a byte-aligned 1, 2, 4 or 8-byte field of these bytes; it may sit in a bit field "
    "(AArch64, RISC-V, Thumb-2, MIPS), be scaled, or be PC-relative, which only the plugin's disassembler probe "
    "inside Binary Ninja can locate"
)

# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

HEX_TEXT = {"type": "string", "pattern": "^-?0x[0-9a-f]+$"}
HEX_ADDR = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_TEXT = {"type": ["string", "null"]}
VALUE_OUT = {
    "type": "object",
    "required": ["hex", "dec"],
    "properties": {"hex": HEX_TEXT, "dec": {"type": "string", "pattern": "^-?[0-9]+$"}},
}
PREVIEW = {
    "type": "object",
    "required": ["hex", "size", "truncated"],
    "properties": {"hex": {"type": "string"}, "size": {"type": "integer", "minimum": 0}, "truncated": {"type": "boolean"}},
}


def _value_arg(description: str) -> Dict[str, Any]:
    return {
        "type": ["integer", "string"],
        "minimum": -MAX_SAFE,
        "maximum": MAX_SAFE,
        "minLength": 1,
        "maxLength": MAX_TEXT,
        "description": description,
    }


SIZE_ARG = {
    "type": "integer",
    "enum": SIZES,
    "default": 0,
    "description": "Size of the constant in bytes (1, 2, 4 or 8), as Binary Ninja's integer token reports it; "
    "0 (default) means unknown.",
}
BYTEORDER_ARG = {
    "type": "string",
    "enum": ["little", "big"],
    "default": "little",
    "description": "Byte order of the architecture's immediates (default little; big for big-endian ARM, MIPS, "
    "PowerPC).",
}

PARSE_DATA = {
    "type": "object",
    "required": ["input", "evaluated", "value", "formats", "symbolic"],
    "properties": {
        "input": {"type": "string"},
        "evaluated": {"type": "boolean"},
        "value": {"anyOf": [VALUE_OUT, {"type": "null"}]},
        "formats": {
            "anyOf": [
                {
                    "type": "object",
                    "required": ["hex", "dec", "bin", "oct", "unsigned_64_hex"],
                    "properties": {
                        "hex": {"type": "string"},
                        "dec": {"type": "string"},
                        "bin": {"type": "string"},
                        "oct": {"type": "string"},
                        "unsigned_64_hex": HEX_ADDR,
                    },
                },
                {"type": "null"},
            ]
        },
        "symbolic": {
            "anyOf": [
                {
                    "type": "object",
                    "required": ["expression", "names", "hex_word_names"],
                    "properties": {
                        "expression": {"type": "string"},
                        "names": {"type": "array", "maxItems": MAX_TEXT, "items": {"type": "string"}},
                        "hex_word_names": {"type": "array", "maxItems": MAX_TEXT, "items": {"type": "string"}},
                    },
                },
                {"type": "null"},
            ]
        },
    },
}

STEP_OUT = {
    "type": "object",
    "required": ["display", "text"],
    "properties": {
        "display": {"enum": [*CYCLE_DISPLAYS, None],
                    "description": "The display the Cycle Constant Display step moves to (one of the cycle's "
                    "displays), or null when no display of the cycle would change how the constant reads."},
        "text": dict(NULLABLE_TEXT, description="How the constant reads in that display, or null when there is no step."),
    },
}

RENDER_DATA = {
    "type": "object",
    "required": ["value", "size", "size_guessed", "current", "displays", "cycle", "bool"],
    "properties": {
        "value": VALUE_OUT,
        "size": {"type": "integer", "enum": [1, 2, 4, 8]},
        "size_guessed": {"type": "boolean"},
        "current": {
            "type": "object",
            "required": ["display", "text"],
            "properties": {
                "display": {"enum": DISPLAY_NAMES,
                            "description": "The display the constant has now, as given in the 'current' argument "
                            "(one of the display names, or 'default' for Binary Ninja's default rendering)."},
                "text": dict(NULLABLE_TEXT, description="How the constant reads in that display, or null when it does not apply."),
            },
        },
        "displays": {
            "type": "array",
            "maxItems": DISPLAY_COUNT,
            "items": {
                "type": "object",
                "required": ["display", "label", "bn_display_type", "applies", "text", "in_cycle"],
                "properties": {
                    "display": {"enum": CYCLE_DISPLAYS,
                                "description": "The display name (one of the non-default displays; the same names "
                                "the 'current' and 'order' arguments use)."},
                    "label": {"type": "string", "description": "A short human-readable description of the display."},
                    "bn_display_type": {"enum": BN_DISPLAY_TYPES,
                                        "description": "The Binary Ninja IntegerDisplayType member this display "
                                        "applies."},
                    "applies": {"type": "boolean", "description": "Whether this display produces a rendering for the value."},
                    "text": dict(NULLABLE_TEXT, description="The rendered text, or null when the display does not apply."),
                    "in_cycle": {"type": "boolean", "description": "Whether this display is part of the active cycle."},
                },
            },
        },
        "cycle": {
            "type": "object",
            "required": ["order", "custom", "next", "previous"],
            "properties": {
                "order": {"type": "array", "maxItems": DISPLAY_COUNT, "items": {"enum": CYCLE_DISPLAYS},
                          "description": "The display names of the active cycle, in step order."},
                "custom": {"type": "boolean"},
                "next": STEP_OUT,
                "previous": STEP_OUT,
            },
        },
        "bool": {
            "type": "object",
            "required": ["is_bool", "name", "text", "enum_type"],
            "properties": {
                "is_bool": {"type": "boolean"},
                "name": NULLABLE_TEXT,
                "text": {"type": "string"},
                "enum_type": {"type": "string"},
            },
        },
    },
}

FIELD_OUT = {
    "type": "object",
    "required": ["offset", "width", "bytes_hex", "unsigned", "signed", "fits_new_value"],
    "properties": {
        "offset": {"type": "integer", "minimum": 0, "maximum": MAX_INSTRUCTION - 1},
        "width": {"type": "integer", "enum": [1, 2, 4, 8]},
        "bytes_hex": {"type": "string", "pattern": "^[0-9a-f]+$"},
        "unsigned": VALUE_OUT,
        "signed": VALUE_OUT,
        "fits_new_value": {"type": ["boolean", "null"]},
    },
}
CANDIDATE_OUT = {
    "type": "object",
    "required": ["bytes_hex", "changed_offset", "changed_length"],
    "properties": {
        "bytes_hex": {"type": "string", "pattern": "^[0-9a-f]+$"},
        "changed_offset": {"type": "integer", "minimum": 0},
        "changed_length": {"type": "integer", "minimum": 1},
    },
}
EDIT_DATA = {
    "type": "object",
    "required": [
        "instruction",
        "file_offset",
        "byteorder",
        "old_value",
        "new_value",
        "unchanged",
        "fields",
        "candidates",
        "verified",
    ],
    "properties": {
        "instruction": PREVIEW,
        "file_offset": {"type": ["integer", "null"], "minimum": 0},
        "byteorder": {"type": "string", "enum": ["little", "big"]},
        "old_value": VALUE_OUT,
        "new_value": {"anyOf": [VALUE_OUT, {"type": "null"}]},
        "unchanged": {"type": "boolean"},
        "fields": {"type": "array", "maxItems": MAX_FIELDS, "items": FIELD_OUT},
        "candidates": {"type": "array", "maxItems": MAX_FIELDS, "items": CANDIDATE_OUT},
        "verified": {"type": "boolean", "const": False},
    },
}

NOP_DATA = {
    "type": "object",
    "required": ["arch", "original_length", "new_length", "gap", "padding", "encoding"],
    "properties": {
        "arch": {"type": "string"},
        "original_length": {"type": "integer", "minimum": 0},
        "new_length": {"type": "integer", "minimum": 0},
        "gap": {"type": "integer", "minimum": 0, "maximum": MAX_PAD},
        "padding": PREVIEW,
        "encoding": {
            "anyOf": [
                {
                    "type": "object",
                    "required": ["unit_hex", "short_hex", "multibyte_hex", "reference"],
                    "properties": {
                        "unit_hex": {"type": "string"},
                        "short_hex": NULLABLE_TEXT,
                        "multibyte_hex": {"type": "array", "maxItems": 16, "items": {"type": "string"}},
                        "reference": NULLABLE_TEXT,
                    },
                },
                {"type": "null"},
            ]
        },
    },
}

USE_OUT = {
    "type": "object",
    "required": ["address", "expr", "line"],
    "properties": {
        "address": HEX_ADDR,
        "expr": {"type": ["integer", "null"], "minimum": 0},
        "line": {"type": ["integer", "null"], "minimum": 0},
    },
}
NEXT_USE_DATA = {
    "type": "object",
    "required": ["variable", "order", "from", "forward", "found", "target", "position", "total", "wrapped"],
    "properties": {
        "variable": NULLABLE_TEXT,
        "order": {"type": "string", "enum": ["lines", "address"]},
        "from": HEX_ADDR,
        "forward": {"type": "boolean"},
        "found": {"type": "boolean"},
        "target": {"anyOf": [USE_OUT, {"type": "null"}]},
        "position": {"type": ["integer", "null"], "minimum": 1},
        "total": {"type": "integer", "minimum": 0},
        "wrapped": {"type": "boolean"},
    },
}

USES_ANALYSIS = object_schema(
    {
        "uses": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_USES,
            "description": "Every use of ONE variable in ONE function. From Binary Ninja: call bn_var_refs (function, "
            "var, il) and add one {address: the row's va, expr: the row's ref_id} per row (page through all rows). "
            "Optionally add line: the 0-based line of the row's statement in the get_il text of the same IL, so the "
            "uses are ordered as the IL text reads; without line on every use they are ordered by address.",
            "items": object_schema(
                {
                    "address": address_schema("Address of the referencing expression (bn_var_refs va)."),
                    "expr": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": MAX_SAFE,
                        "description": "IL expression index of the reference (bn_var_refs ref_id); keeps several "
                        "uses at one address apart.",
                    },
                    "line": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 1 << 31,
                        "description": "0-based line of the statement in the get_il text of the same IL.",
                    },
                },
                ["address"],
            ),
        },
        "variable": {
            "type": "string",
            "maxLength": 1024,
            "description": "Name of the variable as Binary Ninja shows it (the var given to bn_var_refs); used as a "
            "label only.",
        },
    },
    ["uses"],
    description="The uses of one variable, from Binary Ninja's variable references.",
)

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _modules(ctx: CallContext, *names: str) -> Tuple[Any, ...]:
    return tuple(ctx.import_core(PLUGIN_ID, PACKAGE, name) for name in names)


def _value_out(literals: Any, value: int) -> Dict[str, str]:
    return {"hex": literals.format_hex(value), "dec": str(value)}


def _parse_value(ctx: CallContext, raw: Any, name: str) -> int:
    """A value argument: a JSON integer, or text evaluated by the core's Edit Constant parser."""
    expression, errors = _modules(ctx, "expression", "errors")
    if isinstance(raw, int):  # the schema already bounds JSON integers to the exactly representable range
        return raw
    try:
        return expression.parse_int_expression(raw)
    except expression.SymbolicExpression as exc:
        symbol = str(exc.names[0])[:64] if exc.names else exc.expression[:64]
        raise InputError(
            f"{name} names the symbol {symbol!r}, which only Binary Ninja can resolve; pass a number "
            "(quick-actions.parse_value shows the expression to evaluate in Binary Ninja)",
            details={"argument": name, "expression": exc.expression},
        ) from None
    except errors.QuickActionsError as exc:
        raise InputError(f"{name} is not a valid value: {exc}", details={"argument": name}) from None


def _guess_size(value: int) -> int:
    """The plugin's rule for a constant of unknown size (bn_adapter._guess_size): 4 bytes when it fits, else 8."""
    return 4 if 0 <= value < 1 << 32 else 8


def _diff(original: bytes, candidate: bytes) -> Optional[Tuple[int, int]]:
    """(first changed offset, length of the changed run), or None when nothing changed."""
    changed = [index for index, (a, b) in enumerate(zip(original, candidate)) if a != b]
    if not changed:
        return None
    return changed[0], changed[-1] - changed[0] + 1


# ---------------------------------------------------------------------------
# quick-actions.parse_value
# ---------------------------------------------------------------------------


def _parse(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    expression, literals, errors = _modules(ctx, "expression", "literals", "errors")
    text = args["text"]
    warnings: List[str] = []
    try:
        value = expression.parse_int_expression(text)
    except expression.SymbolicExpression as exc:
        names = [str(item) for item in exc.names]
        hex_words = [item for item in names if expression.is_hex_word(item)]
        if hex_words:
            warnings.append(
                "Binary Ninja's expression parser reads unprefixed numbers as hexadecimal, so "
                f"{', '.join(hex_words[:8])} becomes a number unless a symbol of that name exists"
            )
        warnings.append("the expression names symbols; evaluate the rewritten expression in Binary Ninja")
        return ToolResult(
            {
                "input": text,
                "evaluated": False,
                "value": None,
                "formats": None,
                "symbolic": {"expression": exc.expression, "names": names, "hex_word_names": hex_words},
            },
            warnings=warnings,
        )
    except errors.QuickActionsError as exc:
        raise InputError(f"the text is not a value Edit Constant accepts: {exc}") from None
    formats = {style: literals.format_int_literal(value, style) for style in literals.FORMAT_STYLES}
    formats["unsigned_64_hex"] = hex_address(value & ((1 << 64) - 1))
    return ToolResult(
        {"input": text, "evaluated": True, "value": _value_out(literals, value), "formats": formats, "symbolic": None},
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# quick-actions.render_displays
# ---------------------------------------------------------------------------


def _render(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    display_cycle, bool_enum, literals, errors = _modules(ctx, "display_cycle", "bool_enum", "literals", "errors")
    value = _parse_value(ctx, args["value"], "value")
    size = args["size"]
    guessed = size == 0
    if guessed:
        size = _guess_size(value)
    current_name = args["current"]
    current = None if current_name == "default" else current_name
    shown = args.get("shown")
    if shown is None:  # what Binary Ninja shows with the default display: the core's default rendering (hex)
        shown = display_cycle.render_display(None, value, size)
    warnings: List[str] = []
    custom = "order" in args
    order: Sequence[str] = display_cycle.DISPLAY_ORDER
    if custom:
        try:
            order, ignored = display_cycle.parse_display_order(args["order"])
        except errors.QuickActionsError as exc:
            raise InputError(f"order: {exc}") from None
        if ignored:
            warnings.append(f"unknown display names in order were ignored: {', '.join(ignored)}")
    if guessed:
        warnings.append(f"the size is unknown, so the constant is rendered as {size} bytes (the plugin's rule)")
    displays = []
    for name in display_cycle.ALL_DISPLAYS:
        text = display_cycle.render_display(name, value, size)
        displays.append(
            {
                "display": name,
                "label": display_cycle.describe_display(name),
                "bn_display_type": display_cycle.bn_display_type_name(name),
                "applies": text is not None,
                "text": text,
                "in_cycle": name in order,
            }
        )

    def step(forward: bool) -> Dict[str, Optional[str]]:
        name = display_cycle.plan_display_step(current, value, size, shown=shown, forward=forward, order=order)
        return {"display": name, "text": None if name is None else display_cycle.render_display(name, value, size)}

    following, preceding = step(True), step(False)
    if following["display"] is None:
        warnings.append("no display of the cycle changes how this constant reads")
    bool_name = bool_enum.bool_name(value)
    data = {
        "value": _value_out(literals, value),
        "size": size,
        "size_guessed": guessed,
        "current": {"display": current_name, "text": display_cycle.render_display(current, value, size)},
        "displays": displays,
        "cycle": {"order": list(order), "custom": custom, "next": following, "previous": preceding},
        "bool": {
            "is_bool": bool_enum.is_bool_value(value),
            "name": bool_name,
            "text": bool_enum.apply_bool_display(value),
            "enum_type": bool_enum.BOOL_ENUM_TYPE_NAME,
        },
    }
    return ToolResult(data, warnings=warnings)


# ---------------------------------------------------------------------------
# quick-actions.find_immediates / quick-actions.plan_edit
# ---------------------------------------------------------------------------


def _edit_report(ctx: CallContext, args: Dict[str, Any], instruction: bytes, file_offset: Optional[int]) -> ToolResult:
    immediate, operands, literals, errors = _modules(ctx, "immediate", "operands", "literals", "errors")
    old_value = _parse_value(ctx, args["old_value"], "old_value")
    new_value = _parse_value(ctx, args["new_value"], "new_value") if "new_value" in args else None
    byteorder = args["byteorder"]
    size = args["size"]
    warnings: List[str] = []
    try:
        fields = immediate.find_immediate_fields(instruction, old_value, byteorder=byteorder)
        unchanged = new_value is not None and operands.values_equivalent(old_value, new_value, size)
        candidates: Sequence[bytes] = ()
        if new_value is not None and not unchanged:
            candidates = immediate.plan_immediate_edit(instruction, old_value, new_value, byteorder=byteorder)
        field_rows = []
        same_bytes = 0  # fields wide enough for the new value that already store it as the same bytes
        for field in fields:
            raw = instruction[field.offset : field.end]
            fits = None if new_value is None else immediate.field_pattern(new_value, field.width) is not None
            if fits and immediate.patch_immediate(instruction, field, new_value) == instruction:
                same_bytes += 1
            field_rows.append(
                {
                    "offset": field.offset,
                    "width": field.width,
                    "bytes_hex": raw.hex(),
                    "unsigned": _value_out(literals, immediate.decode_immediate(raw, byteorder=byteorder)),
                    "signed": _value_out(literals, immediate.decode_immediate(raw, signed=True, byteorder=byteorder)),
                    "fits_new_value": fits,
                }
            )
    except errors.QuickActionsError as exc:
        raise InputError(f"the instruction bytes cannot be searched: {exc}") from None
    candidate_rows = []
    for candidate in candidates:
        changed = _diff(instruction, candidate)
        if changed is None:  # the core never returns the original bytes; never report a no-op as an edit
            continue
        candidate_rows.append({"bytes_hex": candidate.hex(), "changed_offset": changed[0], "changed_length": changed[1]})
    if not fields:
        warnings.append(NOT_ALIGNED)
    elif new_value is not None and not unchanged and not candidate_rows and same_bytes:
        warnings.append(
            f"{literals.format_hex(new_value)} is stored as the same bytes as {literals.format_hex(old_value)} in "
            "every field wide enough for it (the field is sign- or zero-extended), so the instruction bytes would not "
            "change; no byte-aligned field can tell the two values apart, so the plugin would re-assemble the "
            "instruction instead (that needs Binary Ninja's assembler)"
        )
    elif new_value is not None and not unchanged and not candidate_rows:
        warnings.append(
            f"no field holding {literals.format_hex(old_value)} is wide enough for {literals.format_hex(new_value)}; "
            "the plugin would re-assemble the instruction instead (that needs Binary Ninja's assembler)"
        )
    if unchanged:
        warnings.append("the new value denotes the same quantity as the old one; nothing needs to change")
    if len(fields) > 1:
        warnings.append(
            "several fields hold the value; they are ordered as the plugin tries them (fields ending last, then wider "
            "fields, first), and only a disassembler can tell which one is the operand"
        )
    if candidate_rows:
        warnings.append(UNVERIFIED)
    data = {
        "instruction": bytes_preview(instruction, MAX_INSTRUCTION),
        "file_offset": file_offset,
        "byteorder": byteorder,
        "old_value": _value_out(literals, old_value),
        "new_value": None if new_value is None else _value_out(literals, new_value),
        "unchanged": unchanged,
        "fields": field_rows,
        "candidates": candidate_rows,
        "verified": False,
    }
    return ToolResult(data, warnings=warnings)


def _find_immediates(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    offset = args["file_offset"]
    length = args["length"]
    if offset >= binary.size:
        raise InputError(
            f"file_offset {offset} is beyond the end of {binary.name} ({binary.size} bytes)",
            details={"file_size": binary.size},
        )
    if offset + length > binary.size:
        raise InputError(
            f"{binary.name} is truncated at file_offset {offset}: {length} bytes were asked for but only "
            f"{binary.size - offset} remain",
            details={"file_size": binary.size, "available": binary.size - offset},
        )
    return _edit_report(ctx, args, binary.data[offset : offset + length], offset)


def _plan_edit(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    instruction = parse_hex_bytes(args["instruction_hex"], "instruction_hex")
    if not instruction:
        raise InputError("instruction_hex is empty; pass the bytes of one instruction")
    return _edit_report(ctx, args, instruction, None)


# ---------------------------------------------------------------------------
# quick-actions.compute_nop_padding
# ---------------------------------------------------------------------------


def _nop_padding(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    (immediate,) = _modules(ctx, "immediate")
    arch = args["arch"]
    original, new = args["original_length"], args["new_length"]
    try:
        padding = immediate.nop_pad(original, new, arch)
    except immediate.UnsupportedArchitectureError as exc:
        raise InputError(
            f"{exc}; known architectures: {', '.join(sorted(immediate.NOP_ENCODINGS))}",
            details={"known_architectures": sorted(immediate.NOP_ENCODINGS)},
        ) from None
    except immediate.EncodingError as exc:
        raise InputError(str(exc)) from None
    try:
        encoding = immediate.nop_encoding(arch)
    except immediate.UnsupportedArchitectureError:  # equal lengths need no NOP, so any arch is accepted then
        encoding = None
    return {
        "arch": arch,
        "original_length": original,
        "new_length": new,
        "gap": original - new,
        "padding": bytes_preview(padding, MAX_PAD),
        "encoding": None
        if encoding is None
        else {
            "unit_hex": encoding.unit.hex(),
            "short_hex": encoding.short.hex() or None,
            "multibyte_hex": [item.hex() for item in encoding.multibyte],
            "reference": encoding.reference or None,
        },
    }


# ---------------------------------------------------------------------------
# quick-actions.find_next_use
# ---------------------------------------------------------------------------


def _next_use(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    (var_nav,) = _modules(ctx, "var_nav")
    analysis = args["analysis"]
    rows = analysis["uses"]
    forward = args["forward"]
    wrap = args["wrap"]
    here = parse_address(args["address"], "address")
    current_expr = args.get("expr")
    warnings: List[str] = []
    parsed = [(parse_address(row["address"], f"uses[{index}].address"), row.get("expr"), row.get("line"))
              for index, row in enumerate(rows)]
    with_lines = sum(1 for _, _, line in parsed if line is not None)
    by_lines = with_lines == len(parsed)
    if 0 < with_lines < len(parsed):
        warnings.append("only some uses carry a line, so all uses are ordered by address instead of by IL text")
    if not by_lines and args.get("line") is not None:
        warnings.append("line was ignored because the uses are ordered by address")
    uses = []
    for address, expr, line in parsed:
        index = -1 if expr is None else expr
        # Within a line uses follow their IL expression; the address keeps apart uses of one line that carry no
        # expr (two such rows would otherwise share a key and one would never be visited).
        key = (line, index, address) if by_lines else (address, index)
        uses.append(var_nav.Use(key, address, index))
    edge = var_nav.KEY_MAX if forward else var_nav.KEY_MIN
    current: Optional[Tuple[int, ...]] = None
    if current_expr is not None:  # the cursor is on one particular use (bn_adapter._current_key)
        current = next((use.key for use in uses if use.expr == current_expr), None)
        if current is None:
            warnings.append(f"expr {current_expr} is not the expr of a supplied use, so it was ignored")
    if current is None:
        if by_lines:
            line = args.get("line")
            if line is None:
                line = min((use.key[0] for use in uses if use.address == here), default=None)
            if line is None:
                warnings.append(
                    f"{hex_address(here)} is not the address of a supplied use and no line was given, so the uses are "
                    "ordered by address"
                )
                by_lines = False
                uses = [var_nav.Use((use.address, use.expr), use.address, use.expr) for use in uses]
            else:
                current = (line, edge)
        if current is None:
            current = (here, edge)
    step = var_nav.step_use(uses, current, forward, wrap=wrap)
    if step is not None and step.total == 1 and step.use.key[0] == current[0]:
        step = None  # the only use is on the cursor line: there is nowhere else to go (as in the plugin)
    total = len(var_nav.order_uses(uses))
    name = analysis.get("variable")
    label = name if name else "the variable"
    if step is None:
        if total > 1 and not wrap:
            warnings.append(f"{label} has no {'later' if forward else 'earlier'} use in the supplied data "
                            "(wrap-around is off)")
        else:
            warnings.append(f"{label} has no other use in the supplied data")
    target = None
    if step is not None:
        use = step.use
        line_out = use.key[0] if by_lines else None
        target = {"address": hex_address(use.address), "expr": use.expr if use.expr >= 0 else None, "line": line_out}
    data = {
        "variable": name,
        "order": "lines" if by_lines else "address",
        "from": hex_address(here),
        "forward": forward,
        "found": step is not None,
        "target": target,
        "position": None if step is None else step.position,
        "total": total,
        "wrapped": False if step is None else step.wrapped,
    }
    return ToolResult(data, warnings=warnings)


# ---------------------------------------------------------------------------
# the tools
# ---------------------------------------------------------------------------

_OLD_VALUE = _value_arg(
    "The constant the instruction holds now, as Binary Ninja shows it: a JSON integer or text such as 0x28, -8, "
    "'RIFF' or 0x1000+0x20."
)
_NEW_VALUE = _value_arg(
    "Optional new value for the constant (same forms as old_value); when given, the re-encoded instructions are "
    "returned."
)

TOOLS = [
    define_tool(
        name="quick-actions.parse_value",
        title="Parse a constant value as Edit Constant does",
        description=(
            "Evaluate the text a user types for a new constant, exactly as the plugin's Edit Constant prompt does: "
            "decimal, 0x/0b/0o literals with underscores, C character constants ('RIFF', le'\\x7fELF'), and C "
            "expressions (+ - * / % << >> & | ^ ~, parentheses). Returns the value in hex, decimal, binary and octal "
            "and its 64-bit two's complement. An expression naming symbols (memcpy, sub_401000) is not evaluated: it "
            "is returned rewritten for Binary Ninja's own expression parser, with the names it uses."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "text": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_TEXT,
                    "description": "The value as typed, for example 0x1000+0x20, 1<<12, -(0x80), 'ABCD' or memcpy+8.",
                }
            },
            ["text"],
        ),
        impl=_parse,
        data_schema=PARSE_DATA,
    ),
    define_tool(
        name="quick-actions.render_displays",
        title="Render a constant in every integer display",
        description=(
            "Render a constant of a given size in each of Binary Ninja's integer display types as the plugin predicts "
            "them (hex, signed/unsigned decimal, bitwise complement, character constant, byte-swapped character, "
            "binary, octal, float, double, pointer, FALSE/TRUE), say which apply, give the IntegerDisplayType member "
            "for each, and the display that Cycle Constant Display Forward and Backward step to from the current "
            "one -- skipping displays that do not apply or would not change the text on screen."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "value": _value_arg("The constant: a JSON integer or text such as 0x41424344, -8 or 'ELF'."),
                "size": SIZE_ARG,
                "current": {
                    "type": "string",
                    "enum": DISPLAY_NAMES,
                    "default": "default",
                    "description": "The display the constant has now (default: Binary Ninja's default display).",
                },
                "shown": {
                    "type": "string",
                    "maxLength": MAX_TEXT,
                    "description": "The text Binary Ninja shows for the constant now, used to find the starting "
                    "point of the cycle when the current display is the default one (default: the hex rendering).",
                },
                "order": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_ORDER_NAMES,
                    "items": {"type": "string", "maxLength": 64},
                    "description": "A custom display cycle (the plugin's display-cycle setting), for example "
                    "[\"hex\", \"signed\", \"char\"]; default: the plugin's cycle.",
                },
            },
            ["value"],
        ),
        impl=_render,
        data_schema=RENDER_DATA,
    ),
    define_tool(
        name="quick-actions.find_immediates",
        title="Find immediate fields of an instruction in a file",
        description=(
            "Read one instruction's bytes from a file at a file offset and find every byte-aligned 1, 2, 4 or 8-byte "
            "field that encodes a constant (zero- or sign-extended), ordered as the plugin's Edit Constant tries "
            "them. With new_value, also return the instruction re-encoded with the new constant in each field wide "
            "enough for it -- the in-place step of Edit Constant. Candidates are not disassembled, so they are "
            "unverified; nothing is written."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "file_offset": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": (1 << 31) - 1,
                    "description": "File offset of the instruction's first byte (convert a virtual address with the "
                    "section's PointerToRawData / sh_offset).",
                },
                "length": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_INSTRUCTION,
                    "description": "Length of the instruction in bytes, as the disassembler reports it (at most 64).",
                },
                "old_value": _OLD_VALUE,
                "new_value": _NEW_VALUE,
                "size": SIZE_ARG,
                "byteorder": BYTEORDER_ARG,
            },
            ["path", "file_offset", "length", "old_value"],
        ),
        impl=_find_immediates,
        data_schema=EDIT_DATA,
    ),
    define_tool(
        name="quick-actions.plan_edit",
        title="Plan an in-place constant edit of instruction bytes",
        description=(
            "Given one instruction's bytes (for example from bn_bytes_at), find every byte-aligned 1, 2, 4 or 8-byte "
            "field that encodes the old constant and, with new_value, return the instruction re-encoded with the new "
            "constant in each field wide enough for it, ordered as the plugin's Edit Constant tries them. Candidates "
            "are not disassembled, so they are unverified; nothing is written."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "instruction_hex": hex_bytes_schema(
                    "The instruction's bytes, two hex digits per byte (1 to 64 bytes), for example 4883ec28.",
                    MAX_INSTRUCTION,
                ),
                "old_value": _OLD_VALUE,
                "new_value": _NEW_VALUE,
                "size": SIZE_ARG,
                "byteorder": BYTEORDER_ARG,
            },
            ["instruction_hex", "old_value"],
        ),
        impl=_plan_edit,
        data_schema=EDIT_DATA,
    ),
    define_tool(
        name="quick-actions.compute_nop_padding",
        title="Compute NOP padding for a shortened instruction",
        description=(
            "Compute the NOP bytes that fill the gap when an instruction of original_length bytes is replaced by "
            "new_length bytes, as the plugin pads a re-assembled instruction: on x86 and x86-64 the fewest of Intel's "
            "recommended multi-byte NOPs, elsewhere the architecture's NOP repeated (AArch64, ARMv7, Thumb-2, MIPS, "
            "PowerPC, RISC-V). Returns the padding and the NOP encoding with its reference."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "arch": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 64,
                    "description": "Binary Ninja architecture name (x86_64, x86, aarch64, armv7, thumb2, mips32, "
                    "ppc, rv64gc, ...; amd64, x64, i386 and arm64 also work).",
                },
                "original_length": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_LENGTH_ARG,
                    "description": "Length of the original instruction in bytes.",
                },
                "new_length": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_LENGTH_ARG,
                    "description": "Length of the replacement in bytes (at most original_length; the gap at most "
                    "4096 bytes).",
                },
            },
            ["arch", "original_length", "new_length"],
        ),
        impl=_nop_padding,
        data_schema=NOP_DATA,
    ),
    define_tool(
        name="quick-actions.find_next_use",
        title="Find the next use of a variable",
        description=(
            "Step from a position to the next (or previous) use of one variable, as the plugin's Next and Previous "
            "Variable Use commands do: uses are ordered as the IL text reads when every use carries its line (else by "
            "address), several uses at one address are visited one by one, and the search wraps around unless told "
            "not to. Returns the target use with its 1-based position among all uses."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_var_refs", "get_il"],
        input_schema=object_schema(
            {
                "analysis": USES_ANALYSIS,
                "address": address_schema("The address to step from (the cursor), usually one of the uses."),
                "expr": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_SAFE,
                    "description": "Optional IL expression index of the use the cursor is on (bn_var_refs ref_id).",
                },
                "line": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 1 << 31,
                    "description": "Optional 0-based get_il line of the cursor, when the uses carry lines.",
                },
                "forward": {
                    "type": "boolean",
                    "default": True,
                    "description": "True (default) for the next use, false for the previous one.",
                },
                "wrap": {
                    "type": "boolean",
                    "default": True,
                    "description": "Wrap around past the last (or first) use (default true).",
                },
            },
            ["analysis", "address"],
        ),
        impl=_next_use,
        data_schema=NEXT_USE_DATA,
    ),
]
