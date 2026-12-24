"""Adapter for the constant-use plugin (Constant Use): two pure ``none`` tools.

The plugin's headline capability -- listing every value that reaches a
function or import parameter at each call site -- runs on an interactive
Binary Ninja oracle (``constant_use.core.trace`` asks the oracle to describe
each IL expression on demand and walks live MLIL SSA, possible-value sets,
thunk chains and wrapper callers).  That is not a pure snapshot, so it is not
exposed; there is no ``bn_analysis`` variant of the tracer, which needs live Binary Ninja queries.

Only two standalone pure helpers of the core are exposed, both
``none``:

* ``constant-use.decode_string``: decode a short ASCII, UTF-8 or UTF-16LE
  string from the bytes at a pointer, as the plugin renders a string argument
  (``constant_use.core.strings.decode_string``).
* ``constant-use.render_enum``: name an integer as an enumeration member, or a
  combination of disjoint flag members that cover every bit, given the
  enumeration's members (``constant_use.core.render.enum_text``).

Neither reads a file nor needs Binary Ninja data; the cores are imported
lazily inside the implementations, so a missing plugin still lists the tools.
"""

from __future__ import annotations

from typing import Any, Dict

from .base import (
    NONE,
    CallContext,
    address_schema,
    define_tool,
    hex_address,
    hex_bytes_schema,
    object_schema,
    parse_address,
    parse_hex_bytes,
)

PLUGIN_ID = "constant-use"
PACKAGE = "constant_use"

#: constant_use.core.strings.MAX_INPUT: the most bytes decode_string reads (also the input cap here).
MAX_INPUT = 4096
#: constant_use.core.model.MAX_DECODED_CHARS: the core's default character limit.
DEFAULT_MAX_CHARS = 200
#: constant_use.core.render.MAX_ENUM_MEMBERS: members considered by enum_text (later members are ignored).
MAX_ENUM_MEMBERS = 4096
#: The kinds decode_string can report (constant_use.core.strings.decode_string): a fixed, complete set.
STRING_KINDS = ("ascii", "utf-8", "utf-16le")
#: Longest member name accepted (the core escapes and caps names itself; this only bounds the request).
MAX_NAME = 1024

# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

_DECODED = {
    "type": ["object", "null"],
    "required": ["kind", "text", "terminated", "byte_length"],
    "properties": {
        "kind": {
            "enum": list(STRING_KINDS),
            "description": "How the string was decoded: ascii (every byte below 0x80), utf-8, or utf-16le.",
        },
        "text": {
            "type": "string",
            "maxLength": MAX_INPUT,
            "description": "The decoded text, with every character printable (tabs and line breaks allowed).",
        },
        "terminated": {
            "type": "boolean",
            "description": "True when a NUL terminator was found within the bytes read; false when the string "
            "ran to the end of the bytes (or the character cap) without one.",
        },
        "byte_length": {
            "type": "integer",
            "minimum": 0,
            "description": "Number of bytes the string occupies, not counting the NUL terminator.",
        },
    },
    "description": "The decoded string, or null when the bytes are not printable text.",
}

DECODE_DATA_SCHEMA = {
    "type": "object",
    "required": ["decoded"],
    "properties": {"decoded": _DECODED},
}

ENUM_DATA_SCHEMA = {
    "type": "object",
    "required": ["value", "size", "text"],
    "properties": {
        "value": {
            "type": "string",
            "pattern": "^0x[0-9a-f]+$",
            "description": "The input value masked to size bytes, as a hex string (the value that was named).",
        },
        "size": {
            "type": "integer",
            "minimum": 1,
            "maximum": 8,
            "description": "The value width in bytes used for masking.",
        },
        "text": {
            "type": ["string", "null"],
            "description": "The matching enumeration member name, or the names of disjoint flag members that "
            "together cover every bit joined with ' | ' (member names are escaped); null when no single member and "
            "no flag combination matches the value.",
        },
    },
}

# ---------------------------------------------------------------------------
# implementations
# ---------------------------------------------------------------------------


def _decode_string(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    strings = ctx.import_core(PLUGIN_ID, PACKAGE, "strings")
    data = parse_hex_bytes(args["data_hex"], "data_hex")
    found = strings.decode_string(data, args["max_chars"], args["min_chars"])
    if found is None:
        return {"decoded": None}
    return {
        "decoded": {
            "kind": found.kind,
            "text": found.text,
            "terminated": bool(found.terminated),
            "byte_length": found.byte_length,
        }
    }


def _render_enum(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    render = ctx.import_core(PLUGIN_ID, PACKAGE, "render")
    size = args["size"]
    value = parse_address(args["value"], "value")
    members = [
        (item["name"], parse_address(item["value"], f"members[{index}].value"))
        for index, item in enumerate(args["members"])
    ]
    text = render.enum_text(value, members, size)
    masked = value & ((1 << (8 * size)) - 1)
    return {"value": hex_address(masked), "size": size, "text": text}


# ---------------------------------------------------------------------------
# tool definitions
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="constant-use.decode_string",
        title="Decode a string from bytes at a pointer",
        description=(
            "Decode a short ASCII, UTF-8 or UTF-16LE string from the bytes at a pointer, as the Constant Use "
            "plugin renders a string argument. Pass the bytes as data_hex (at most 4096 are read). UTF-16LE is "
            "tried when the second byte is zero and the first is printable ASCII, then UTF-8 (ascii when every "
            "byte is below 0x80). Returns decoded: the kind, the printable text, whether a NUL terminator was "
            "found and the byte length the string occupies; or decoded is null when the bytes are not printable "
            "text (every character must be printable, lone surrogates are rejected, and a string with no "
            "terminator within the bytes read needs at least 4 characters)."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "data_hex": hex_bytes_schema(
                    "The bytes at the pointer, as hex digits (two per byte, no 0x and no separators, e.g. "
                    "68656c6c6f00). At most 4096 bytes are read.",
                    MAX_INPUT,
                ),
                "max_chars": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_INPUT,
                    "default": DEFAULT_MAX_CHARS,
                    "description": f"Most characters to decode (default {DEFAULT_MAX_CHARS}, the plugin's default; "
                    "at most 4096). A value out of range falls back to the default.",
                },
                "min_chars": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_INPUT,
                    "default": 1,
                    "description": "Fewest characters the decoded string must have to be reported (default 1). A "
                    "string without a terminator always needs at least 4 characters regardless of this. A value "
                    "out of range, or above max_chars, falls back to 1.",
                },
            },
            ["data_hex"],
        ),
        impl=_decode_string,
        data_schema=DECODE_DATA_SCHEMA,
    ),
    define_tool(
        name="constant-use.render_enum",
        title="Name an integer as enumeration members",
        description=(
            "Name an integer as a single enumeration member, or as a combination of disjoint flag members that "
            "together cover every bit, given the enumeration's members, as the Constant Use plugin names an "
            "enumeration-typed value. A member whose value equals the value exactly is used first; otherwise flag "
            "members (preferring ones that set more bits) are combined until every bit is covered. Pass value "
            "(unsigned; it is masked to size bytes, so pass the two's-complement form of a negative value such as "
            "0xffffffff for -1) and members as {name, value} pairs (at most 4096 are considered). Returns text: "
            "the member name or the flag names joined with ' | ', or null when no member and no flag combination "
            "matches."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "value": address_schema(
                    "The integer to name, as a decimal or 0x hex string (or an integer up to 2**53-1; larger "
                    "values as a hex string). Treated as unsigned and masked to size bytes."
                ),
                "members": {
                    "type": "array",
                    "maxItems": MAX_ENUM_MEMBERS,
                    "description": "The enumeration's members as {name, value} pairs (at most 4096 are "
                    "considered). From Binary Ninja: the members of the parameter's enumeration type. The first "
                    "member with a given value names that value; a member value of 0 is used only for an exact "
                    "match, never as a flag.",
                    "items": object_schema(
                        {
                            "name": {
                                "type": "string",
                                "minLength": 1,
                                "maxLength": MAX_NAME,
                                "description": "The member's name (escaped and capped in the output).",
                            },
                            "value": address_schema(
                                "The member's integer value, as a decimal or 0x hex string (or an integer up to "
                                "2**53-1; larger values as a hex string). Masked to size bytes."
                            ),
                        },
                        ["name", "value"],
                    ),
                },
                "size": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 8,
                    "default": 8,
                    "description": "The value width in bytes (1 to 8; default 8). Both the value and the member "
                    "values are masked to this width before matching.",
                },
            },
            ["value", "members"],
        ),
        impl=_render_enum,
        data_schema=ENUM_DATA_SCHEMA,
    ),
]
