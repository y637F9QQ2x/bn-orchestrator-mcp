"""Adapter for the jumptable-solver plugin (Jump Table Solver): two none tools and one bn_analysis tool.

The plugin resolves the switch jump tables Binary Ninja leaves unresolved by letting the user describe a
table once as a "switch idiom" (absolute pointers, offsets from the table / an explicit base / the PC,
signed, shifted, strided, with a separate MSVC value table, or instruction slots), then decodes every
entry and validates the targets as code.

What the core can compute without a live Binary Ninja session is pure:

* ``jumptable-solver.parse_idiom`` (``none``) turns the canonical one-line idiom text into structured,
  validated fields (``core.idiom.parse_idiom`` / ``format_idiom``).
* ``jumptable-solver.decode_table`` (``none``) decodes a fully specified idiom against the table bytes the
  caller supplies, positioned at the table address (``core.evaluate.evaluate`` / ``case_labels``). The core
  has no container parser, so the caller passes the bytes (not a file); for a ``base=pc`` idiom the jump
  ``source`` is required.
* ``jumptable-solver.validate_targets`` (``bn_analysis``) checks decoded targets against the view and
  decides which to apply (``core.validate.validate`` / ``decide``). The live per-address disassembler
  check is replaced by caller-precomputed ``code_facts`` per target.

Everything that needs a live Binary Ninja session is NOT exposed: ``solve`` / ``scan`` read the table and
targets from the open view, ``mirror`` / ``jump_tree`` build the address expression from live SSA MLIL,
and ``core.truncation`` / ``core.shapes.suggest`` depend on that expression tree and Binary Ninja's value
sets. None of them is re-derived from bytes here.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..errors import InputError, LimitExceededError
from .base import (
    BN_ANALYSIS,
    NONE,
    SAFE_INTEGER,
    CallContext,
    address_schema,
    define_tool,
    hex_address,
    hex_bytes_schema,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
    parse_hex_bytes,
)

PLUGIN_ID = "jumptable-solver"
PACKAGE = "jumptable_solver"

#: jumptable_solver.core.model.MAX_ENTRIES: most entries one table (or value table) may have.
MAX_ENTRIES = 65536
#: jumptable_solver.core.model.MAX_TABLE_BYTES: most bytes one table (or value table) may span.
MAX_TABLE_BYTES = 4 * 1024 * 1024
#: jumptable_solver.core.model.MAX_SHIFT / MAX_STRIDE / MAX_IDIOM_TEXT.
MAX_SHIFT = 8
MAX_STRIDE = 4096
MAX_IDIOM_TEXT = 1024
#: jumptable_solver.core.model.MIN_CASE / MAX_CASE: case values are signed 64-bit integers.
MIN_CASE = -(1 << 63)
MAX_CASE = (1 << 63) - 1
#: Bounds on the Binary Ninja facts a caller relays to validate_targets.
MAX_SEGMENTS = 4096
MAX_FUNCTION_STARTS = 200_000

KINDS = ("absolute", "relative", "slot")
BASE_MODES = ("table", "explicit", "pc")
ENTRY_SIZES = (1, 2, 4, 8)
VALUE_SIZES = (1, 2, 4)

_SIGNED_RE = re.compile(r"^-?(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$")
_SIGNED_PATTERN = r"^-?(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$"
_ADDRESS_PATTERN = r"^(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$"

PAGE_REQUIRED = ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]
HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
#: A case value: a signed integer, or a signed decimal string when it does not fit a JSON-safe integer.
CASE_NUMBER = {"type": ["integer", "string"]}
NULLABLE_CASE_NUMBER = {"type": ["integer", "string", "null"]}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _parse_signed(value: Any, name: str) -> int:
    """A signed case value (integer, decimal string or ``0x`` hex string, optional leading ``-``)."""
    if isinstance(value, bool):
        raise InputError(f"{name} must be a signed integer or a decimal/0x hex string")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if not _SIGNED_RE.match(text):
            raise InputError(f"{name} must be a signed integer or a decimal/0x hex string")
        negative = text.startswith("-")
        body = text[1:] if negative else text
        number = int(body, 16) if body[:2].lower() == "0x" else int(body, 10)
        if negative:
            number = -number
    else:
        raise InputError(f"{name} must be a signed integer or a decimal/0x hex string")
    if not MIN_CASE <= number <= MAX_CASE:
        raise InputError(f"{name} must fit a signed 64-bit integer")
    return number


def _case_value(value: Optional[int]) -> Optional[Any]:
    """A case value in output form: an integer when JSON-safe, a signed decimal string otherwise, None as is."""
    if value is None:
        return None
    if -SAFE_INTEGER <= value <= SAFE_INTEGER:
        return value
    return str(value)


def _as_error(exc: Any, cls: Any) -> Any:
    """Translate a core ParseError/LimitError into an orchestrator error, keeping the field it names."""
    field = getattr(exc, "field", None)
    if field:
        return cls(str(exc), details={"field": field})
    return cls(str(exc))


def _build_arch(args: Dict[str, Any], model: Any) -> Any:
    """An ArchInfo from the optional ``arch`` argument, or None when none was given."""
    obj = args.get("arch") or {}
    if not obj:
        return None
    return model.arch_profile(
        obj.get("name", "generic"),
        obj.get("address_size", 8),
        bool(obj.get("big_endian", False)),
        obj.get("alignment", 1),
    )


def _arch_or_generic(args: Dict[str, Any], model: Any) -> Any:
    return _build_arch(args, model) or model.arch_profile("generic", 8, False, 1)


def _build_idiom(obj: Dict[str, Any], idiom_mod: Any, model: Any, errors: Any, arch: Any) -> Any:
    """Construct and validate a core Idiom from the structured ``idiom`` object (raises InputError on a bad field)."""
    default = obj.get("default")
    value_table = obj.get("value_table")
    idiom = model.Idiom(
        table=parse_address(obj["table"], "idiom.table"),
        count=obj["count"],
        entry_size=obj.get("entry_size", 4),
        signed=bool(obj.get("signed", False)),
        kind=obj.get("kind", "absolute"),
        base_mode=obj.get("base_mode", "table"),
        base=parse_address(obj.get("base", 0), "idiom.base"),
        shift=obj.get("shift", 0),
        subtract=bool(obj.get("subtract", False)),
        stride=obj.get("stride", 0),
        field_offset=obj.get("field_offset", 0),
        first_case=_parse_signed(obj.get("first_case", 0), "idiom.first_case"),
        default=parse_address(default, "idiom.default") if default is not None else None,
        value_table=parse_address(value_table, "idiom.value_table") if value_table is not None else None,
        value_size=obj.get("value_size", 1),
        value_count=obj.get("value_count", 0),
    )
    try:
        idiom_mod.check_idiom(idiom, arch, MAX_ENTRIES)
    except errors.LimitError as exc:
        raise _as_error(exc, LimitExceededError) from None
    except errors.ParseError as exc:
        raise _as_error(exc, InputError) from None
    return idiom


def _idiom_from_text(args: Dict[str, Any], idiom_mod: Any, errors: Any, arch: Any, source: Optional[int]) -> Any:
    try:
        return idiom_mod.parse_idiom(args["idiom_text"], source=source, arch=arch)
    except errors.LimitError as exc:
        raise _as_error(exc, LimitExceededError) from None
    except errors.ParseError as exc:
        raise _as_error(exc, InputError) from None


def _idiom_dict(idiom: Any) -> Dict[str, Any]:
    """The output form of a core Idiom (addresses as hex strings, case values as signed numbers)."""
    return {
        "table": hex_address(idiom.table),
        "count": idiom.count,
        "entry_size": idiom.entry_size,
        "signed": bool(idiom.signed),
        "kind": idiom.kind,
        "base_mode": idiom.base_mode,
        "base": hex_address(idiom.base),
        "shift": idiom.shift,
        "subtract": bool(idiom.subtract),
        "stride": idiom.stride,
        "field_offset": idiom.field_offset,
        "first_case": _case_value(idiom.first_case),
        "default": hex_address(idiom.default) if idiom.default is not None else None,
        "value_table": hex_address(idiom.value_table) if idiom.value_table is not None else None,
        "value_size": idiom.value_size,
        "value_count": idiom.value_count,
    }


# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------


def _nullable_address(description: str) -> Dict[str, Any]:
    schema = address_schema(description)
    schema["type"] = ["integer", "string", "null"]
    return schema


def _signed_schema(description: str) -> Dict[str, Any]:
    return {
        "type": ["integer", "string"],
        "minimum": -SAFE_INTEGER,
        "maximum": SAFE_INTEGER,
        "pattern": _SIGNED_PATTERN,
        "description": description,
    }


IDIOM_SCHEMA = object_schema(
    {
        "table": address_schema("Table address. For decode_table the table bytes begin at this address."),
        "count": {"type": "integer", "minimum": 1, "maximum": MAX_ENTRIES,
                  "description": f"Number of table entries (1 to {MAX_ENTRIES})."},
        "entry_size": {"enum": list(ENTRY_SIZES), "default": 4,
                       "description": "Entry size in bytes (1, 2, 4 or 8); default 4."},
        "signed": {"type": "boolean", "default": False,
                   "description": "True when entries are sign-extended before use; default false."},
        "kind": {"enum": list(KINDS), "default": "absolute",
                 "description": "absolute: the entry is the target. relative: target = base plus (or minus, with "
                 "subtract) the entry. slot: the entry is an instruction, target = table + i*stride + field_offset. "
                 "Default absolute."},
        "base_mode": {"enum": list(BASE_MODES), "default": "table",
                      "description": "For kind=relative, what the offsets are added to: table (the table address), "
                      "explicit (the base field) or pc (the jump source plus the architecture PC offset, ARM/Thumb). "
                      "Default table."},
        "base": address_schema("Explicit base address when base_mode=explicit; 0 otherwise. Default 0."),
        "shift": {"type": "integer", "minimum": 0, "maximum": MAX_SHIFT,
                  "description": f"Left shift applied to each entry (0 to {MAX_SHIFT}); default 0."},
        "subtract": {"type": "boolean", "default": False,
                     "description": "For kind=relative, subtract the entry from the base instead of adding; default false."},
        "stride": {"type": "integer", "minimum": 0, "maximum": MAX_STRIDE,
                   "description": f"Bytes between consecutive elements (0 means the entry size); 0 to {MAX_STRIDE}. "
                   "Required for kind=slot. Default 0."},
        "field_offset": {"type": "integer", "minimum": 0, "maximum": MAX_STRIDE - 1,
                         "description": "Byte offset of the entry inside each strided element; needs stride. Default 0."},
        "first_case": _signed_schema("Case value of the first entry (signed 64-bit); default 0."),
        "default": _nullable_address("Default-case target address; omit or null for no default."),
        "value_table": _nullable_address("Value (index) table address for MSVC byte-index tables; omit or null for none."),
        "value_size": {"enum": list(VALUE_SIZES), "default": 1,
                       "description": "Value table entry size in bytes (1, 2 or 4); default 1."},
        "value_count": {"type": "integer", "minimum": 0, "maximum": MAX_ENTRIES,
                        "description": "Number of value table entries; 0 when there is no value table. Default 0."},
    },
    ["table", "count"],
    description="A switch idiom: how to turn the entries of a table into jump targets.",
)

ARCH_SCHEMA = object_schema(
    {
        "name": {"type": "string", "minLength": 1, "maxLength": 64,
                 "description": "Architecture name (bn_binary_info / get_arch). The PC offset and interworking are "
                 "derived from it (armv7 / armv7eb read PC + 8, thumb2 / thumb2eb read PC + 4, which base=pc, tbb and "
                 "tbh need; an interworking architecture also treats an odd target as Thumb code)."},
        "address_size": {"type": "integer", "minimum": 1, "maximum": 8,
                         "description": "Address size in bytes (4 for 32-bit, 8 for 64-bit); default 8."},
        "big_endian": {"type": "boolean", "description": "True when the target is big-endian; default false."},
        "alignment": {"type": "integer", "minimum": 1, "maximum": 16,
                      "description": "Instruction alignment in bytes used to check targets; default 1."},
    },
    [],
    description="Target architecture. Omit for a generic 8-byte little-endian target with no PC offset.",
)

IDIOM_OUT = {
    "type": "object",
    "required": ["table", "count", "entry_size", "signed", "kind", "base_mode", "base", "shift", "subtract",
                 "stride", "field_offset", "first_case", "default", "value_table", "value_size", "value_count"],
    "properties": {
        "table": dict(HEX, description="Table address."),
        "count": {"type": "integer", "minimum": 1, "description": "Number of entries."},
        "entry_size": {"enum": list(ENTRY_SIZES), "description": "Entry size in bytes."},
        "signed": {"type": "boolean", "description": "True when entries are sign-extended."},
        "kind": {"enum": list(KINDS), "description": "How entries become targets (absolute, relative or slot)."},
        "base_mode": {"enum": list(BASE_MODES), "description": "What relative offsets are added to."},
        "base": dict(HEX, description="Explicit base address (0x0 unless base_mode is explicit)."),
        "shift": {"type": "integer", "minimum": 0, "description": "Left shift applied to each entry."},
        "subtract": {"type": "boolean", "description": "True when entries are subtracted from the base."},
        "stride": {"type": "integer", "minimum": 0, "description": "Bytes between elements (0 means the entry size)."},
        "field_offset": {"type": "integer", "minimum": 0, "description": "Entry offset inside each strided element."},
        "first_case": dict(CASE_NUMBER, description="Case value of the first entry: a signed integer, or a signed "
                           "decimal string when it does not fit a JSON-safe integer."),
        "default": dict(NULLABLE_HEX, description="Default-case target address, or null for no default."),
        "value_table": dict(NULLABLE_HEX, description="Value (index) table address, or null when none."),
        "value_size": {"enum": list(VALUE_SIZES), "description": "Value table entry size in bytes."},
        "value_count": {"type": "integer", "minimum": 0, "description": "Number of value table entries."},
    },
}

CASE_ITEM = {
    "type": "object",
    "required": ["value", "entry", "target"],
    "properties": {
        "value": dict(NULLABLE_CASE_NUMBER, description="The switch case value (a signed integer, or a signed decimal "
                      "string when it does not fit a JSON-safe integer); null for the default case."),
        "entry": {"type": "integer", "description": "Index of the table entry this case uses (-1 for the default)."},
        "target": dict(HEX, description="The jump target address."),
    },
}

LABEL_ITEM = {
    "type": "object",
    "required": ["target", "label"],
    "properties": {
        "target": dict(HEX, description="A distinct jump target."),
        "label": {"type": "string", "description": "The case values that reach this target, spelled as a switch "
                  "label, for example 'case 1, 5 to 7, default'."},
    },
}

PROBLEM_ITEM = {
    "type": "object",
    "required": ["entry", "reason", "case"],
    "properties": {
        "entry": {"type": "integer", "description": "Index of the table or value-table entry that could not be used."},
        "reason": {"type": "string", "description": "Why the entry could not be decoded (the bytes could not be read, "
                   "a value-table index is out of range, ...)."},
        "case": dict(NULLABLE_CASE_NUMBER, description="The case value affected (a signed integer, or a signed decimal "
                     "string when large), or null when it applies to no single case."),
    },
}

DECODE_DATA = {
    "type": "object",
    "required": ["idiom", "cases", "targets", "case_labels", "problems"],
    "properties": {
        "idiom": dict(IDIOM_OUT, description="The decoded idiom, normalized and echoed back."),
        "cases": {
            "type": "object",
            "required": PAGE_REQUIRED,
            "properties": {
                "items": {"type": "array", "items": CASE_ITEM},
                "total": {"type": "integer", "minimum": 0},
                "offset": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 0},
                "returned": {"type": "integer", "minimum": 0},
                "truncated": {"type": "boolean"},
                "next_offset": {"type": ["integer", "null"], "minimum": 0},
            },
            "description": "One row per decoded case (case value, table entry index and target), paged. Duplicate "
            "targets keep a row each; the default case, if any, is last with value null and entry -1.",
        },
        "targets": {"type": "array", "maxItems": MAX_ENTRIES + 1, "items": HEX,
                    "description": "The distinct targets, in first-appearance order (the default target last when present)."},
        "case_labels": {"type": "array", "maxItems": MAX_ENTRIES + 1, "items": LABEL_ITEM,
                        "description": "One label per distinct target: the case values that reach it."},
        "problems": {"type": "array", "maxItems": 2 * MAX_ENTRIES, "items": PROBLEM_ITEM,
                     "description": "Entries that could not be decoded (unreadable bytes, out-of-range value-table "
                     "indices); empty when every entry decoded."},
    },
}

PARSE_DATA = {
    "type": "object",
    "required": ["idiom", "canonical_text"],
    "properties": {
        "idiom": dict(IDIOM_OUT, description="The parsed, validated idiom fields."),
        "canonical_text": {"type": "string", "description": "The canonical one-line text of the idiom; parsing it "
                           "again yields the same idiom."},
    },
}

VERDICT_ITEM = {
    "type": "object",
    "required": ["target", "ok", "reasons", "warnings"],
    "properties": {
        "target": dict(HEX, description="The target the verdict concerns."),
        "ok": {"type": "boolean", "description": "True when the target passed every check and may be applied."},
        "reasons": {"type": "array", "items": {"type": "string"},
                    "description": "Reasons the target was rejected (not in an executable segment, not aligned, inside "
                    "the table, the start of another function, not code); empty when ok."},
        "warnings": {"type": "array", "items": {"type": "string"},
                     "description": "Doubts that do not reject the target (outside the function hull, in writable "
                     "memory, a soft function start, a doubtful code address)."},
    },
}

ANALYSIS_SCHEMA = object_schema(
    {
        "segments": {
            "type": "array", "maxItems": MAX_SEGMENTS,
            "description": "The binary's segments from get_segments / list_segments: one {start, end, readable, "
            "writable, executable} per segment (end exclusive). A target must land in an executable segment.",
            "items": object_schema(
                {
                    "start": address_schema("Segment start address."),
                    "end": address_schema("Segment end address (exclusive)."),
                    "readable": {"type": "boolean", "description": "Segment is readable; default true."},
                    "writable": {"type": "boolean", "description": "Segment is writable; default false (a writable "
                                 "target only earns a warning)."},
                    "executable": {"type": "boolean", "description": "Segment is executable; default false."},
                },
                ["start", "end"],
            ),
        },
        "hull": {
            "type": "array", "minItems": 2, "maxItems": 2, "items": address_schema("A bound of the hull."),
            "description": "Optional [low, high] address range covering the functions that contain the jump (the "
            "min start and max end from bn_functions). A target more than 0x10000 bytes outside it only earns a "
            "warning; omit to skip that check.",
        },
        "other_function_starts": {
            "type": "array", "maxItems": MAX_FUNCTION_STARTS, "items": address_schema("A function start address."),
            "description": "Start addresses of functions other than the jump's own, from bn_functions. A target that "
            "equals one is rejected as the start of another function.",
        },
        "soft_function_starts": {
            "type": "array", "maxItems": MAX_FUNCTION_STARTS, "items": address_schema("A soft function start address."),
            "description": "The subset of other_function_starts that Binary Ninja created on its own and nothing else "
            "calls; a target there only earns a warning instead of being rejected.",
        },
        "code_facts": {
            "type": "array", "maxItems": MAX_ENTRIES,
            "description": "Per-target code facts, precomputed in place of the live disassembler check. For every "
            "distinct target, query is_offset_code_semantics, get_instruction_length and get_basic_blocks_at at its "
            "code address and record {target, hard, soft}. Omit code_facts to skip the code check entirely.",
            "items": object_schema(
                {
                    "target": address_schema("The target's code address (for a Thumb or interworking target, the "
                                             "even address with bit 0 cleared; the odd target is accepted too)."),
                    "hard": {"type": ["string", "null"], "description": "A reason the address is not valid code "
                             "(not in a code section, does not decode as an instruction); null when it is code. A hard "
                             "reason rejects the target."},
                    "soft": {"type": ["string", "null"], "description": "A reason the address is doubtful (it falls "
                             "inside a known instruction); null when there is no doubt. It warns, or rejects with "
                             "strict_code."},
                },
                ["target"],
            ),
        },
    },
    ["segments"],
    description="Binary Ninja segment, function-start and per-target code-check facts for the jump's binary.",
)

VALIDATE_DATA = {
    "type": "object",
    "required": ["verdicts", "apply_targets", "blocked"],
    "properties": {
        "verdicts": {
            "type": "object",
            "required": PAGE_REQUIRED,
            "properties": {
                "items": {"type": "array", "items": VERDICT_ITEM},
                "total": {"type": "integer", "minimum": 0},
                "offset": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 0},
                "returned": {"type": "integer", "minimum": 0},
                "truncated": {"type": "boolean"},
                "next_offset": {"type": ["integer", "null"], "minimum": 0},
            },
            "description": "One verdict per distinct target (paged): whether it passed, and the reasons and warnings.",
        },
        "apply_targets": {"type": "array", "maxItems": MAX_ENTRIES, "items": HEX,
                          "description": "The targets to apply (all of them, not paged): every valid target when "
                          "allow_partial, otherwise all targets when none was rejected, else empty."},
        "blocked": {"type": ["string", "null"],
                    "description": "The reason the whole apply is blocked, or null when apply_targets may be applied."},
    },
}


# ---------------------------------------------------------------------------
# decode_table (none)
# ---------------------------------------------------------------------------


def _decode_table(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    idiom_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "idiom")
    model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    evaluate_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "evaluate")
    reader_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "reader")

    arch = _arch_or_generic(args, model)
    source = parse_address(args["source"], "source") if args.get("source") is not None else None

    has_text = args.get("idiom_text") is not None
    has_obj = args.get("idiom") is not None
    if has_text == has_obj:
        raise InputError("give exactly one of 'idiom' (structured fields) and 'idiom_text' (the one-line form)")
    if has_text:
        idiom = _idiom_from_text(args, idiom_mod, errors, arch, source)
    else:
        idiom = _build_idiom(args["idiom"], idiom_mod, model, errors, arch)

    table_hex = args.get("table_bytes")
    table_reader = None
    if idiom.kind == "slot":
        if table_hex:
            ctx.warn("table_bytes was ignored: a slot idiom computes its targets from the table address, not from "
                     "table bytes")
    elif table_hex is None:
        raise InputError("table_bytes is required for absolute and relative idioms (give the table bytes positioned "
                         "so the first byte is at the table address)")
    else:
        table_reader = reader_mod.ByteReader(parse_hex_bytes(table_hex, "table_bytes"), idiom.table, arch.big_endian)

    value_reader = None
    value_hex = args.get("value_table_bytes")
    if idiom.value_table is not None:
        if value_hex is None:
            raise InputError("value_table_bytes is required when the idiom has a value table")
        value_reader = reader_mod.ByteReader(parse_hex_bytes(value_hex, "value_table_bytes"), idiom.value_table,
                                             arch.big_endian)
    elif value_hex:
        ctx.warn("value_table_bytes was ignored because the idiom has no value table")

    try:
        resolution = evaluate_mod.evaluate(idiom, table_reader, value_reader, arch, source,
                                           should_cancel=ctx.should_stop)
    except errors.AnalysisCancelled:
        ctx.check()
        raise
    except errors.LimitError as exc:
        raise _as_error(exc, LimitExceededError) from None
    except errors.ParseError as exc:
        raise _as_error(exc, InputError) from None

    labels = evaluate_mod.case_labels(resolution)
    cases = [{"value": _case_value(case.value), "entry": case.entry, "target": hex_address(case.target)}
             for case in resolution.cases]
    if resolution.problems:
        ctx.warn(f"{len(resolution.problems)} table or value-table entr(ies) could not be decoded; see problems")
    return {
        "idiom": _idiom_dict(resolution.idiom),
        "cases": ctx.page(cases, args["offset"], args["limit"]),
        "targets": [hex_address(target) for target in resolution.targets],
        "case_labels": [{"target": hex_address(target), "label": label} for target, label in labels],
        "problems": [{"entry": problem.entry, "reason": problem.reason, "case": _case_value(problem.case)}
                     for problem in resolution.problems],
    }


# ---------------------------------------------------------------------------
# parse_idiom (none)
# ---------------------------------------------------------------------------


def _parse_idiom(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    idiom_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "idiom")
    model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    arch = _build_arch(args, model)
    source = parse_address(args["source"], "source") if args.get("source") is not None else None
    idiom = _idiom_from_text(args, idiom_mod, errors, arch, source)
    return {"idiom": _idiom_dict(idiom), "canonical_text": idiom_mod.format_idiom(idiom)}


# ---------------------------------------------------------------------------
# validate_targets (bn_analysis)
# ---------------------------------------------------------------------------


def _segment_map(items: List[Dict[str, Any]], model: Any) -> Any:
    segments = []
    for index, item in enumerate(items):
        start = parse_address(item["start"], f"analysis.segments[{index}].start")
        end = parse_address(item["end"], f"analysis.segments[{index}].end")
        segments.append(model.Segment(start, end, bool(item.get("readable", True)),
                                      bool(item.get("writable", False)), bool(item.get("executable", False))))
    return model.SegmentMap.build(segments)


def _validate_targets(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    idiom_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "idiom")
    model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    validate_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "validate")

    analysis = args["analysis"]
    arch = _arch_or_generic(args, model)
    idiom = _build_idiom(args["idiom"], idiom_mod, model, errors, arch)

    segments = _segment_map(analysis["segments"], model)
    other = frozenset(parse_address(value, f"analysis.other_function_starts[{index}]")
                      for index, value in enumerate(analysis.get("other_function_starts", [])))
    soft = frozenset(parse_address(value, f"analysis.soft_function_starts[{index}]")
                     for index, value in enumerate(analysis.get("soft_function_starts", [])))

    hull = None
    if analysis.get("hull") is not None:
        low = parse_address(analysis["hull"][0], "analysis.hull[0]")
        high = parse_address(analysis["hull"][1], "analysis.hull[1]")
        if high < low:
            raise InputError("analysis.hull must be [low, high] with low <= high")
        hull = (low, high)

    facts: Dict[int, Tuple[Optional[str], Optional[str]]] = {}
    for index, item in enumerate(analysis.get("code_facts", [])):
        address = parse_address(item["target"], f"analysis.code_facts[{index}].target")
        facts[address] = (item.get("hard"), item.get("soft"))

    missing: List[int] = []
    code_check: Optional[Callable[[int, bool], Tuple[Optional[str], Optional[str]]]] = None
    if facts:
        def code_check(address: int, thumb: bool) -> Tuple[Optional[str], Optional[str]]:
            fact = facts.get(address)
            if fact is None and thumb:
                fact = facts.get(address | 1)
            if fact is None:
                missing.append(address)
                return (None, None)
            return fact

    targets = tuple(dict.fromkeys(parse_address(value, f"targets[{index}]") & arch.mask
                                  for index, value in enumerate(args["targets"])))
    resolution = model.Resolution(idiom, (), targets, ())
    try:
        verdicts = validate_mod.validate(resolution, arch, segments, hull=hull, other_function_starts=other,
                                         soft_function_starts=soft, code_check=code_check,
                                         strict_code=args["strict_code"], should_cancel=ctx.should_stop)
    except errors.AnalysisCancelled:
        ctx.check()
        raise

    apply_targets, blocked = validate_mod.decide(verdicts, args["allow_partial"], ())
    if code_check is None:
        ctx.warn("no code_facts were supplied, so targets in executable memory were not checked as code; only the "
                 "segment, alignment, table-overlap and function-start checks ran")
    elif missing:
        ctx.warn(f"{len(missing)} target(s) in executable memory had no code_facts and were not checked as code")

    rows = [{"target": hex_address(verdict.target), "ok": bool(verdict.ok),
             "reasons": list(verdict.reasons), "warnings": list(verdict.warnings)} for verdict in verdicts]
    return {
        "verdicts": ctx.page(rows, args["offset"], args["limit"]),
        "apply_targets": [hex_address(target) for target in apply_targets],
        "blocked": blocked,
    }


# ---------------------------------------------------------------------------
# tool definitions
# ---------------------------------------------------------------------------


TOOLS = [
    define_tool(
        name="jumptable-solver.decode_table",
        title="Decode a switch jump table from an idiom",
        description=(
            "Decode every entry of a fully specified switch idiom against the supplied table bytes and return the "
            "case-to-target mapping. Give the idiom as structured fields or as the one-line idiom_text, and the table "
            "bytes (hex) positioned so the first byte is at the table address (not needed for a slot idiom); a value "
            "(index) table and a base=pc jump source are supplied the same way. Returns the normalized idiom, the "
            "cases (value, entry index, target; paged), the distinct targets, a switch label per target, and any "
            "entries that could not be read."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "idiom": dict(IDIOM_SCHEMA, description="The switch idiom as structured fields. Give this or idiom_text."),
                "idiom_text": {"type": "string", "minLength": 1, "maxLength": MAX_IDIOM_TEXT,
                               "description": "The one-line idiom form ('table=0x.. count=.. size=.. kind=.. ...', or "
                               "a tbb / tbh preset), parsed as parse_idiom does. Give this or idiom."},
                "table_bytes": hex_bytes_schema(
                    "The table bytes, hex (two digits per byte), positioned so the first byte is at the table "
                    "address. Required for absolute and relative idioms; ignored for a slot idiom.", MAX_TABLE_BYTES),
                "value_table_bytes": hex_bytes_schema(
                    "The value (index) table bytes, hex, positioned at the value_table address. Required when the "
                    "idiom has a value table.", MAX_TABLE_BYTES),
                "arch": dict(ARCH_SCHEMA),
                "source": address_schema("The jump instruction address; required only for base=pc idioms (and for a "
                                         "tbb / tbh text idiom with no explicit table)."),
                "offset": offset_schema("Index of the first case to return."),
                "limit": limit_schema(500, 5000, "Most cases to return (default 500)."),
            },
            [],
        ),
        impl=_decode_table,
        data_schema=DECODE_DATA,
    ),
    define_tool(
        name="jumptable-solver.parse_idiom",
        title="Parse and validate a switch idiom text",
        description=(
            "Parse the canonical one-line switch idiom text (table= count= size= kind= base= shift= first= ..., plus "
            "the tbb and tbh Thumb-2 presets) into structured, validated fields and echo the canonical text back. A "
            "malformed or inconsistent idiom fails with invalid_input and names the field at fault in the error "
            "details. Pass arch (and source for a tbb / tbh preset without table=) so the architecture checks run."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "idiom_text": {"type": "string", "minLength": 1, "maxLength": MAX_IDIOM_TEXT,
                               "description": "The one-line idiom form to parse and validate."},
                "source": address_schema("The jump instruction address; needed only by the tbb / tbh presets without "
                                         "an explicit table= and by the base=pc checks."),
                "arch": dict(ARCH_SCHEMA),
            },
            ["idiom_text"],
        ),
        impl=_parse_idiom,
        data_schema=PARSE_DATA,
    ),
    define_tool(
        name="jumptable-solver.validate_targets",
        title="Validate decoded jump targets against the view",
        description=(
            "Check the decoded targets of a switch table against Binary Ninja facts the caller supplies, and decide "
            "which to apply. A target is rejected when it is not in an executable segment, not aligned, inside the "
            "table or value table, the start of another function, or marked not-code by its code_facts; it only earns "
            "a warning when it lies far outside the function hull, in writable memory, at a soft function start, or is "
            "a doubtful code address (which strict_code turns into a rejection). Returns a verdict per target (paged), "
            "the targets to apply and, when the apply is blocked, the reason."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["get_segments", "bn_functions", "is_offset_code_semantics", "get_instruction_length",
                    "get_basic_blocks_at"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "idiom": dict(IDIOM_SCHEMA, description="The decoded switch idiom (the same fields decode_table took). "
                              "Only its table and value-table extents are used, to reject a target that lands inside "
                              "the table bytes."),
                "targets": {"type": "array", "minItems": 1, "maxItems": MAX_ENTRIES,
                            "items": address_schema("A decoded jump target to check."),
                            "description": "The distinct jump targets to validate (decode_table's targets)."},
                "arch": dict(ARCH_SCHEMA),
                "allow_partial": {"type": "boolean", "default": False,
                                  "description": "When true, apply the valid targets even if some are rejected; when "
                                  "false (default), any rejected target blocks the whole apply."},
                "strict_code": {"type": "boolean", "default": False,
                                "description": "When true, a soft code doubt rejects a target instead of only warning; "
                                "default false."},
                "offset": offset_schema("Index of the first verdict to return."),
                "limit": limit_schema(200, 2000, "Most verdicts to return (default 200)."),
            },
            ["analysis", "idiom", "targets"],
        ),
        impl=_validate_targets,
        data_schema=VALIDATE_DATA,
    ),
]
