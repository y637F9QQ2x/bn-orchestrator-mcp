"""Adapter for the enum-forge plugin (Enum Forge): three ``none`` tools.

The plugin turns the constants a variable is switched on, compared with, bit-tested
against or assigned into an enumeration and retypes the variable.  Its whole core is
pure stdlib: it reads no file and parses no container, and its headline capability is
driven entirely by High Level IL expression trees.  Two layers of that core are pure
value computations that need neither a file nor a live Binary Ninja session, and they
are what these tools expose:

* ``enum-forge.plan_enum`` (``none``): the end-to-end planner over a list of observed
  constants and how each was used.  The caller reads the constants from decompilation
  (the switch cases, comparisons, bit masks and assignments of one variable) and this
  tool picks the width and signedness, decides between flags and sequential values,
  names the members, and (given the file's existing enumerations) merges into one of
  them.  This is ``core.forge.propose`` (which calls ``plan_enum``), with the
  observations as ``core.model.Observation`` and the options as
  ``core.forge.ForgeOptions``.
* ``enum-forge.parse_enum_text`` (``none``): read C ``enum`` text (as the preview's
  edited-text path does) into a concrete definition, deciding whether it creates a new
  enumeration or replaces an existing one (``core.forge.decision_from_text``).
* ``enum-forge.render_enum`` (``none``): render ``(name, value)`` members as a C
  ``enum`` declaration (``core.cenum.render_c_enum``).

Not exposed (they need a live Binary Ninja session): collecting the observations from a
function's HLIL SSA and ranking the function's variables (``core.extract`` over
``core.iltree`` trees built from the open BinaryView), applying a decision (defining the
enumeration type and retyping the variable in one undo step) and the interactive preview
dialog.  The HLIL SSA that would feed an end-to-end ``forge`` tool is a recursive
expression tree, which a closed, self-contained analysis schema (no ``$ref``) cannot
describe faithfully; ``plan_enum`` sidesteps it by taking the constants the caller reads
from decompilation instead, and is the practical tool for a model.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..errors import InputError
from .base import (
    NONE,
    SAFE_INTEGER,
    CallContext,
    address_schema,
    define_tool,
    object_schema,
    parse_address,
)

PLUGIN_ID = "enum-forge"
PACKAGE = "enum_forge"

#: enum_forge.core.model.KINDS: how a constant was used (the complete, fixed taxonomy).
KINDS = ("case", "equal", "bit_test", "bit_set", "bit_clear", "assign")
#: enum_forge.core.classify.ENUM_KINDS: the two kinds of enumeration.
ENUM_KINDS = ("sequential", "flags")
#: enum_forge.core.cluster.NATURAL_WIDTHS: the only widths an enumeration may have.
NATURAL_WIDTHS = (1, 2, 4, 8)
#: enum_forge.core.model.MIN_VALUE / MAX_VALUE: constants are 64-bit (signed or unsigned).
MIN_VALUE = -(1 << 63)
MAX_VALUE = (1 << 64) - 1
#: enum_forge.core.model.MAX_NAME_LENGTH: longest name accepted from outside.
MAX_NAME_LENGTH = 1024
#: enum_forge.core.model.MAX_EXPR_SIZE: largest operand size in bytes.
MAX_EXPR_SIZE = 1 << 16
#: enum_forge.core.extract.MAX_OBSERVATIONS: the plugin collects no more than this for one variable.
MAX_OBSERVATIONS = 100_000
#: enum_forge.core.cenum.MAX_MEMBERS: bounds every member list (output and the parser's own cap).
MAX_MEMBERS = 4096
#: enum_forge.core.forge.DEFAULT_MAX_MEMBERS: the plugin's own "more than this is not an enumeration" cap.
DEFAULT_MAX_MEMBERS = 1024
#: enum_forge.core.cenum.MAX_TEXT: longest C enum text the parser reads.
MAX_TEXT = 512 * 1024
#: Most existing enumerations / other type names a caller supplies for context.
MAX_SUPPLIED_ENUMS = 4096
MAX_SUPPLIED_TYPES = 65536
#: Longest flag-combination member list (a value can be a union of at most 64 single bits).
MAX_BITS = 64

#: An input value: a decimal / 0x hex string anywhere in -2**63 .. 2**64-1 (a leading '-' allowed), or an
#: integer up to +-(2**53-1); larger or negative 64-bit values travel as strings.
_SIGNED_VALUE_PATTERN = r"^-?(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$"


def _value_schema(description: str, *, nullable: bool = False) -> Dict[str, Any]:
    types = ["integer", "string", "null"] if nullable else ["integer", "string"]
    return {
        "type": types,
        "minimum": -SAFE_INTEGER,
        "maximum": SAFE_INTEGER,
        "pattern": _SIGNED_VALUE_PATTERN,
        "description": description,
    }


def _parse_signed_value(value: Any, name: str) -> int:
    """An input value (integer, decimal string or 0x hex string, optionally negative) as a 64-bit int."""
    if isinstance(value, bool):
        raise InputError(f"{name} must be an integer or a hex string such as 0x10 or -0x1, not a boolean")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        negative = text[:1] == "-"
        body = text[1:] if negative else text
        try:
            number = int(body, 16) if body[:2] in ("0x", "0X") else int(body, 10)
        except ValueError:
            raise InputError(f"{name} must be an integer or a hex string such as 0x10 or -0x1") from None
        if negative:
            number = -number
    else:
        raise InputError(f"{name} must be an integer or a hex string such as 0x10 or -0x1")
    if not MIN_VALUE <= number <= MAX_VALUE:
        raise InputError(f"{name} must be a 64-bit value (-0x8000000000000000 to 0xffffffffffffffff)")
    return number


# ---------------------------------------------------------------------------
# output schema fragments (hand-written, left open as the core may add keys only
# where documented; addresses and 64-bit values are hex strings)
# ---------------------------------------------------------------------------

HEXVAL = {
    "type": "string",
    "pattern": "^-?0x[0-9a-f]+$",
    "description": "A 64-bit value as a hex string (lower case; a leading '-' only for a negative value in a "
    "signed enumeration), for example 0x10 or -0x1.",
}
WIDTH = {"enum": [1, 2, 4, 8], "description": "Width in bytes (1, 2, 4 or 8)."}
KIND_COUNT = {
    "type": "object",
    "required": ["kind", "count"],
    "properties": {
        "kind": {
            "enum": list(KINDS),
            "description": "How the value was used: case (a switch case), equal (== or !=), bit_test (x & K, "
            "TEST_BIT(x, n) or (x & M) == K), bit_set (x | K), bit_clear (x & ~K) or assign (x = K).",
        },
        "count": {"type": "integer", "minimum": 0, "description": "Number of observations of this kind."},
    },
}
MEMBER = {
    "type": "object",
    "required": ["name", "value", "count", "kinds", "existing"],
    "properties": {
        "name": {"type": "string", "description": "Member name."},
        "value": dict(HEXVAL, description="Member value, read the way the enumeration reads it (negative only in "
                      "a signed enumeration)."),
        "count": {"type": "integer", "minimum": 0, "description": "Total observations of this value."},
        "kinds": {"type": "array", "maxItems": len(KINDS), "items": KIND_COUNT,
                  "description": "Observation counts per kind (in case, equal, bit_test, bit_set, bit_clear, "
                  "assign order)."},
        "existing": {"type": "boolean", "description": "True for a member an existing enumeration already had "
                     "(its name is never changed by a merge); false for a member planned from the observations."},
    },
}
COMBINATION = {
    "type": "object",
    "required": ["value", "members"],
    "properties": {
        "value": dict(HEXVAL, description="A flag value that is a union of single-bit members; it is reported, "
                      "not added as a member."),
        "members": {"type": "array", "maxItems": MAX_BITS, "items": {"type": "string"},
                    "description": "Names of the single-bit members whose union is this value."},
    },
}
_KEPT = {
    "type": "object",
    "required": ["existing", "proposed"],
    "properties": {
        "existing": {"type": "string", "description": "The existing member that already has this value."},
        "proposed": {"type": "string", "description": "The proposed member name dropped in favour of it."},
    },
}
_RENAMED = {
    "type": "object",
    "required": ["proposed", "used"],
    "properties": {
        "proposed": {"type": "string", "description": "The proposed member name."},
        "used": {"type": "string", "description": "The name actually used (suffixed because the proposed one "
                 "was already taken)."},
    },
}
MERGE = {
    "type": ["object", "null"],
    "required": ["name", "width", "signed", "existing_members", "additions", "kept", "renamed", "skipped"],
    "description": "How the plan was merged into an existing enumeration, or null when a new enumeration is "
    "proposed. No existing member is renamed; only new members are appended.",
    "properties": {
        "name": {"type": "string", "description": "Name of the existing enumeration (may be qualified, for "
                 "example Foo::Color)."},
        "width": dict(WIDTH, description="Width of the existing enumeration in bytes."),
        "signed": {"type": "boolean", "description": "Signedness of the existing enumeration."},
        "existing_members": {"type": "integer", "minimum": 0, "description": "Members it already had."},
        "additions": {"type": "array", "maxItems": MAX_MEMBERS, "items": {"type": "string"},
                      "description": "Names of the members that would be appended."},
        "kept": {"type": "array", "maxItems": MAX_MEMBERS, "items": _KEPT,
                 "description": "Values that already had a member: the proposed member is dropped in favour of "
                 "the existing one."},
        "renamed": {"type": "array", "maxItems": MAX_MEMBERS, "items": _RENAMED,
                    "description": "Additions whose name was taken and was given a numeric suffix."},
        "skipped": {"type": "array", "maxItems": MAX_MEMBERS, "items": HEXVAL,
                    "description": "Proposed values that do not fit the existing width."},
    },
}

PLAN_DATA = {
    "type": "object",
    "required": [
        "name", "kind", "detected_kind", "width", "signed", "prefix", "observation_count", "value_count",
        "kind_counts", "members", "combinations", "dropped", "merge", "summary", "notes", "c_text",
    ],
    "properties": {
        "name": {"type": "string", "description": "Enumeration name (the new name, or the existing name when "
                 "merging)."},
        "kind": {"enum": list(ENUM_KINDS), "description": "The chosen kind: flags (bit flags, always unsigned) "
                 "or sequential (discrete values)."},
        "detected_kind": {"enum": list(ENUM_KINDS), "description": "The kind detection chose from the evidence; "
                          "equals kind unless options.kind forced the other one."},
        "width": dict(WIDTH, description="Enumeration width in bytes (the existing width when merging)."),
        "signed": {"type": "boolean", "description": "Whether the enumeration is signed."},
        "prefix": {"type": "string", "description": "Member-name prefix used (the chosen one, or one derived "
                   "from the variable)."},
        "observation_count": {"type": "integer", "minimum": 0, "description": "Observations used (after the "
                              "assignment filter)."},
        "value_count": {"type": "integer", "minimum": 0, "description": "Distinct values observed (members plus "
                        "flag combinations)."},
        "kind_counts": {"type": "array", "maxItems": len(KINDS), "items": KIND_COUNT,
                        "description": "Observation counts per kind across all values."},
        "members": {"type": "array", "maxItems": MAX_MEMBERS, "items": MEMBER,
                    "description": "The enumeration members (existing members first when merging, then the "
                    "additions)."},
        "combinations": {"type": "array", "maxItems": MAX_MEMBERS, "items": COMBINATION,
                         "description": "Flag values that are unions of single-bit members; reported, not added "
                         "as members."},
        "dropped": {"type": "array", "maxItems": MAX_OBSERVATIONS, "items": HEXVAL,
                    "description": "Distinct observed values that do not fit the chosen width, sorted."},
        "merge": MERGE,
        "summary": {"type": "array", "maxItems": 256, "items": {"type": "string"},
                    "description": "Plain-language lines about the evidence and the decisions."},
        "notes": {"type": "array", "maxItems": 256, "items": {"type": "string"},
                  "description": "What to know before applying (merges, skipped or dropped values, width "
                  "differences, flag combinations)."},
        "c_text": {"type": "string", "description": "The C enum declaration with per-member evidence comments."},
    },
}

PARSE_DATA = {
    "type": "object",
    "required": ["mode", "name", "width", "signed", "members", "notes"],
    "properties": {
        "mode": {"enum": ["create", "replace"], "description": "create (a new enumeration) or replace (an "
                 "existing enumeration is defined anew from the edited text)."},
        "name": {"type": "string", "description": "Enumeration name (from the text, or the fallback for an "
                 "anonymous enum)."},
        "width": dict(WIDTH, description="Underlying width in bytes (from the declared type, else the default)."),
        "signed": {"type": "boolean", "description": "Signedness (from the declared type, else the default)."},
        "members": {
            "type": "array",
            "maxItems": MAX_MEMBERS,
            "description": "The parsed members in declaration order.",
            "items": {
                "type": "object",
                "required": ["name", "value"],
                "properties": {
                    "name": {"type": "string", "description": "Member name."},
                    "value": dict(HEXVAL, description="Member value read at the enumeration's width and "
                                  "signedness."),
                },
            },
        },
        "notes": {"type": "array", "maxItems": 16, "items": {"type": "string"},
                  "description": "What to know (replace mode, a width differing from the variable's)."},
    },
}

RENDER_DATA = {
    "type": "object",
    "required": ["c_text"],
    "properties": {
        "c_text": {"type": "string", "description": "The C enum declaration."},
    },
}

# ---------------------------------------------------------------------------
# input schema fragments
# ---------------------------------------------------------------------------

OBSERVATION_ITEM = object_schema(
    {
        "value": _value_schema("The observed constant (switch case value, compared value, bit mask or assigned "
                               "value)."),
        "kind": {
            "enum": list(KINDS),
            "description": "How the constant was used: case (a switch case on the variable), equal (x == K or "
            "x != K), bit_test (x & K / TEST_BIT(x, n) / (x & M) == K), bit_set (x | K), bit_clear (x & ~K) or "
            "assign (x = K).",
        },
        "size": {"type": "integer", "minimum": 0, "maximum": MAX_EXPR_SIZE,
                 "description": "Operand size in bytes (0 when unknown); votes on the enumeration width."},
        "address": address_schema("Address the constant was seen at (optional; groups the evidence)."),
    },
    ["value", "kind"],
)

OPTIONS_SCHEMA = object_schema(
    {
        "var_name": {"type": "string", "maxLength": MAX_NAME_LENGTH,
                     "description": "Name of the variable the enumeration is for; the enumeration name and the "
                     "member prefix are derived from it. Default empty."},
        "function_name": {"type": "string", "maxLength": MAX_NAME_LENGTH,
                          "description": "Name of the containing function; used when deriving names. Default "
                          "empty."},
        "var_width": {"type": "integer", "minimum": 0, "maximum": MAX_EXPR_SIZE,
                      "description": "Current width of the variable in bytes (0 = unknown). A known width (1, 2, "
                      "4 or 8) is kept; any other positive width is rejected. Default 0."},
        "var_signed": {"type": ["boolean", "null"],
                       "description": "Whether the variable's current type is signed (null = unknown). Default "
                       "null."},
        "prefix": {"type": "string", "maxLength": MAX_NAME_LENGTH,
                   "description": "Member-name prefix to use instead of the derived one. Default empty (derive "
                   "it)."},
        "enum_name": {"type": "string", "maxLength": MAX_NAME_LENGTH,
                      "description": "Enumeration name to use. When it matches an existing enumeration (see "
                      "existing_enums) the plan is merged into it. Default empty (derive it)."},
        "kind": {"enum": ["auto", "sequential", "flags"], "default": "auto",
                 "description": "Force the kind: auto (detect), sequential or flags. Default auto."},
        "include_assignments": {"type": "boolean", "default": True,
                                "description": "Count x = K assignments as evidence. Default true."},
        "signed_votes": {"type": "integer", "minimum": 0, "maximum": SAFE_INTEGER, "default": 0,
                         "description": "Votes for a signed type (from signed relational comparisons). Default "
                         "0."},
        "unsigned_votes": {"type": "integer", "minimum": 0, "maximum": SAFE_INTEGER, "default": 0,
                           "description": "Votes for an unsigned type (from unsigned relational comparisons). "
                           "Default 0."},
        "taken_member_names": {"type": "array", "maxItems": MAX_MEMBERS, "items": {"type": "string"},
                               "description": "Member names already used in the file; planned members avoid "
                               "them. Default none."},
        "taken_type_names": {"type": "array", "maxItems": MAX_SUPPLIED_TYPES, "items": {"type": "string"},
                             "description": "Type names already used in the file; a derived enumeration name "
                             "avoids them. Default none."},
        "max_members": {"type": "integer", "minimum": 1, "maximum": MAX_MEMBERS, "default": DEFAULT_MAX_MEMBERS,
                        "description": f"More distinct values than this do not look like an enumeration "
                        f"(the plan is refused). Default {DEFAULT_MAX_MEMBERS}."},
    },
)
OPTIONS_SCHEMA["default"] = {}
OPTIONS_SCHEMA["description"] = "What the planner needs besides the observations (all optional)."

EXISTING_ENUM_ITEM = object_schema(
    {
        "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LENGTH,
                 "description": "Enumeration name as the file uses it (may be qualified, for example Foo::Color)."},
        "width": dict(WIDTH, description="Its width in bytes."),
        "signed": {"type": "boolean", "description": "Its signedness."},
        "members": {
            "type": "array",
            "maxItems": MAX_MEMBERS,
            "description": "Its members as {name, value}. A value of null means the member had no explicit value "
            "(C implicit numbering).",
            "items": object_schema(
                {
                    "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LENGTH,
                             "description": "Member name."},
                    "value": _value_schema("Member value, or null for C implicit numbering.", nullable=True),
                },
                ["name"],
            ),
        },
    },
    ["name", "width", "signed"],
)


# ---------------------------------------------------------------------------
# core import helpers
# ---------------------------------------------------------------------------


def _forge(ctx: CallContext) -> Any:
    return ctx.import_core(PLUGIN_ID, PACKAGE, "forge")


def _errors(ctx: CallContext) -> Any:
    return ctx.import_core(PLUGIN_ID, PACKAGE, "errors")


def _cenum(ctx: CallContext) -> Any:
    return ctx.import_core(PLUGIN_ID, PACKAGE, "cenum")


# ---------------------------------------------------------------------------
# enum-forge.plan_enum
# ---------------------------------------------------------------------------


def _build_observations(args: Dict[str, Any], model: Any) -> List[Any]:
    observations = []
    for index, item in enumerate(args["observations"]):
        where = f"observations[{index}]"
        value = _parse_signed_value(item["value"], f"{where}.value")
        address = item.get("address")
        parsed = parse_address(address, f"{where}.address") if address is not None else None
        try:
            observations.append(model.Observation(value, item["kind"], item.get("size", 0), parsed))
        except (ValueError, TypeError) as exc:
            raise InputError(f"{where}: {exc}") from None
    return observations


def _build_options(options: Dict[str, Any], forge: Any) -> Any:
    try:
        return forge.ForgeOptions(
            var_name=options.get("var_name", ""),
            function_name=options.get("function_name", ""),
            var_width=options.get("var_width", 0),
            var_signed=options.get("var_signed"),
            prefix=options.get("prefix", ""),
            enum_name=options.get("enum_name", ""),
            kind=options.get("kind", "auto"),
            include_assignments=options.get("include_assignments", True),
            signed_votes=options.get("signed_votes", 0),
            unsigned_votes=options.get("unsigned_votes", 0),
            taken_member_names=frozenset(options.get("taken_member_names", [])),
            taken_type_names=frozenset(options.get("taken_type_names", [])),
            max_members=options.get("max_members", DEFAULT_MAX_MEMBERS),
        )
    except (ValueError, TypeError) as exc:
        raise InputError(f"options: {exc}") from None


def _build_existing_enums(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    merge = ctx.import_core(PLUGIN_ID, PACKAGE, "merge")
    enums: Dict[str, Any] = {}
    for index, item in enumerate(args["existing_enums"]):
        where = f"existing_enums[{index}]"
        members = []
        for member_index, member in enumerate(item["members"]):
            raw = member.get("value")
            value = None if raw is None else _parse_signed_value(raw, f"{where}.members[{member_index}].value")
            members.append((member["name"], value))
        try:
            existing = merge.ExistingEnum(item["name"], item["width"], item["signed"], tuple(members))
        except (ValueError, TypeError) as exc:
            raise InputError(f"{where}: {exc}") from None
        enums[existing.name] = existing
    return enums


def _member_out(member: Any, cenum: Any) -> Dict[str, Any]:
    return {
        "name": member.name,
        "value": cenum.format_value(member.value),
        "count": member.count,
        "kinds": [{"kind": kind, "count": count} for kind, count in member.kinds],
        "existing": bool(member.existing),
    }


def _merge_out(result: Any, cenum: Any) -> Dict[str, Any]:
    return {
        "name": result.name,
        "width": result.width,
        "signed": bool(result.signed),
        "existing_members": sum(1 for member in result.members if member.existing),
        "additions": [member.name for member in result.additions],
        "kept": [{"existing": existing, "proposed": proposed} for existing, proposed in result.kept],
        "renamed": [{"proposed": proposed, "used": used} for proposed, used in result.renamed],
        "skipped": [cenum.format_value(member.value) for member in result.skipped],
    }


def _plan_enum(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    forge = _forge(ctx)
    errors = _errors(ctx)
    cenum = _cenum(ctx)
    model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")
    observations = _build_observations(args, model)
    options = _build_options(args["options"], forge)
    enums = _build_existing_enums(args, ctx)
    other_types = frozenset(args["other_types"])
    try:
        proposal = forge.propose(observations, options, enums=enums, other_types=other_types)
    except errors.EnumForgeError as exc:
        raise InputError(str(exc)) from None
    except (ValueError, TypeError) as exc:
        raise InputError(str(exc)) from None
    plan = proposal.plan
    return {
        "name": proposal.name,
        "kind": plan.kind,
        "detected_kind": plan.detected.kind,
        "width": proposal.width,
        "signed": bool(proposal.signed),
        "prefix": plan.prefix,
        "observation_count": plan.observation_count,
        "value_count": plan.value_count,
        "kind_counts": [{"kind": kind, "count": count} for kind, count in plan.kind_counts],
        "members": [_member_out(member, cenum) for member in proposal.members],
        "combinations": [{"value": cenum.format_value(value), "members": list(names)}
                         for value, names in plan.combinations],
        "dropped": sorted({cenum.format_value(item.value) for item in plan.dropped}),
        "merge": _merge_out(proposal.merge, cenum) if proposal.merge is not None else None,
        "summary": list(proposal.summary()),
        "notes": list(proposal.notes()),
        "c_text": proposal.c_text(),
    }


# ---------------------------------------------------------------------------
# enum-forge.parse_enum_text
# ---------------------------------------------------------------------------


def _parse_enum_text(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    forge = _forge(ctx)
    errors = _errors(ctx)
    cenum = _cenum(ctx)
    merge = ctx.import_core(PLUGIN_ID, PACKAGE, "merge")
    enums: Dict[str, Any] = {}
    for index, name in enumerate(args["existing_enum_names"]):
        try:
            enums[name] = merge.ExistingEnum(name, 4, False, ())
        except (ValueError, TypeError) as exc:
            raise InputError(f"existing_enum_names[{index}]: {exc}") from None
    try:
        decision = forge.decision_from_text(
            args["text"],
            fallback_name=args["fallback_name"],
            width=args["default_width"],
            signed=args["default_signed"],
            enums=enums,
            other_types=frozenset(args["other_type_names"]),
            var_width=args["var_width"],
        )
    except errors.EnumForgeError as exc:
        raise InputError(str(exc)) from None
    except (ValueError, TypeError) as exc:
        raise InputError(str(exc)) from None
    return {
        "mode": decision.mode,
        "name": decision.name,
        "width": decision.width,
        "signed": bool(decision.signed),
        "members": [{"name": name, "value": cenum.format_value(value)} for name, value in decision.members],
        "notes": list(decision.notes),
    }


# ---------------------------------------------------------------------------
# enum-forge.render_enum
# ---------------------------------------------------------------------------


def _render_enum(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    cenum = _cenum(ctx)
    members: List[Tuple[str, int]] = []
    for index, member in enumerate(args["members"]):
        value = _parse_signed_value(member["value"], f"members[{index}].value")
        members.append((member["name"], value))
    try:
        text = cenum.render_c_enum(args["name"], args["width"], args["signed"], members, header=args["header"])
    except (ValueError, TypeError) as exc:
        raise InputError(str(exc)) from None
    return {"c_text": text}


# ---------------------------------------------------------------------------
# tool definitions
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="enum-forge.plan_enum",
        title="Plan an enumeration from observed constants",
        description=(
            "Build an enumeration from a list of observed constants and how each was used (switch cases, "
            "comparisons, bit masks, assignments), with no Binary Ninja session needed: pick the width and "
            "signedness, decide between bit flags and sequential values, name the members, and, when an existing "
            "enumeration's name matches, merge into it without renaming its members. Returns the chosen name, "
            "kind, width and signedness, the members with their evidence, flag combinations that are not added as "
            "members, values that did not fit, the merge outcome, plain-language summary and notes, and the C "
            "enum text. Read the constants from decompilation and pass them as observations."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "observations": {
                    "type": "array",
                    "maxItems": MAX_OBSERVATIONS,
                    "items": OBSERVATION_ITEM,
                    "description": "The constants seen with one variable and how each was used. Read them from "
                    "decompilation: every switch case value (case), compared value (equal), bit mask (bit_test "
                    "for x & K, bit_set for x | K, bit_clear for x & ~K) and assigned value (assign).",
                },
                "options": OPTIONS_SCHEMA,
                "existing_enums": {
                    "type": "array",
                    "maxItems": MAX_SUPPLIED_ENUMS,
                    "items": EXISTING_ENUM_ITEM,
                    "default": [],
                    "description": "The file's existing enumerations. The plan is merged into the one whose name "
                    "equals options.enum_name, or else the derived enumeration name.",
                },
                "other_types": {
                    "type": "array",
                    "maxItems": MAX_SUPPLIED_TYPES,
                    "items": {"type": "string", "maxLength": MAX_NAME_LENGTH},
                    "default": [],
                    "description": "Names of existing types that are not enumerations; a plan named like one of "
                    "them is refused.",
                },
            },
            ["observations"],
        ),
        impl=_plan_enum,
        data_schema=PLAN_DATA,
    ),
    define_tool(
        name="enum-forge.parse_enum_text",
        title="Parse C enum text into a definition",
        description=(
            "Read one C enum declaration (as the plugin's preview reads text the user edited) into a concrete "
            "definition: the members with their values, the width and signedness, and whether it creates a new "
            "enumeration or replaces an existing one of that name. Accepts enum NAME [: TYPE] { ... }; and "
            "typedef enum [NAME] [: TYPE] { ... } NAME;, // and /* */ comments, implicit values, and constant "
            "expressions of integer literals, earlier member names and the operators | ^ & << >> + - * / % ~."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "text": {"type": "string", "minLength": 1, "maxLength": MAX_TEXT,
                         "description": "The C enum declaration text."},
                "default_width": dict(WIDTH, default=4, description="Width in bytes to use when the text "
                                      "declares no underlying type. Default 4."),
                "default_signed": {"type": "boolean", "default": False,
                                   "description": "Signedness to use when the text declares no underlying type. "
                                   "Default false."},
                "fallback_name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LENGTH,
                                  "default": "unnamed_enum",
                                  "description": "Name to use when the text declares an anonymous enum. Must be "
                                  "a C identifier. Default unnamed_enum."},
                "var_width": {"type": "integer", "minimum": 0, "maximum": MAX_EXPR_SIZE, "default": 0,
                              "description": "Width of the variable being retyped (0 = unknown); only used to "
                              "add a note when it differs from the enumeration width. Default 0."},
                "existing_enum_names": {
                    "type": "array",
                    "maxItems": MAX_SUPPLIED_ENUMS,
                    "items": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LENGTH},
                    "default": [],
                    "description": "Names of the file's existing enumerations; text named like one of them is "
                    "read as replacing it (mode replace) instead of creating a new one.",
                },
                "other_type_names": {
                    "type": "array",
                    "maxItems": MAX_SUPPLIED_TYPES,
                    "items": {"type": "string", "maxLength": MAX_NAME_LENGTH},
                    "default": [],
                    "description": "Names of existing types that are not enumerations; text named like one of "
                    "them is refused.",
                },
            },
            ["text"],
        ),
        impl=_parse_enum_text,
        data_schema=PARSE_DATA,
    ),
    define_tool(
        name="enum-forge.render_enum",
        title="Render enum members as C text",
        description=(
            "Render a list of (name, value) members as a C enum declaration with the given name, width and "
            "signedness, and an optional header comment. Values are written in hex (negative values with a "
            "leading '-'). Returns the C text."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LENGTH,
                         "description": "The enumeration name written after 'enum'."},
                "width": dict(WIDTH, description="Underlying width in bytes (1, 2, 4 or 8); sets the uintN_t / "
                              "intN_t type."),
                "signed": {"type": "boolean", "description": "Whether to write a signed (intN_t) underlying "
                           "type."},
                "members": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_MEMBERS,
                    "description": "The members to render, in order.",
                    "items": object_schema(
                        {
                            "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LENGTH,
                                     "description": "Member name."},
                            "value": _value_schema("Member value."),
                        },
                        ["name", "value"],
                    ),
                },
                "header": {"type": "string", "maxLength": 4096, "default": "",
                           "description": "Comment line written above the declaration (made safe for a C "
                           "comment). Default none."},
            },
            ["name", "width", "signed", "members"],
        ),
        impl=_render_enum,
        data_schema=RENDER_DATA,
    ),
]
