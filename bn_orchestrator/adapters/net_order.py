"""Adapter for the net-order plugin (Network Order Constants): two bn_analysis tools and two none tools.

The plugin shows network-byte-order constants the way you would write them in
C: a port stored in a ``sockaddr_in`` reads ``htons(443)`` instead of
``0xbb01``, an address reads ``inet_addr("10.0.0.5")``.  Every decision lives
in the pure ``net_order/core`` modules, driven by the struct field or typedef
the constant flows into (``core.rules``), the renderer (``core.engine`` ->
``core.formatting``) and the sockaddr decoder (``core.sockaddr``).

What this adapter exposes:

* ``net-order.render_constant`` (bn_analysis): run ``core.engine.decide`` on a
  constant and the Binary Ninja context it appears in (the type names, struct
  field or wide store from ``get_il``, the target endianness and platform from
  ``bn_binary_info``), returning the rendering the plugin would show.
* ``net-order.classify_type`` (none): ``core.rules`` precedence over a supplied
  type name or struct field, saying which kind applies and which rule decided.
* ``net-order.decode_data`` (bn_analysis): ``core.sockaddr.describe_bytes`` over
  the raw bytes at an address (``bn_bytes_at``), decoded as a sockaddr and as a
  network-order port, IPv4 and IPv6 address.
* ``net-order.list_rules`` (none): the built-in field and type rules, the kinds
  and the structure aliases (``core.rules`` / ``core.report``).

Live-Binary-Ninja-only parts are not exposed: the ConstantRenderer
registration, building the ConstantContext from live HLIL, and the stored-marks
lifecycle in the view metadata.  User marks can still be supplied as inline
JSON, which the stateless tools honour.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..errors import InputError
from .base import (
    BN_ANALYSIS,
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

PLUGIN_ID = "net-order"
PACKAGE = "net_order"

# -- caps (each from the core; stated as maxItems so the schema bounds the input/output) ------------------
#: net_order.core.marks.MAX_NAME_LENGTH: longest structure, field or type name.
MAX_NAME_LENGTH = 256
#: Type/structure-name lists a caller relays per field or type (far below any core limit).
MAX_NAMES = 64
#: Members a wide store may list (a 2- or 4-byte store tiles at most 4 of them).
MAX_SPAN_MEMBERS = 64
#: Type names per store member.
MAX_MEMBER_TYPE_NAMES = 16
#: Typed tokens in one rendering (a composite store of a 4-byte value yields far fewer).
MAX_PIECES = 256
#: net_order.core.sockaddr.MAX_DECODE_BYTES: the longest structure decoded (sockaddr_in6 is 28 bytes).
MAX_DECODE_BYTES = 28
#: Interpretation lines net_order.core.sockaddr.describe_bytes returns (at most seven today).
MAX_LINES = 16
#: User marks a caller may relay in one call (the core's own cap is net_order.core.marks.MAX_MARKS = 10000).
MAX_MARKS = 1000
#: > len(net_order.core.rules.BUILTIN_FIELD_RULES) (57): the full built-in field-rule table.
MAX_FIELD_RULES = 128
#: > len(net_order.core.rules.BUILTIN_TYPE_RULES) (20): the full built-in type-rule table.
MAX_TYPE_RULES = 64
#: >= len(net_order.core.kinds.KIND_ORDER) (10): every display kind.
MAX_KINDS = 16
#: > the number of structure aliases in net_order.core.rules.STRUCT_ALIASES (6).
MAX_ALIASES = 32
#: Largest struct offset or field size a caller may state (struct layouts are far smaller).
MAX_OFFSET = (1 << 32) - 1
#: Largest 2- or 4-byte constant value (unsigned); the signed minimum covers two's-complement input.
MAX_VALUE = (1 << 32) - 1
MIN_VALUE = -(1 << 31)

#: net_order.core.kinds.Kind values.  render never returns ``host`` (it switches rendering off), so a rendered
#: constant carries one of the nine network/byte-order kinds; a classification or mark can also be ``host``.
KIND_VALUES_RENDER = ["port", "ipv4", "net16", "net32", "net", "be16", "be32", "le16", "le32"]
KIND_VALUES_ALL = KIND_VALUES_RENDER + ["host"]
#: net_order.core.plausibility.Plausibility values.
PLAUSIBILITY_VALUES = ["normal", "strict", "off"]
#: Which rule net-order.classify_type found the kind through (resolve_kind precedence without an address mark:
#: classify_type carries no instruction address, so address marks never match).
SOURCE_VALUES = ["field_mark", "type_mark", "builtin_field", "builtin_type", "none"]
#: net_order.core.sockaddr layout names.
LAYOUT_VALUES = ["16-bit family", "BSD sin_len + 8-bit family"]

# ---------------------------------------------------------------------------
# small schema fragments
# ---------------------------------------------------------------------------


def _names_schema(description: str) -> Dict[str, Any]:
    return {
        "type": "array",
        "maxItems": MAX_NAMES,
        "items": {"type": "string", "maxLength": MAX_NAME_LENGTH},
        "description": description,
    }


def _offset_schema(description: str) -> Dict[str, Any]:
    return {"type": "integer", "minimum": 0, "maximum": MAX_OFFSET, "description": description}


_FIELD_SCHEMA = object_schema(
    {
        "struct_names": _names_schema(
            "Structure type names the field belongs to (from get_il; include Windows spellings such as SOCKADDR_IN)."
        ),
        "field_name": {"type": "string", "maxLength": MAX_NAME_LENGTH,
                       "description": "The structure field the constant is stored to or compared with (from get_il)."},
        "field_offset": _offset_schema("Byte offset of the field in the structure (default 0)."),
        "field_size": _offset_schema(
            "Size of the field in bytes (default 0). A store wider than this, starting at the field, is shown "
            "member by member using the span."
        ),
    },
    ["struct_names", "field_name"],
    description="The structure field the constant touches, from get_il.",
)

_MEMBER_SCHEMA = object_schema(
    {
        "name": {"type": "string", "maxLength": MAX_NAME_LENGTH, "description": "Member name."},
        "offset": _offset_schema("Byte offset of the member in the structure."),
        "size": _offset_schema("Member size in bytes."),
        "type_names": {
            "type": "array",
            "maxItems": MAX_MEMBER_TYPE_NAMES,
            "items": {"type": "string", "maxLength": MAX_NAME_LENGTH},
            "description": "Type names of the member (for type marks and type rules); optional.",
        },
    },
    ["name", "offset", "size"],
)

_SPAN_SCHEMA = object_schema(
    {
        "struct_names": _names_schema("Structure type names of the store (from get_il)."),
        "offset": _offset_schema("Byte offset in the structure where the wide store begins."),
        "members": {
            "type": "array",
            "maxItems": MAX_SPAN_MEMBERS,
            "items": _MEMBER_SCHEMA,
            "description": "The structure members the store may cover, each with its offset, size and type names.",
        },
    },
    ["struct_names", "offset", "members"],
    description="A store wider than one field, shown member by member, from get_il.",
)

_MARK_ENTRY_SCHEMA = object_schema(
    {
        "scope": {"enum": ["field", "type", "address"],
                  "description": "What the mark targets: a structure field, a typedef/type name, or one constant."},
        "struct": {"type": "string", "maxLength": MAX_NAME_LENGTH,
                   "description": "Structure name for a field mark (default '*', any structure)."},
        "field": {"type": "string", "maxLength": MAX_NAME_LENGTH,
                  "description": "Field name for a field mark (required when scope is 'field')."},
        "name": {"type": "string", "maxLength": MAX_NAME_LENGTH,
                 "description": "Type/typedef name for a type mark (required when scope is 'type')."},
        "address": address_schema("Instruction address for an address mark (required when scope is 'address')."),
        "value": {"type": "integer", "minimum": 0, "maximum": MAX_VALUE,
                  "description": "The constant value for an address mark (required when scope is 'address')."},
        "width": {"enum": [2, 4],
                  "description": "Width in bytes for an address mark, 2 or 4 (required when scope is 'address')."},
        "kind": {"enum": list(KIND_VALUES_ALL),
                 "description": "The display kind to mark the target as ('host' switches rendering off)."},
    },
    ["scope", "kind"],
)

_MARKS_SCHEMA = {
    "type": "array",
    "maxItems": MAX_MARKS,
    "items": _MARK_ENTRY_SCHEMA,
    "description": "Optional user marks that override the built-in rules, as the plugin stores in the view "
    "metadata. Normally omitted; supply entries only to honour a binary's stored marks. Each entry declares a "
    "field, type or single constant as a display kind.",
}

_VALUE_SCHEMA = {
    "type": "integer",
    "minimum": MIN_VALUE,
    "maximum": MAX_VALUE,
    "description": "The constant to render, as the IL shows it: a 2- or 4-byte value, signed or unsigned.",
}
_WIDTH_SCHEMA = {"enum": [2, 4], "description": "Width of the constant in bytes (2 or 4)."}
_PLAUSIBILITY_SCHEMA = {
    "enum": list(PLAUSIBILITY_VALUES),
    "default": "normal",
    "description": "How picky the filter is (net_order.plausibility setting): normal skips 0, impossible ports and "
    "reserved IPv4 addresses; strict also skips byte-swapped-looking values; off renders every matched value.",
}
_BUILTIN_RULES_SCHEMA = {
    "type": "boolean",
    "default": True,
    "description": "Apply the built-in socket and packet-header rules (net_order.builtinRules setting); your marks "
    "apply either way (default true).",
}
_HOST_BIG_ENDIAN_SCHEMA = {
    "type": "boolean",
    "description": "True when the target stores multi-byte values big-endian (from bn_binary_info); default false.",
}
_PLATFORM_SCHEMA = {
    "type": "string",
    "maxLength": 128,
    "description": "Binary Ninja platform name from bn_binary_info (e.g. linux-x86_64, windows-x86_64, mac-aarch64); "
    "mapped to an operating system for the AF_INET6 value and the BSD sockaddr layout. Optional.",
}

# ---------------------------------------------------------------------------
# data schemas
# ---------------------------------------------------------------------------

_PIECE_SCHEMA = {
    "type": "object",
    "required": ["role", "text", "value", "size"],
    "properties": {
        "role": {"enum": ["name", "open", "close", "integer", "string", "operator", "text"],
                 "description": "Token kind: a function name, an open/close paren, an integer or string literal, an "
                 "operator, or plain text."},
        "text": {"type": "string", "description": "The literal token text."},
        "value": {"type": "integer", "description": "The integer the token stands for (0 for names and punctuation)."},
        "size": {"type": "integer", "minimum": 0,
                 "description": "Width in bytes of the value the token stands for (0 when it is not a sized value)."},
    },
}
RENDER_DATA = {
    "type": "object",
    "required": ["rendered", "kind", "text", "composite", "logical", "pieces"],
    "properties": {
        "rendered": {"type": "boolean",
                     "description": "True when the constant is shown as a network-order expression; false when no "
                     "rule applies (then kind, text and logical are null and pieces is empty)."},
        "kind": {"type": ["string", "null"], "enum": list(KIND_VALUES_RENDER) + [None],
                 "description": "The display kind that matched (port, ipv4, net16, net32, net, be16, be32, le16, "
                 "le32); null for a member-by-member composite store, or when nothing is rendered."},
        "text": {"type": ["string", "null"],
                 "description": "The C-like replacement text, e.g. htons(443) or inet_addr(\"10.0.0.5\"); null when "
                 "not rendered."},
        "composite": {"type": "boolean",
                      "description": "True for a merged wide store shown member by member, e.g. "
                      "AF_INET | htons(4444) << 16 (kind is then null)."},
        "logical": {"type": ["integer", "null"], "minimum": 0,
                    "description": "The host-order value shown (e.g. 443 for htons(443)); for a composite store the "
                    "raw stored value; null when not rendered."},
        "pieces": {"type": "array", "maxItems": MAX_PIECES, "items": _PIECE_SCHEMA,
                   "description": "The rendering as typed tokens, in order (empty when not rendered)."},
    },
}

CLASSIFY_DATA = {
    "type": "object",
    "required": ["kind", "source"],
    "properties": {
        "kind": {"type": ["string", "null"], "enum": list(KIND_VALUES_ALL) + [None],
                 "description": "The display kind the rules assign (one of the nine network/byte-order kinds, or "
                 "'host' when a mark switches rendering off); null when no rule matches."},
        "source": {"enum": list(SOURCE_VALUES),
                   "description": "Which rule decided the kind: a user mark on the field (field_mark) or the type "
                   "(type_mark), a built-in field rule (builtin_field) or type rule (builtin_type), or none."},
    },
}

_SOCKADDR_SCHEMA = {
    "type": ["object", "null"],
    "required": ["family", "family_name", "struct", "layout", "port", "address", "flowinfo", "scope_id"],
    "properties": {
        "family": {"type": "integer", "minimum": 0,
                   "description": "The address-family value read from the bytes (2 for AF_INET, an OS-specific value "
                   "for AF_INET6)."},
        "family_name": {"enum": ["AF_INET", "AF_INET6"], "description": "The address family's name."},
        "struct": {"enum": ["sockaddr_in", "sockaddr_in6"],
                   "description": "The structure the bytes were decoded as."},
        "layout": {"enum": list(LAYOUT_VALUES),
                   "description": "The structure layout matched: a 16-bit family (Linux, Windows) or the BSD "
                   "sin_len + 8-bit family layout (macOS, the BSDs)."},
        "port": {"type": "integer", "minimum": 0, "description": "Port number (network order), 0 to 65535."},
        "address": {"type": "string", "description": "The IPv4 or IPv6 address in text form."},
        "flowinfo": {"type": ["integer", "null"], "minimum": 0,
                     "description": "IPv6 flow info (network order); null for a sockaddr_in."},
        "scope_id": {"type": ["integer", "null"], "minimum": 0,
                     "description": "IPv6 scope id (host order); null for a sockaddr_in or when the bytes stop before "
                     "it."},
    },
}
DECODE_DATA = {
    "type": "object",
    "required": ["lines", "sockaddr", "port", "ipv4", "ipv6"],
    "properties": {
        "lines": {"type": "array", "maxItems": MAX_LINES, "items": {"type": "string"},
                  "description": "Human-readable interpretation lines: the bytes, a socket address if one starts "
                  "here, and the first 2, 4 and 16 bytes read as a network-order port, IPv4 and IPv6 address."},
        "sockaddr": _SOCKADDR_SCHEMA,
        "port": {"type": ["integer", "null"], "minimum": 0,
                 "description": "The first 2 bytes read as a network-order port; null when fewer than 2 bytes."},
        "ipv4": {"type": ["string", "null"],
                 "description": "The first 4 bytes read as an IPv4 address; null when fewer than 4 bytes."},
        "ipv6": {"type": ["string", "null"],
                 "description": "The first 16 bytes read as an IPv6 address; null when fewer than 16 bytes."},
    },
}

LIST_RULES_DATA = {
    "type": "object",
    "required": ["builtin_rules", "field_rules", "type_rules", "kinds", "aliases", "markdown"],
    "properties": {
        "builtin_rules": {"type": "boolean",
                          "description": "Whether the built-in rules count as active (from the argument); the "
                          "field_rules and type_rules lists are the full built-in reference either way."},
        "field_rules": {
            "type": "array", "maxItems": MAX_FIELD_RULES,
            "items": {
                "type": "object",
                "required": ["struct", "field", "kind"],
                "properties": {
                    "struct": {"type": "string", "description": "Structure name."},
                    "field": {"type": "string", "description": "Field name."},
                    "kind": {"enum": list(KIND_VALUES_ALL), "description": "The display kind the field is rendered "
                             "as."},
                },
            },
            "description": "Every built-in (structure, field) rule, structures then fields, each group sorted.",
        },
        "type_rules": {
            "type": "array", "maxItems": MAX_TYPE_RULES,
            "items": {
                "type": "object",
                "required": ["name", "kind"],
                "properties": {
                    "name": {"type": "string", "description": "Typedef/type name."},
                    "kind": {"enum": list(KIND_VALUES_ALL), "description": "The display kind values of the type are "
                             "rendered as."},
                },
            },
            "description": "Every built-in typedef rule (in_port_t, in_addr_t, __be16, ...), sorted by name.",
        },
        "kinds": {
            "type": "array", "maxItems": MAX_KINDS,
            "items": {
                "type": "object",
                "required": ["kind", "summary"],
                "properties": {
                    "kind": {"enum": list(KIND_VALUES_ALL), "description": "The kind's name."},
                    "summary": {"type": "string", "description": "What the kind renders."},
                },
            },
            "description": "Every display kind and what it renders.",
        },
        "aliases": {
            "type": "array", "maxItems": MAX_ALIASES,
            "items": {
                "type": "object",
                "required": ["alias", "canonical"],
                "properties": {
                    "alias": {"type": "string", "description": "The other spelling (a Windows typedef)."},
                    "canonical": {"type": "string", "description": "The structure it is an alias of."},
                },
            },
            "description": "Structure aliases: other spellings that resolve to the same structure.",
        },
        "markdown": {"type": "string",
                     "description": "The same information, plus any supplied marks, as a Markdown report."},
    },
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _build_marks(ctx: CallContext, entries: Optional[List[Dict[str, Any]]]) -> Any:
    """A ``MarkSet`` built from optional structured mark entries (empty when none are supplied)."""
    marks_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "marks")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    mark_set = marks_mod.MarkSet()
    if not entries:
        return mark_set
    target = marks_mod.Target
    for index, entry in enumerate(entries):
        where = f"marks[{index}]"
        scope = entry["scope"]
        kind = entry["kind"]
        try:
            if scope == "field":
                if "field" not in entry:
                    raise InputError(f"{where}: a field mark needs 'field'")
                built = target.for_field(entry.get("struct", marks_mod.WILDCARD), entry["field"])
            elif scope == "type":
                if "name" not in entry:
                    raise InputError(f"{where}: a type mark needs 'name'")
                built = target.for_type(entry["name"])
            else:  # address (the only other scope the enum allows)
                for key in ("address", "value", "width"):
                    if key not in entry:
                        raise InputError(f"{where}: an address mark needs '{key}'")
                built = target.for_constant(parse_address(entry["address"], f"{where}.address"),
                                            entry["value"], entry["width"])
            mark_set = mark_set.with_mark(built, kind)
        except errors.ParseError as exc:
            raise InputError(f"{where}: {exc}") from None
    return mark_set


def _os_name(ctx: CallContext, platform: Optional[str]) -> Optional[str]:
    """The operating system a Binary Ninja platform name maps to (None when unknown or absent)."""
    if not platform:
        return None
    sockaddr = ctx.import_core(PLUGIN_ID, PACKAGE, "sockaddr")
    return sockaddr.os_from_platform(platform)


def _context(ctx: CallContext, rules: Any, analysis: Dict[str, Any]) -> Any:
    """Build a ``core.rules.ConstantContext`` from the supplied Binary Ninja analysis."""
    type_names = tuple(analysis.get("type_names", []))
    field = None
    field_arg = analysis.get("field")
    if field_arg is not None:
        field = rules.FieldRef(tuple(field_arg["struct_names"]), field_arg["field_name"],
                               field_arg.get("field_offset", 0), field_arg.get("field_size", 0))
    span = None
    span_arg = analysis.get("span")
    if span_arg is not None:
        members = tuple(
            rules.MemberInfo(member["name"], member["offset"], member["size"], tuple(member.get("type_names", [])))
            for member in span_arg["members"]
        )
        span = rules.StoreSpan(tuple(span_arg["struct_names"]), span_arg["offset"], members)
    address = parse_address(analysis["address"], "analysis.address") if "address" in analysis else None
    return rules.ConstantContext(address=address, type_names=type_names, field=field, span=span)


# ---------------------------------------------------------------------------
# tool implementations
# ---------------------------------------------------------------------------


def _render(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    rules = ctx.import_core(PLUGIN_ID, PACKAGE, "rules")
    engine = ctx.import_core(PLUGIN_ID, PACKAGE, "engine")
    config = ctx.import_core(PLUGIN_ID, PACKAGE, "config")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    analysis = args["analysis"]
    marks = _build_marks(ctx, args.get("marks"))
    try:
        context = _context(ctx, rules, analysis)
        options = config.RenderOptions(enabled=True, builtin_rules=args["builtin_rules"],
                                       plausibility=args["plausibility"])
        rendering = engine.decide(
            args["value"], args["width"], context, marks, options,
            host_big_endian=analysis.get("host_big_endian", False),
            os_name=_os_name(ctx, analysis.get("platform")),
        )
    except errors.ParseError as exc:
        raise InputError(f"the supplied analysis is inconsistent: {exc}") from None
    if rendering is None:
        return {"rendered": False, "kind": None, "text": None, "composite": False, "logical": None, "pieces": []}
    pieces = [{"role": piece.role, "text": piece.text, "value": piece.value, "size": piece.size}
              for piece in rendering.pieces]
    return {
        "rendered": True,
        "kind": rendering.kind.value if rendering.kind is not None else None,
        "text": rendering.text,
        "composite": bool(rendering.composite),
        "logical": rendering.logical,
        "pieces": pieces,
    }


def _classify(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    rules = ctx.import_core(PLUGIN_ID, PACKAGE, "rules")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    marks = _build_marks(ctx, args.get("marks"))
    type_names = tuple(args["type_names"])
    builtin_rules = args["builtin_rules"]
    field_arg = args.get("field")
    field_name: Optional[str] = None
    struct_names: Tuple[str, ...] = ()
    try:
        if field_arg is not None:
            field = rules.FieldRef(tuple(field_arg["struct_names"]), field_arg["field_name"])
            field_name = field.field_name
            struct_names = rules.canonical_struct_names(field.struct_names)
        # Mirror core.rules.resolve_kind precedence (no address mark: classify_type carries no address).
        kind = None
        source = "none"
        if field_name is not None:
            kind = marks.field_kind(struct_names, field_name)
            if kind is not None:
                source = "field_mark"
        if kind is None:
            kind = marks.type_kind(type_names)
            if kind is not None:
                source = "type_mark"
        if kind is None and builtin_rules:
            if field_name is not None:
                kind = rules.builtin_field_kind(struct_names, field_name)
                if kind is not None:
                    source = "builtin_field"
            if kind is None:
                kind = rules.builtin_type_kind(type_names)
                if kind is not None:
                    source = "builtin_type"
    except errors.ParseError as exc:
        raise InputError(f"the supplied type or field is invalid: {exc}") from None
    return {"kind": kind.value if kind is not None else None, "source": source}


def _decode(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    sockaddr = ctx.import_core(PLUGIN_ID, PACKAGE, "sockaddr")
    addresses = ctx.import_core(PLUGIN_ID, PACKAGE, "addresses")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    analysis = args["analysis"]
    raw = parse_hex_bytes(analysis["bytes_hex"], "analysis.bytes_hex")[:MAX_DECODE_BYTES]
    host_big_endian = bool(analysis.get("host_big_endian", False))
    os_name = _os_name(ctx, analysis.get("platform"))
    address = parse_address(analysis["address"], "analysis.address") if "address" in analysis else None
    try:
        lines = sockaddr.describe_bytes(raw, address, host_big_endian=host_big_endian, os_name=os_name)
        found = sockaddr.decode_sockaddr(raw, host_big_endian=host_big_endian, os_name=os_name)
        port = int.from_bytes(raw[:2], "big") if len(raw) >= 2 else None
        ipv4 = addresses.ipv4_from_bytes(raw[:4]) if len(raw) >= 4 else None
        ipv6 = addresses.format_ipv6(raw[:16]) if len(raw) >= 16 else None
    except errors.ParseError as exc:  # the core never raises for bytes input; translated if it ever does
        raise InputError(f"the supplied bytes could not be decoded: {exc}") from None
    sock = None
    if found is not None:
        sock = {
            "family": found.family,
            "family_name": found.family_name,
            "struct": found.struct_name,
            "layout": found.layout,
            "port": found.port,
            "address": found.address,
            "flowinfo": found.flowinfo,
            "scope_id": found.scope_id,
        }
    return {"lines": list(lines), "sockaddr": sock, "port": port, "ipv4": ipv4, "ipv6": ipv6}


def _list_rules(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    rules = ctx.import_core(PLUGIN_ID, PACKAGE, "rules")
    kinds = ctx.import_core(PLUGIN_ID, PACKAGE, "kinds")
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    builtin_rules = args["builtin_rules"]
    marks = _build_marks(ctx, args.get("marks"))
    field_rules: List[Dict[str, Any]] = []
    type_rules: List[Dict[str, Any]] = []
    for scope, name, kind in rules.builtin_rule_rows():
        if scope == "field":
            struct, _, field = name.partition(".")
            field_rules.append({"struct": struct, "field": field, "kind": kind.value})
        else:
            type_rules.append({"name": name, "kind": kind.value})
    kinds_out = [{"kind": kind.value, "summary": kind.summary} for kind in kinds.KIND_ORDER]
    aliases = [{"alias": alias, "canonical": canonical}
               for canonical, names in sorted(rules.ALIASES_BY_CANONICAL.items()) for alias in names]
    return {
        "builtin_rules": builtin_rules,
        "field_rules": field_rules,
        "type_rules": type_rules,
        "kinds": kinds_out,
        "aliases": aliases,
        "markdown": report.rules_report(marks, builtin_rules=builtin_rules),
    }


# ---------------------------------------------------------------------------
# tool definitions
# ---------------------------------------------------------------------------

_RENDER_ANALYSIS = object_schema(
    {
        "type_names": _names_schema(
            "Type/typedef names the constant's value flows into, most specific first (from get_il); a network "
            "typedef such as in_port_t or __be16 here is enough to render."
        ),
        "field": _FIELD_SCHEMA,
        "span": _SPAN_SCHEMA,
        "address": address_schema("Instruction address of the constant (from get_il), used to match an address "
                                  "mark; optional."),
        "host_big_endian": dict(_HOST_BIG_ENDIAN_SCHEMA),
        "platform": dict(_PLATFORM_SCHEMA),
    },
    [],
    description="Where the constant appears, from Binary Ninja (get_il for the type/field/store and address, "
    "bn_binary_info for the endianness and platform).",
)

_DECODE_ANALYSIS = object_schema(
    {
        "bytes_hex": hex_bytes_schema(
            "The raw bytes at the address, two hex digits per byte (from bn_bytes_at or hexdump_address); at most "
            f"{MAX_DECODE_BYTES} bytes are decoded.", MAX_DECODE_BYTES),
        "address": address_schema("The mapped virtual address the bytes come from (from bn_bytes_at), shown in the "
                                  "output; optional."),
        "host_big_endian": dict(_HOST_BIG_ENDIAN_SCHEMA),
        "platform": dict(_PLATFORM_SCHEMA),
    },
    ["bytes_hex"],
    description="The raw bytes to decode and the target's endianness and platform, from Binary Ninja.",
)

TOOLS = [
    define_tool(
        name="net-order.render_constant",
        title="Render a network-order constant as htons, htonl or inet_addr",
        description=(
            "Decide how a 2- or 4-byte network-order constant should display, given the struct field or typedef it "
            "flows into, exactly as the plugin's live renderer does. Returns rendered=false when no rule applies; "
            "otherwise the kind, the C-like text (htons(443), inet_addr(\"10.0.0.5\"), htonl/__builtin_bswap), the "
            "host-order value and the typed tokens. A store wider than its field is shown member by member "
            "(composite=true, e.g. AF_INET | htons(4444) << 16)."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["get_il", "bn_binary_info"],
        input_schema=object_schema(
            {
                "analysis": _RENDER_ANALYSIS,
                "value": dict(_VALUE_SCHEMA),
                "width": dict(_WIDTH_SCHEMA),
                "plausibility": dict(_PLAUSIBILITY_SCHEMA),
                "builtin_rules": dict(_BUILTIN_RULES_SCHEMA),
                "marks": dict(_MARKS_SCHEMA),
            },
            ["analysis", "value", "width"],
        ),
        impl=_render,
        data_schema=RENDER_DATA,
    ),
    define_tool(
        name="net-order.classify_type",
        title="Classify a struct field or type as network order",
        description=(
            "Report whether the rules treat a structure field or a typedef/type name as network order, and which "
            "kind, without any binary. Applies the same precedence as the renderer: a user mark on the field, then "
            "on the type, then the built-in field rule, then the built-in type rule. Returns the kind (port, ipv4, "
            "net16/net32/net, be/le, or host when a mark switches rendering off; null when no rule matches) and the "
            "source that decided it."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "type_names": _names_schema("Type/typedef names the value's type resolves to, most specific first "
                                            "(may be empty when only a field is given)."),
                "field": object_schema(
                    {
                        "struct_names": _names_schema("Structure type names the field belongs to (include Windows "
                                                      "spellings)."),
                        "field_name": {"type": "string", "maxLength": MAX_NAME_LENGTH,
                                       "description": "The structure field name."},
                    },
                    ["struct_names", "field_name"],
                    description="The structure field to classify; optional.",
                ),
                "builtin_rules": dict(_BUILTIN_RULES_SCHEMA),
                "marks": dict(_MARKS_SCHEMA),
            },
            ["type_names"],
        ),
        impl=_classify,
        data_schema=CLASSIFY_DATA,
    ),
    define_tool(
        name="net-order.decode_data",
        title="Decode raw bytes as a sockaddr and network-order values",
        description=(
            "Decode the raw bytes at an address as a sockaddr_in or sockaddr_in6 (both the 16-bit-family and BSD "
            "sin_len layouts) and as a network-order port, IPv4 address and IPv6 address, as the plugin's Decode "
            "network-order data command does. Returns human-readable lines plus a structured sockaddr (null when "
            "none starts here) and the first 2, 4 and 16 bytes read as a port, IPv4 and IPv6 address."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_bytes_at", "hexdump_address", "bn_binary_info"],
        input_schema=object_schema({"analysis": _DECODE_ANALYSIS}, ["analysis"]),
        impl=_decode,
        data_schema=DECODE_DATA,
    ),
    define_tool(
        name="net-order.list_rules",
        title="List the built-in network-order field and type rules",
        description=(
            "List the built-in network-order rules for reference: every (structure, field) rule and every typedef "
            "rule with the display kind each uses, the display kinds and what they render, and the structure "
            "aliases. Returns both a structured breakdown and a Markdown report; supplied marks are shown in the "
            "Markdown."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "builtin_rules": dict(_BUILTIN_RULES_SCHEMA),
                "marks": dict(_MARKS_SCHEMA),
            },
            [],
        ),
        impl=_list_rules,
        data_schema=LIST_RULES_DATA,
    ),
]
