"""Adapter for the swift-recover plugin (Swift Metadata Recover): two raw_bytes tools and one none tool.

The plugin recovers Swift 5 reflection metadata (the ``__swift5_*`` of Mach-O
and the ``swift5_*`` of ELF): nominal types with their fields and enum cases,
protocols, protocol conformances, associated types and the static layouts the
compiler emitted.  Unlike go-recover, swift-recover's core ships no container
parser: ``core.recover.analyze`` consumes a ``core.image.MemoryImage`` (region
bytes mapped at their virtual addresses) plus a ``core.sections.SwiftSections``
built by ``core.sections.locate`` from ``(name, start, end)`` section triples.
The live plugin reads both from the open BinaryView; this adapter parses the
Mach-O or ELF container from the file bytes itself to build them, exactly as
the plugin's ``bn_adapter.image_from_view`` and ``section_list`` do from a view.

* ``recover`` (raw_bytes) parses the file and returns the recovered types
  (paged), protocols, conformances of other types and orphan field descriptors,
  with per-type fields, conformances, associated types and static layout.
* ``report`` (raw_bytes) returns the full plain-text or Markdown type dump.
* ``locate_sections`` (none) classifies caller-supplied section names (and
  optional linker symbols) as the Swift reflection sections.

Names that this renderer cannot render fall back to Binary Ninja's own Swift
demangler in the live plugin, which is not available here; the adapter passes
``display=None`` so such names appear in their escaped raw mangled form.  PE
(``.sw5*``) and Swift before 5 are not supported.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional, Tuple

from ..errors import AnalysisError, InputError, UnsupportedBinaryError
from .base import (
    MAX_ADDRESS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    address_schema,
    current_context,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "swift-recover"
PACKAGE = "swift_recover"

#: swift_recover.core.recover.RecoverOptions.max_types default and the core's own ceiling.
DEFAULT_MAX_TYPES = 200_000
MAX_TYPES = 1_000_000
#: Members (fields, conformances, associated types) listed per type or orphan descriptor; *_total is complete.
MAX_MEMBERS = 256
#: Secondary lists of the recover tool that are capped (the types list is paged instead).
MAX_PROTOCOLS = 4096
MAX_CONFORMANCES = 4096
MAX_OTHER_FIELDS = 4096
#: swift_recover.core.report.type_dump has no built-in size cap; the adapter caps it for the envelope.
MAX_DUMP_CHARS = 200_000
#: swift_recover.core.sections._MAX_RANGES: sections past this are ignored by locate().
MAX_SECTIONS = 4096
#: Linker symbols the locate_sections tool accepts.
MAX_LOCATE_SYMBOLS = 100_000
#: Symbols the container parser feeds the core (a large program has many; names resolve external references).
MAX_IMAGE_SYMBOLS = 1 << 20
#: Largest integer a JSON number holds exactly (the envelope refuses larger ones).
MAX_JSON_INT = (1 << 53) - 1

#: swift_recover.core.sections.KEYS: the canonical reflection-section keys locate() reports ranges for.
SECTION_KEYS = ("types", "types2", "fieldmd", "protos", "proto", "assocty", "reflstr", "typeref")
#: swift_recover.core.conformances.TYPE_REFERENCE_KINDS (a conformance names its type one of these four ways).
TYPE_REFERENCE_KINDS = ("direct type descriptor", "indirect type descriptor", "ObjC class name",
                        "indirect ObjC class")
#: The context-descriptor kinds a recovered type can have (core.context: _types keeps only class/struct/enum).
TYPE_KINDS = ("class", "struct", "enum")
#: swift_recover.core.metadata.Layout.kind values.
LAYOUT_KINDS = ("struct", "enum", "class")
#: Container formats the adapter parses (ELF and thin Mach-O; PE and fat Mach-O are not supported).
CONTAINER_FORMATS = ("mach-o", "elf")

#: Exceptions a hostile container or a corrupt table can provoke; they become analysis_failed, not internal_error.
_CORE_DEFECTS = (ArithmeticError, LookupError, ValueError, RecursionError, struct.error)

# ---------------------------------------------------------------------------
# output schemas
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
NULLABLE_STR = {"type": ["string", "null"]}
NULLABLE_INT = {"type": ["integer", "null"], "minimum": 0}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
}

FILE = {
    "type": "object",
    "required": ["name", "size", "format"],
    "properties": {
        "name": {"type": "string", "description": "Base name of the analysed file."},
        "size": {"type": "integer", "minimum": 0, "description": "Size of the file in bytes."},
        "format": {"enum": list(CONTAINER_FORMATS),
                   "description": "Container format the adapter parsed the file as: mach-o or elf."},
    },
}

FIELD = {
    "type": "object",
    "required": ["name", "type", "offset", "var", "indirect"],
    "properties": {
        "name": {"type": "string", "description": "Field (stored property) or enum case name; empty when unnamed."},
        "type": {"type": "string", "description": "Rendered field or case payload type; the escaped raw mangled "
                 "name when this renderer cannot render it (Binary Ninja's Swift demangler is not available here); "
                 "empty when the record names no type."},
        "offset": dict(NULLABLE_INT, description="Byte offset of the field in the type, from the static field "
                       "offset vector; null when there is no static layout or no offset for this field."),
        "var": {"type": "boolean", "description": "True for a 'var' stored property (false for 'let')."},
        "indirect": {"type": "boolean", "description": "True for an indirect enum case."},
    },
}

TYPE_CONFORMANCE = {
    "type": "object",
    "required": ["protocol_name", "type_kind", "retroactive", "conditional", "generic_witness_table", "descriptor"],
    "properties": {
        "protocol_name": {"type": "string", "description": "Name of the protocol this type conforms to."},
        "type_kind": {"enum": list(TYPE_REFERENCE_KINDS),
                      "description": "How the conformance names its conforming type."},
        "retroactive": {"type": "boolean", "description": "True when the conformance is declared retroactively."},
        "conditional": {"type": "integer", "minimum": 0,
                        "description": "Number of conditional requirements of the conformance."},
        "generic_witness_table": {"type": "boolean",
                                  "description": "True when the witness table is a generic pattern."},
        "descriptor": dict(HEX, description="Address of the protocol conformance descriptor."),
    },
}

ASSOC = {
    "type": "object",
    "required": ["protocol", "records_total", "records"],
    "properties": {
        "protocol": {"type": "string", "description": "Rendered protocol name of the associated-type block."},
        "records_total": {"type": "integer", "minimum": 0, "description": "Total (name, type) records (complete)."},
        "records": {
            "type": "array",
            "maxItems": MAX_MEMBERS,
            "description": f"Associated-type bindings (cut at {MAX_MEMBERS}; records_total is complete).",
            "items": {
                "type": "object",
                "required": ["name", "type"],
                "properties": {
                    "name": {"type": "string", "description": "Associated type name (associatedtype)."},
                    "type": {"type": "string", "description": "Rendered substituted type (escaped raw when "
                             "unrenderable); empty when none."},
                },
            },
        },
    },
}

LAYOUT = {
    "type": ["object", "null"],
    "required": ["metadata", "size", "kind"],
    "properties": {
        "metadata": dict(HEX, description="Address of the static type metadata (the metadata address point)."),
        "size": {"type": "integer", "minimum": 0,
                 "description": "Size of a value of the type in bytes (instance size for a class)."},
        "kind": {"enum": list(LAYOUT_KINDS), "description": "Metadata kind: struct, enum or class."},
    },
}

TYPE_ROW = {
    "type": "object",
    "required": ["address", "name", "kind", "superclass", "fields_total", "fields", "conformances_total",
                 "conformances", "associated_types_total", "associated_types", "layout", "layout_reason"],
    "properties": {
        "address": dict(HEX, description="Address of the nominal type (context) descriptor."),
        "name": {"type": "string", "description": "Full qualified name, module.Type (parents outermost first)."},
        "kind": {"enum": list(TYPE_KINDS), "description": "class, struct or enum."},
        "superclass": dict(NULLABLE_STR, description="Rendered superclass type (classes); null when none."),
        "fields_total": {"type": "integer", "minimum": 0, "description": "Total fields or enum cases (complete)."},
        "fields": {"type": "array", "maxItems": MAX_MEMBERS, "items": FIELD,
                   "description": f"Fields or enum cases (cut at {MAX_MEMBERS}; fields_total is complete)."},
        "conformances_total": {"type": "integer", "minimum": 0,
                               "description": "Total protocol conformances of this type (complete)."},
        "conformances": {"type": "array", "maxItems": MAX_MEMBERS, "items": TYPE_CONFORMANCE,
                         "description": f"Protocol conformances (cut at {MAX_MEMBERS}; the total is complete)."},
        "associated_types_total": {"type": "integer", "minimum": 0,
                                   "description": "Total associated-type blocks of this type (complete)."},
        "associated_types": {"type": "array", "maxItems": MAX_MEMBERS, "items": ASSOC,
                             "description": f"Associated-type blocks (cut at {MAX_MEMBERS}; the total is complete)."},
        "layout": dict(LAYOUT, description="Static layout when one was recovered, else null (see layout_reason)."),
        "layout_reason": dict(NULLABLE_STR, description="Why there is no static layout (generic, runtime "
                              "initialization, resilient superclass, metadata not found, ...); null when there is "
                              "one."),
    },
}

PROTOCOL_ROW = {
    "type": "object",
    "required": ["address", "name", "num_requirements", "associated_types"],
    "properties": {
        "address": dict(HEX, description="Address of the protocol descriptor."),
        "name": {"type": "string", "description": "Full qualified protocol name."},
        "num_requirements": {"type": "integer", "minimum": 0,
                             "description": "Number of protocol requirements the descriptor declares."},
        "associated_types": {"type": "array", "items": {"type": "string"},
                             "description": "Associated type names the descriptor lists (at most the core's cap)."},
    },
}

CONFORMANCE_ROW = {
    "type": "object",
    "required": ["type_name", "protocol_name", "type_kind", "retroactive", "conditional", "generic_witness_table",
                 "descriptor"],
    "properties": {
        "type_name": {"type": "string", "description": "Name of the conforming type (not a type of this image)."},
        "protocol_name": {"type": "string", "description": "Name of the protocol."},
        "type_kind": {"enum": list(TYPE_REFERENCE_KINDS), "description": "How the conformance names its type."},
        "retroactive": {"type": "boolean", "description": "True when declared retroactively."},
        "conditional": {"type": "integer", "minimum": 0, "description": "Conditional requirement count."},
        "generic_witness_table": {"type": "boolean", "description": "True for a generic witness-table pattern."},
        "descriptor": dict(HEX, description="Address of the protocol conformance descriptor."),
    },
}

OTHER_FIELD_ROW = {
    "type": "object",
    "required": ["address", "name", "kind", "fields_total", "fields"],
    "properties": {
        "address": dict(HEX, description="Address of the field descriptor."),
        "name": {"type": "string", "description": "Rendered type name the descriptor is for (escaped raw when "
                 "unrenderable); empty when none."},
        "kind": {"type": "string", "description": "Field descriptor kind name (struct, class, enum, protocol, objc "
                 "class, ... or 'kind N' for an unknown value)."},
        "fields_total": {"type": "integer", "minimum": 0, "description": "Total records of the descriptor."},
        "fields": {"type": "array", "maxItems": MAX_MEMBERS, "items": FIELD,
                   "description": f"Records (cut at {MAX_MEMBERS}; fields_total is complete). offset is always "
                   "null (orphan descriptors have no static layout)."},
    },
}

COUNT_KEYS = ("types", "structs", "classes", "enums", "fields", "static_layouts", "protocols", "conformances",
              "associated_type_descriptors", "field_descriptors", "other_field_descriptors", "modules", "extensions",
              "external_type_records", "references", "warnings")
COUNTS = {
    "type": "object",
    "required": list(COUNT_KEYS),
    "additionalProperties": False,
    "properties": {key: {"type": "integer", "minimum": 0, "description": f"Count of {key.replace('_', ' ')}."}
                   for key in COUNT_KEYS},
}

RECOVER_DATA = {
    "type": "object",
    "required": ["file", "is_swift", "ptrsize", "big_endian", "legacy", "counts", "types", "protocols",
                 "conformances", "other_field_descriptors"],
    "properties": {
        "file": FILE,
        "is_swift": {"type": "boolean",
                     "description": "True when any Swift 5 reflection metadata (a type, protocol, conformance, "
                     "field descriptor or associated type) was recovered."},
        "ptrsize": {"enum": [4, 8], "description": "Pointer size of the target in bytes (4 or 8)."},
        "big_endian": {"type": "boolean", "description": "True when the target stores values big-endian."},
        "legacy": {"type": "array", "items": {"type": "string"},
                   "description": "Section names of pre-Swift-5 reflection metadata found (that format is not "
                   "supported); empty when none."},
        "counts": dict(COUNTS, description="Totals of what was recovered (before filtering and paging)."),
        "types": dict(PAGE, properties={"items": {"type": "array", "items": TYPE_ROW,
                      "description": "The recovered nominal types for this page."}},
                      description="The recovered types, filtered then paged (offset/limit)."),
        "protocols": {"type": "array", "maxItems": MAX_PROTOCOLS, "items": PROTOCOL_ROW,
                      "description": f"Recovered protocols (capped at {MAX_PROTOCOLS}; counts.protocols is "
                      "complete)."},
        "conformances": {"type": "array", "maxItems": MAX_CONFORMANCES, "items": CONFORMANCE_ROW,
                         "description": f"Conformances whose conforming type is not a type of this image (capped "
                         f"at {MAX_CONFORMANCES}); a type's own conformances are on the type."},
        "other_field_descriptors": {"type": "array", "maxItems": MAX_OTHER_FIELDS, "items": OTHER_FIELD_ROW,
                                     "description": f"Field descriptors that no recovered type points at, such as "
                                     f"ObjC classes and C types (capped at {MAX_OTHER_FIELDS})."},
    },
}

REPORT_DATA = {
    "type": "object",
    "required": ["file", "summary", "dump", "truncated"],
    "properties": {
        "file": FILE,
        "summary": {"type": "string", "description": "One-line English summary of what was recovered."},
        "dump": {"type": "string", "description": "The full type dump: every recovered declaration (struct, class, "
                 "enum, protocol) with fields, offsets, cases, conformances and associated types, as plain text or "
                 f"Markdown; cut to {MAX_DUMP_CHARS} characters when longer (then truncated is true)."},
        "truncated": {"type": "boolean", "description": "True when the dump was cut to the character limit."},
    },
}

RANGE_PAIR = {"type": "array", "minItems": 2, "maxItems": 2, "items": HEX,
              "description": "A [start, end) address range, both as 0x hex strings."}
LOCATE_DATA = {
    "type": "object",
    "required": ["format", "ranges", "legacy", "warnings"],
    "properties": {
        "format": {"type": ["string", "null"], "enum": ["mach-o", "elf", None],
                   "description": "Object format the names say (mach-o or elf); null when no Swift section matched."},
        "ranges": {
            "type": "object",
            "required": list(SECTION_KEYS),
            "additionalProperties": False,
            "properties": {key: {"type": "array", "items": RANGE_PAIR,
                                 "description": f"Address ranges classified as the {key} reflection section."}
                           for key in SECTION_KEYS},
            "description": "Classified Swift reflection sections, keyed by canonical name; each value a list of "
            "[start, end) ranges.",
        },
        "legacy": {"type": "array", "items": {"type": "string"},
                   "description": "Section names of pre-Swift-5 reflection metadata (unsupported); empty when none."},
        "warnings": {"type": "array", "items": {"type": "string"},
                     "description": "Problems found while classifying (bad ranges, truncated records, ...)."},
    },
}

# ---------------------------------------------------------------------------
# input schemas
# ---------------------------------------------------------------------------

NAME_FILTER = {"type": "string", "minLength": 1, "maxLength": 256,
               "description": "Keep only types whose full name contains this text (case-sensitive)."}
SCAN_METADATA = {"type": "boolean", "default": True,
                 "description": "Also search the data for static type metadata (field offsets, sizes); default "
                 "true, as the plugin does. false is faster but reports no static layout."}
MAX_TYPES_SCHEMA = {"type": "integer", "minimum": 1, "maximum": MAX_TYPES, "default": DEFAULT_MAX_TYPES,
                    "description": f"Most type descriptors to read (default {DEFAULT_MAX_TYPES})."}

RECOVER_INPUT = object_schema(
    {
        "path": dict(PATH_SCHEMA),
        "scan_metadata": dict(SCAN_METADATA),
        "max_types": dict(MAX_TYPES_SCHEMA),
        "kind": {"enum": list(TYPE_KINDS),
                 "description": "Keep only types of this kind (class, struct or enum)."},
        "name_contains": dict(NAME_FILTER),
        "offset": offset_schema("Index of the first type to return (after filtering)."),
        "limit": limit_schema(50, 1000, "Most types to return (default 50)."),
    },
    ["path"],
)

REPORT_INPUT = object_schema(
    {
        "path": dict(PATH_SCHEMA),
        "format": {"enum": ["text", "markdown"], "default": "text",
                   "description": "Dump format: text (plain declarations, the default) or markdown."},
    },
    ["path"],
)

LOCATE_INPUT = object_schema(
    {
        "sections": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_SECTIONS,
            "description": "The sections of the binary as (name, start, end) triples, from list_sections / "
            "list_segments: name is the section name (a Mach-O segment prefix such as __TEXT, is tolerated), start "
            "its virtual address and end the address just past it.",
            "items": object_schema(
                {
                    "name": {"type": "string", "minLength": 1, "maxLength": 512,
                             "description": "Section name (e.g. __swift5_types, swift5_fieldmd)."},
                    "start": address_schema("Section start (virtual) address."),
                    "end": address_schema("Section end address (exclusive)."),
                },
                ["name", "start", "end"],
            ),
        },
        "symbols": {
            "type": "array",
            "maxItems": MAX_LOCATE_SYMBOLS,
            "description": "Optional linker symbols as (name, address) pairs, from get_symbols: only the "
            "__start_swift5_*/__stop_swift5_* pair is used, as a fallback when an ELF has no section headers.",
            "items": object_schema(
                {
                    "name": {"type": "string", "minLength": 1, "maxLength": 1024,
                             "description": "Symbol name."},
                    "address": address_schema("Symbol address."),
                },
                ["name", "address"],
            ),
        },
    },
    ["sections"],
)

# ---------------------------------------------------------------------------
# value helpers
# ---------------------------------------------------------------------------


def _hex(value: int) -> str:
    """The output form of an address the core computed from the container.

    Relative pointers and image bases are added with Python's unbounded
    integers, so a corrupt or hostile container can push an address past
    64 bits; it is wrapped modulo 2**64 (as the machine's pointer arithmetic
    would) and the call says so once.
    """
    if isinstance(value, int) and not isinstance(value, bool) and not 0 <= value <= MAX_ADDRESS:
        ctx = current_context()
        if ctx is not None:
            ctx.warn("some addresses computed from the container or the Swift metadata lie outside 0 .. 2**64-1 "
                     "(corrupt or hostile data); they are shown modulo 2**64")
        value &= MAX_ADDRESS
    return hex_address(value)


def _num(value: Any) -> Optional[int]:
    """A size or offset read from the binary; ``None`` outside ``0 .. 2**53-1`` (the envelope refuses larger)."""
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_JSON_INT else None


# ---------------------------------------------------------------------------
# container parsing (Mach-O / ELF -> regions, section triples, symbols)
# ---------------------------------------------------------------------------


class _BadContainer(Exception):
    """The file is in a format the adapter handles but its headers cannot be read."""


class _Container:
    """What the adapter parsed from the file: everything the core needs, as plain values."""

    __slots__ = ("fmt", "ptrsize", "big_endian", "regions", "sections", "names", "symbols")

    def __init__(self, fmt: str, ptrsize: int, big_endian: bool,
                 regions: List[Tuple[int, bytes, bool, bool]], sections: List[Tuple[str, int, int]],
                 names: Dict[int, str], symbols: List[Tuple[str, int]]) -> None:
        self.fmt = fmt
        self.ptrsize = ptrsize
        self.big_endian = big_endian
        self.regions = regions  # (vaddr, data, writable, executable)
        self.sections = sections  # (name, start, end)
        self.names = names  # address -> symbol name
        self.symbols = symbols  # (name, address)


def _u(data: bytes, off: int, size: int, order: str) -> int:
    if off < 0 or off + size > len(data):
        raise _BadContainer("a header field lies outside the file")
    return int.from_bytes(data[off:off + size], order)


def _cstr(data: bytes, start: int, limit: int) -> str:
    end = data.find(b"\x00", start, min(len(data), start + limit + 1))
    if end < 0:
        end = min(len(data), start + limit)
    return data[start:end].decode("utf-8", "replace")


def _parse_elf(data: bytes) -> _Container:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise _BadContainer("not an ELF file")
    ei_class = data[4]
    ei_data = data[5]
    is64 = ei_class == 2
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise _BadContainer("unknown ELF class or endianness")
    order = "little" if ei_data == 1 else "big"
    ptrsize = 8 if is64 else 4
    big_endian = ei_data == 2
    if is64:
        e_phoff, e_shoff = _u(data, 0x20, 8, order), _u(data, 0x28, 8, order)
        e_phentsize, e_phnum = _u(data, 0x36, 2, order), _u(data, 0x38, 2, order)
        e_shentsize, e_shnum = _u(data, 0x3A, 2, order), _u(data, 0x3C, 2, order)
        e_shstrndx = _u(data, 0x3E, 2, order)
    else:
        e_phoff, e_shoff = _u(data, 0x1C, 4, order), _u(data, 0x20, 4, order)
        e_phentsize, e_phnum = _u(data, 0x2A, 2, order), _u(data, 0x2C, 2, order)
        e_shentsize, e_shnum = _u(data, 0x2E, 2, order), _u(data, 0x30, 2, order)
        e_shstrndx = _u(data, 0x32, 2, order)
    regions: List[Tuple[int, bytes, bool, bool]] = []
    for index in range(e_phnum):
        ph = e_phoff + index * e_phentsize
        if is64:
            p_type, p_flags = _u(data, ph, 4, order), _u(data, ph + 4, 4, order)
            p_offset, p_vaddr = _u(data, ph + 8, 8, order), _u(data, ph + 16, 8, order)
            p_filesz = _u(data, ph + 32, 8, order)
        else:
            p_type = _u(data, ph, 4, order)
            p_offset, p_vaddr = _u(data, ph + 4, 4, order), _u(data, ph + 8, 4, order)
            p_filesz, p_flags = _u(data, ph + 16, 4, order), _u(data, ph + 24, 4, order)
        if p_type != 1 or p_filesz == 0:  # PT_LOAD only
            continue
        segment = bytes(data[p_offset:p_offset + min(p_filesz, max(0, len(data) - p_offset))])
        if segment:
            regions.append((p_vaddr, segment, bool(p_flags & 0x2), bool(p_flags & 0x1)))
    shentsize = e_shentsize or (64 if is64 else 40)

    def section_header(i: int) -> Tuple[int, int, int, int, int, int, int]:
        base = e_shoff + i * shentsize
        if is64:
            return (_u(data, base, 4, order), _u(data, base + 4, 4, order), _u(data, base + 16, 8, order),
                    _u(data, base + 24, 8, order), _u(data, base + 32, 8, order), _u(data, base + 40, 4, order),
                    _u(data, base + 56, 8, order))
        return (_u(data, base, 4, order), _u(data, base + 4, 4, order), _u(data, base + 12, 4, order),
                _u(data, base + 16, 4, order), _u(data, base + 20, 4, order), _u(data, base + 24, 4, order),
                _u(data, base + 36, 4, order))

    sections: List[Tuple[str, int, int]] = []
    names: Dict[int, str] = {}
    symbols: List[Tuple[str, int]] = []
    if e_shnum and e_shoff and e_shstrndx < e_shnum:
        _name0, _type0, _addr0, shstr_off, shstr_size, _link0, _ent0 = section_header(e_shstrndx)
        headers = [section_header(i) for i in range(min(e_shnum, MAX_SECTIONS))]
        for sh_name, _sh_type, sh_addr, sh_offset, sh_size, _sh_link, _sh_ent in headers:
            if sh_addr == 0 or sh_size == 0:
                continue
            name = _cstr(data, shstr_off + sh_name, 512) if shstr_off + sh_name < len(data) else ""
            if name:
                sections.append((name, sh_addr, sh_addr + sh_size))
        for sh_name, sh_type, _sh_addr, sh_offset, sh_size, sh_link, sh_ent in headers:
            if sh_type not in (2, 11) or sh_link >= e_shnum:  # SHT_SYMTAB / SHT_DYNSYM
                continue
            _n, _t, _a, str_off, str_size, _l, _e = section_header(sh_link)
            entry = sh_ent or (24 if is64 else 16)
            if entry <= 0:
                continue
            for pos in range(0, min(sh_size, len(data)), entry):
                if len(symbols) >= MAX_IMAGE_SYMBOLS:
                    break
                sym = sh_offset + pos
                if sym + entry > len(data):
                    break
                st_name = _u(data, sym, 4, order)
                st_value = _u(data, sym + 8, 8, order) if is64 else _u(data, sym + 4, 4, order)
                if st_name == 0:
                    continue
                name = _cstr(data, str_off + st_name, 1024) if str_off + st_name < len(data) else ""
                if name:
                    names.setdefault(st_value, name)
                    symbols.append((name, st_value))
    return _Container("elf", ptrsize, big_endian, regions, sections[:MAX_SECTIONS], names, symbols)


_MACHO_MAGIC = {
    b"\xcf\xfa\xed\xfe": (True, "little"), b"\xfe\xed\xfa\xcf": (True, "big"),
    b"\xce\xfa\xed\xfe": (False, "little"), b"\xfe\xed\xfa\xce": (False, "big"),
}


def _parse_macho(data: bytes) -> _Container:
    if len(data) < 28:
        raise _BadContainer("not a Mach-O file")
    header = _MACHO_MAGIC.get(bytes(data[:4]))
    if header is None:
        raise _BadContainer("not a thin Mach-O file")
    is64, order = header
    ptrsize = 8 if is64 else 4
    big_endian = order == "big"
    ncmds = _u(data, 16, 4, order)
    pos = 32 if is64 else 28
    regions: List[Tuple[int, bytes, bool, bool]] = []
    sections: List[Tuple[str, int, int]] = []
    names: Dict[int, str] = {}
    symbols: List[Tuple[str, int]] = []
    for _ in range(min(ncmds, 1 << 20)):
        if pos + 8 > len(data):
            break
        cmd, cmdsize = _u(data, pos, 4, order), _u(data, pos + 4, 4, order)
        if cmdsize < 8 or pos + cmdsize > len(data):
            break
        if cmd == 0x19 and is64:  # LC_SEGMENT_64
            vmaddr, fileoff = _u(data, pos + 24, 8, order), _u(data, pos + 40, 8, order)
            filesize, initprot = _u(data, pos + 48, 8, order), _u(data, pos + 60, 4, order)
            nsects = _u(data, pos + 64, 4, order)
            segment = bytes(data[fileoff:fileoff + min(filesize, max(0, len(data) - fileoff))])
            if segment:
                regions.append((vmaddr, segment, bool(initprot & 0x2), bool(initprot & 0x4)))
            for s in range(min(nsects, MAX_SECTIONS)):
                sec = pos + 72 + s * 80
                if sec + 80 > len(data):
                    break
                sectname = _cstr(data, sec, 16)
                addr, size = _u(data, sec + 32, 8, order), _u(data, sec + 40, 8, order)
                if sectname:
                    sections.append((sectname, addr, addr + size))
        elif cmd == 0x1 and not is64:  # LC_SEGMENT
            vmaddr, fileoff = _u(data, pos + 24, 4, order), _u(data, pos + 32, 4, order)
            filesize, initprot = _u(data, pos + 36, 4, order), _u(data, pos + 44, 4, order)
            nsects = _u(data, pos + 48, 4, order)
            segment = bytes(data[fileoff:fileoff + min(filesize, max(0, len(data) - fileoff))])
            if segment:
                regions.append((vmaddr, segment, bool(initprot & 0x2), bool(initprot & 0x4)))
            for s in range(min(nsects, MAX_SECTIONS)):
                sec = pos + 56 + s * 68
                if sec + 68 > len(data):
                    break
                sectname = _cstr(data, sec, 16)
                addr, size = _u(data, sec + 32, 4, order), _u(data, sec + 36, 4, order)
                if sectname:
                    sections.append((sectname, addr, addr + size))
        elif cmd == 0x2:  # LC_SYMTAB
            symoff, nsyms = _u(data, pos + 8, 4, order), _u(data, pos + 12, 4, order)
            stroff, strsize = _u(data, pos + 16, 4, order), _u(data, pos + 20, 4, order)
            entry = 16 if is64 else 12
            for i in range(min(nsyms, MAX_IMAGE_SYMBOLS)):
                sym = symoff + i * entry
                if sym + entry > len(data):
                    break
                st_strx = _u(data, sym, 4, order)
                n_value = _u(data, sym + 8, 8, order) if is64 else _u(data, sym + 8, 4, order)
                if st_strx == 0 or st_strx >= strsize:
                    continue
                name = _cstr(data, stroff + st_strx, 1024) if stroff + st_strx < len(data) else ""
                if name:
                    names.setdefault(n_value, name)
                    symbols.append((name, n_value))
        pos += cmdsize
    return _Container("mach-o", ptrsize, big_endian, regions, sections[:MAX_SECTIONS], names, symbols)


def _parse_container(ctx: CallContext) -> _Container:
    """Parse the Mach-O or ELF container of ``ctx.binary`` (``UnsupportedBinaryError`` for anything else)."""
    binary = ctx.binary
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there is no Swift metadata to recover")
    fmt = binary.format
    try:
        if fmt == "elf":
            container = _parse_elf(binary.data)
        elif fmt == "macho":
            container = _parse_macho(binary.data)
        elif fmt == "macho_fat":
            raise UnsupportedBinaryError(f"{binary.name} is a fat (universal) Mach-O file; extract a single-"
                                         "architecture slice and analyse that")
        else:
            raise UnsupportedBinaryError(f"{binary.name} is {binary.format!r}, not a Mach-O or ELF binary; "
                                         "swift-recover reads Swift reflection metadata from Mach-O and ELF only "
                                         "(PE is not supported)")
    except _BadContainer as exc:
        raise AnalysisError(f"{binary.name} is a {fmt} file but its headers cannot be parsed: {exc}") from None
    except _CORE_DEFECTS as exc:
        raise AnalysisError(f"{binary.name} is a {fmt} file but its headers cannot be parsed "
                            f"({type(exc).__name__}: {str(exc)[:200]})") from None
    if not container.regions:
        raise AnalysisError(f"{binary.name} has no loadable {fmt} segments to map")
    return container


# ---------------------------------------------------------------------------
# core access and the shared analysis
# ---------------------------------------------------------------------------


class _Core:
    """The core modules a call uses, imported lazily through the contract (never at module import time)."""

    def __init__(self, ctx: CallContext) -> None:
        self.image = ctx.import_core(PLUGIN_ID, PACKAGE, "image")
        self.sections = ctx.import_core(PLUGIN_ID, PACKAGE, "sections")
        self.recover = ctx.import_core(PLUGIN_ID, PACKAGE, "recover")
        self.report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
        self.errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
        self.metadata = ctx.import_core(PLUGIN_ID, PACKAGE, "metadata")


def _analyze(ctx: CallContext, core: _Core, *, scan_metadata: bool = True,
             max_types: int = DEFAULT_MAX_TYPES) -> Tuple[_Container, Any]:
    """Parse the container, build the MemoryImage and SwiftSections, and run ``core.recover.analyze``."""
    container = _parse_container(ctx)
    regions = [core.image.Region(start, data, "", writable, executable, not executable)
               for start, data, writable, executable in container.regions]
    image = core.image.MemoryImage(regions, ptrsize=container.ptrsize, big_endian=container.big_endian,
                                   names=container.names)
    swift_sections = core.sections.locate(container.sections, container.symbols)
    objc_interop = container.fmt == "mach-o"
    options = core.recover.RecoverOptions(scan_metadata=scan_metadata, max_types=max_types)
    try:
        analysis = core.recover.analyze(image, swift_sections, objc_interop=objc_interop, options=options,
                                        should_cancel=ctx.should_stop)
    except core.errors.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except core.errors.ParseError as exc:  # documented not to escape analyze; translated if it ever does
        raise AnalysisError(f"the Swift metadata of {ctx.binary.name} could not be decoded: {exc}") from None
    except _CORE_DEFECTS as exc:
        raise AnalysisError(f"the Swift metadata of {ctx.binary.name} could not be decoded "
                            f"({type(exc).__name__}: {str(exc)[:200]}); its container or tables are probably "
                            "corrupt") from None
    for text in analysis.warnings:
        ctx.warn(str(text)[:1000])
    hidden = analysis.warning_count - len(analysis.warnings)
    if hidden > 0:
        ctx.warn(f"{hidden} more analysis warning(s) were omitted")
    if len(analysis.types) >= max_types:
        ctx.mark_truncated(f"type recovery stopped at max_types={max_types}; more type descriptors may exist")
    return container, analysis


# ---------------------------------------------------------------------------
# output builders
# ---------------------------------------------------------------------------


def _field_row(info: Any, offset: Optional[int]) -> Dict[str, Any]:
    return {
        "name": info.record.name,
        "type": info.type.show(),
        "offset": offset,
        "var": bool(info.record.var),
        "indirect": bool(info.record.indirect),
    }


def _type_conformance(info: Any) -> Dict[str, Any]:
    conformance = info.conformance
    return {
        "protocol_name": info.protocol_name,
        "type_kind": TYPE_REFERENCE_KINDS[conformance.type_kind],
        "retroactive": bool(conformance.retroactive),
        "conditional": int(conformance.conditional),
        "generic_witness_table": bool(conformance.generic_witness_table),
        "descriptor": _hex(conformance.address),
    }


def _assoc_row(info: Any) -> Dict[str, Any]:
    return {
        "protocol": info.protocol.show(),
        "records_total": len(info.records),
        "records": [{"name": name, "type": text.show()} for name, text in info.records[:MAX_MEMBERS]],
    }


def _type_row(item: Any, core: _Core, ctx: CallContext) -> Dict[str, Any]:
    layout = item.layout
    is_layout = isinstance(layout, core.metadata.Layout)
    offsets = layout.offsets if is_layout else ()
    if len(item.fields) > MAX_MEMBERS or len(item.conformances) > MAX_MEMBERS or len(item.assoc) > MAX_MEMBERS:
        ctx.mark_truncated(f"per-type field, conformance and associated-type lists are cut to {MAX_MEMBERS} entries "
                           "(the *_total counts are complete)")
    fields = [_field_row(info, _num(offsets[index]) if index < len(offsets) else None)
              for index, info in enumerate(item.fields[:MAX_MEMBERS])]
    return {
        "address": _hex(item.address),
        "name": item.full_name,
        "kind": item.kind,
        "superclass": item.superclass.show() if item.superclass.name is not None else None,
        "fields_total": len(item.fields),
        "fields": fields,
        "conformances_total": len(item.conformances),
        "conformances": [_type_conformance(info) for info in item.conformances[:MAX_MEMBERS]],
        "associated_types_total": len(item.assoc),
        "associated_types": [_assoc_row(info) for info in item.assoc[:MAX_MEMBERS]],
        "layout": ({"metadata": _hex(layout.metadata), "size": int(layout.size), "kind": layout.kind}
                   if is_layout else None),
        "layout_reason": layout if isinstance(layout, str) else None,
    }


def _protocol_row(protocol: Any) -> Dict[str, Any]:
    descriptor = protocol.descriptor
    return {
        "address": _hex(protocol.address),
        "name": protocol.full_name,
        "num_requirements": int(descriptor.num_requirements),
        "associated_types": list(descriptor.associated_type_names),
    }


def _conformance_row(info: Any) -> Dict[str, Any]:
    conformance = info.conformance
    return {
        "type_name": info.type_name,
        "protocol_name": info.protocol_name,
        "type_kind": TYPE_REFERENCE_KINDS[conformance.type_kind],
        "retroactive": bool(conformance.retroactive),
        "conditional": int(conformance.conditional),
        "generic_witness_table": bool(conformance.generic_witness_table),
        "descriptor": _hex(conformance.address),
    }


def _other_field_row(other: Any) -> Dict[str, Any]:
    return {
        "address": _hex(other.descriptor.address),
        "name": other.name.show(),
        "kind": other.descriptor.kind_name,
        "fields_total": len(other.fields),
        "fields": [_field_row(info, None) for info in other.fields[:MAX_MEMBERS]],
    }


def _counts(analysis: Any) -> Dict[str, int]:
    stats = analysis.stats
    return {key: int(stats.get(key, 0)) for key in COUNT_KEYS}


def _summary(analysis: Any, name: str) -> str:
    if analysis.empty:
        if analysis.legacy:
            return (f"{name} has Swift reflection metadata of a version before 5 "
                    f"({', '.join(analysis.legacy[:4])}); that format is not supported.")
        return f"No Swift 5 reflection metadata found in {name}."
    stats = analysis.stats
    return (f"{stats.get('types', 0)} Swift types, {stats.get('protocols', 0)} protocols and "
            f"{stats.get('conformances', 0)} conformances recovered from {name}.")


def _file(container: _Container, ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    return {"name": binary.name, "size": binary.size, "format": container.fmt}


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------


def _recover(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    container, analysis = _analyze(ctx, core, scan_metadata=args["scan_metadata"], max_types=args["max_types"])
    if analysis.empty:
        ctx.warn(f"no Swift 5 reflection metadata was recovered from {ctx.binary.name}: it is not a Swift binary, "
                 "or its reflection metadata was stripped")
    kind = args.get("kind")
    needle = args.get("name_contains")
    selected = [item for item in analysis.types
                if (kind is None or item.kind == kind) and (needle is None or needle in item.full_name)]
    page = ctx.page(selected, args["offset"], args["limit"])
    page["items"] = [_type_row(item, core, ctx) for item in page["items"]]
    protocols = [_protocol_row(item) for item in analysis.protocols[:MAX_PROTOCOLS]]
    if len(analysis.protocols) > MAX_PROTOCOLS:
        ctx.mark_truncated(f"only the first {MAX_PROTOCOLS} protocols are listed (counts.protocols is complete)")
    others = [info for info in analysis.conformances if info.type_descriptor is None]
    conformances = [_conformance_row(info) for info in others[:MAX_CONFORMANCES]]
    if len(others) > MAX_CONFORMANCES:
        ctx.mark_truncated(f"only the first {MAX_CONFORMANCES} conformances of other types are listed")
    orphans = [_other_field_row(other) for other in analysis.orphan_field_descriptors[:MAX_OTHER_FIELDS]]
    if len(analysis.orphan_field_descriptors) > MAX_OTHER_FIELDS:
        ctx.mark_truncated(f"only the first {MAX_OTHER_FIELDS} other field descriptors are listed")
    return {
        "file": _file(container, ctx),
        "is_swift": not analysis.empty,
        "ptrsize": container.ptrsize,
        "big_endian": container.big_endian,
        "legacy": list(analysis.legacy),
        "counts": _counts(analysis),
        "types": page,
        "protocols": protocols,
        "conformances": conformances,
        "other_field_descriptors": orphans,
    }


def _report(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    container, analysis = _analyze(ctx, core)
    tick = core.errors.cancel_poll(ctx.should_stop)
    try:
        if args["format"] == "markdown":
            text = core.report.markdown_report(analysis, "Swift metadata", ctx.binary.name, tick=tick)
        else:
            text = core.report.type_dump(analysis, tick=tick)
    except core.errors.AnalysisCancelled:
        ctx.check()
        raise
    except _CORE_DEFECTS as exc:
        raise AnalysisError(f"the Swift type dump of {ctx.binary.name} could not be built "
                            f"({type(exc).__name__}: {str(exc)[:200]})") from None
    truncated = len(text) > MAX_DUMP_CHARS
    if truncated:
        text = text[:MAX_DUMP_CHARS]
        ctx.mark_truncated(f"the type dump was cut to {MAX_DUMP_CHARS} characters; it is complete only up to there")
    if analysis.empty:
        ctx.warn(f"no Swift 5 reflection metadata was recovered from {ctx.binary.name}")
    return {
        "file": _file(container, ctx),
        "summary": _summary(analysis, ctx.binary.name),
        "dump": text,
        "truncated": truncated,
    }


def _locate_sections(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    sections_core = ctx.import_core(PLUGIN_ID, PACKAGE, "sections")
    triples = []
    for index, item in enumerate(args["sections"]):
        start = parse_address(item["start"], f"sections[{index}].start")
        end = parse_address(item["end"], f"sections[{index}].end")
        triples.append((item["name"], start, end))
    symbols = [(item["name"], parse_address(item["address"], f"symbols[{index}].address"))
               for index, item in enumerate(args.get("symbols", []))]
    swift_sections = sections_core.locate(triples, symbols)
    ranges = {key: [[_hex(start), _hex(end)] for start, end in swift_sections.ranges.get(key, ())]
              for key in SECTION_KEYS}
    for text in swift_sections.warnings:
        ctx.warn(str(text)[:1000])
    return {
        "format": swift_sections.fmt,
        "ranges": ranges,
        "legacy": list(swift_sections.legacy),
        "warnings": list(swift_sections.warnings),
    }


TOOLS = [
    define_tool(
        name="swift-recover.recover",
        title="Recover Swift 5 reflection metadata",
        description=(
            "Parse the Swift 5 reflection metadata of a Mach-O or ELF binary and return the recovered types with "
            "their fields (and offsets), enum cases, superclass, protocol conformances, associated types and "
            "static layout (metadata address and size); plus the protocols, the conformances of types that are "
            "not in this image, and the field descriptors no recovered type points at. is_swift is false (with a "
            "warning) when no reflection metadata is found. Types are filtered and paged; secondary lists are "
            "capped and the counts are complete. Names this renderer cannot render appear as escaped raw mangled "
            "names (Binary Ninja's Swift demangler is not available here). PE and Swift before 5 are not supported."
        ),
        requirement=RAW_BYTES,
        input_schema=RECOVER_INPUT,
        impl=_recover,
        data_schema=RECOVER_DATA,
    ),
    define_tool(
        name="swift-recover.report",
        title="Dump recovered Swift declarations",
        description=(
            "Recover the Swift 5 reflection metadata of a Mach-O or ELF binary and render every declaration as a "
            "type dump: struct, class and enum declarations with fields, offsets, cases, conformances and "
            "associated types, then protocols, the conformances of other types and the orphan field descriptors. "
            "Returns the dump as plain text (default) or Markdown with a one-line summary; the dump is cut to a "
            "character limit when longer (truncated is then true)."
        ),
        requirement=RAW_BYTES,
        input_schema=REPORT_INPUT,
        impl=_report,
        data_schema=REPORT_DATA,
    ),
    define_tool(
        name="swift-recover.locate_sections",
        title="Classify Swift reflection sections",
        description=(
            "Classify a list of section names (and optional linker symbols) as the Swift 5 reflection sections of "
            "a Mach-O (__swift5_*) or ELF (swift5_*) binary, and report the object format and the address range of "
            "each kind (types, field metadata, protocols, conformances, associated types, reflection strings, type "
            "references). Mach-O segment prefixes are tolerated; the __start_swift5_*/__stop_swift5_* symbols are a "
            "fallback for an ELF without section headers. No file is read."
        ),
        requirement=NONE,
        input_schema=LOCATE_INPUT,
        impl=_locate_sections,
        data_schema=LOCATE_DATA,
    ),
]
