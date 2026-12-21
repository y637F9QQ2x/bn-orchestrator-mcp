"""Adapter for the qt-meta plugin (Qt Metadata Recovery): two raw_bytes tools.

The plugin recovers Qt meta objects (classes, signals, slots, invokable
methods, constructors, properties, enums, flags and class infos) from the
metadata ``moc`` generates, with no RTTI and no symbols.  Its recovery core
(``qt_meta.core.recover``) does not parse a container: it works on a
pre-mapped ``core.memory.MemoryImage`` (address ranges with their bytes and
permissions), which the plugin's Binary Ninja glue builds from the open view.

So both tools here are ``raw_bytes``: the adapter reads the file through the
secure loader and maps its container (ELF, PE or Mach-O) into regions itself,
the way com-guid-resolver maps a PE for its own scan, then calls the core on
that image.  Recovery is RTTI-free (``options.scan=True``) and uses no
symbols, so the method typing from HLIL, the signal naming from
``QMetaObject::activate``, the connect/emit annotation and every view mutation
of the live plugin are left out: the export's ``functions`` and
``connections`` are always empty here.

The adapter maps the bytes a loader would map (file-backed segment bytes at
their virtual addresses); it does not apply dynamic relocations, so a
position-independent binary whose meta-object pointers the dynamic linker
fills in at load time is recovered less completely than inside Binary Ninja.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional, Tuple

from ..errors import AnalysisError, InputError, UnsupportedBinaryError
from .base import (
    MAX_ADDRESS,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    address_schema,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "qt-meta"
PACKAGE = "qt_meta"

#: Largest integer a JSON number holds exactly (the envelope refuses larger ones); 64-bit enum
#: values above it are emitted as 0x hex strings instead.
MAX_JSON_INT = (1 << 53) - 1
#: qt_meta.core.recover.AnalysisOptions default; the tool accepts a smaller cap.
DEFAULT_MAX_CLASSES = 50_000
MAX_MAX_CLASSES = 1 << 20
#: Segments, sections or load commands the container mappers read at most (headers are u16/u32 counts).
MAX_SEGMENTS = 4096
#: qt_meta.core.moc.MAX_COUNT: methods, properties, enumerators, class infos and enum keys per class.
MAX_COUNT = 1 << 16
#: qt_meta.core.moc.MAX_ARGC: parameters per method.
MAX_ARGC = 128
#: qt_meta.core.metaobject.MAX_RELATED: related meta objects per class.
MAX_RELATED = 256
#: qt_meta.core.strings.MAX_STRINGS: strings per string table.
MAX_STRINGS = 1 << 18
#: Flag-name lists per member are short (the core's flag tables); a generous cap.
MAX_FLAGS = 32
#: External base-class names and recovery warnings a response carries.
MAX_EXTERNAL_BASES = 4096
MAX_WARNINGS_DATA = 1000
#: Most classes one page returns (so one page of classes and their string tables stays bounded).
MAX_PAGE_CLASSES = 500

#: Container formats the secure loader reports (bn_orchestrator.loader): binary.format is always one.
FORMAT_VALUES = ["pe", "mz", "elf", "macho", "macho_fat", "raw", "empty"]
#: QtClass.kind (qt_meta.core.model.QtClass.kind): the complete set.
CLASS_KINDS = ["object", "gadget", "namespace"]
#: ClassRef.kind (qt_meta.core.model): the complete set.
REF_KINDS = ["none", "internal", "external", "unknown", "runtime"]
#: Layout.value (qt_meta.core.metaobject.Layout): the complete set.
LAYOUT_VALUES = ["qt5", "qt6", "qt6-indirect"]
#: Method.kind (qt_meta.core.constants.METHOD_KINDS values): the complete set.
METHOD_KINDS = ["method", "signal", "slot", "constructor"]
#: Method.access (qt_meta.core.constants.METHOD_ACCESS): the complete set (access3 is the unused 4th value).
METHOD_ACCESS = ["private", "protected", "public", "access3"]
#: StringTable.kind (qt_meta.core.strings): the complete set.
STRING_KINDS = ["qt5", "qt6"]
#: arch values the getter decoder understands (qt_meta.core.getters / bn_adapter.arch_name).
ARCH_VALUES = ["x86_64", "x86", "aarch64"]

# ---------------------------------------------------------------------------
# data schemas
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
INT_OR_NULL = {"type": ["integer", "null"], "minimum": 0}
STR_OR_NULL = {"type": ["string", "null"]}
FLAGS = {"type": "array", "maxItems": MAX_FLAGS, "items": {"type": "string"},
         "description": "The flag names set on the member (the moc flag-bit names, for example Cloned or Const)."}

FILE = {
    "type": "object",
    "required": ["name", "size", "format"],
    "properties": {
        "name": {"type": "string", "description": "Base name of the analysed file."},
        "size": {"type": "integer", "minimum": 0, "description": "Size of the file in bytes."},
        "format": {"enum": FORMAT_VALUES,
                   "description": "Container format the loader detected (pe, elf, macho, macho_fat, mz, or raw "
                   "when it is none of these; a raw file is mapped whole at address 0, so addresses are file "
                   "offsets)."},
    },
    "description": "The analysed file.",
}

REF = {
    "type": "object",
    "required": ["name", "kind", "address", "via"],
    "properties": {
        "name": {"type": "string", "description": "The class name the link resolves to (empty when unresolved)."},
        "kind": {"enum": REF_KINDS,
                 "description": "none (no superclass), internal (a meta object in this binary), external (a meta "
                 "object in another module, named by an import or extern symbol), unknown (a pointer the analysis "
                 "could not attribute) or runtime (a link written at run time)."},
        "address": dict(HEX_OR_NULL, description="Address of the linked meta object (hex string); null when there "
                        "is none or it is unknown."),
        "via": {"type": "string", "description": "How the link was found (for example 'superclass link', 'getter', "
                "'import slot'); empty when not applicable."},
    },
}

TYPE = {
    "type": "object",
    "required": ["name", "builtin"],
    "properties": {
        "name": {"type": "string", "description": "The type as moc records it (a C++ type name or a QMetaType name)."},
        "builtin": {"type": "boolean", "description": "True for a built-in QMetaType id, false for a named type."},
    },
}

PARAMETER = {
    "type": "object",
    "required": ["type", "name"],
    "properties": {
        "type": {"type": "string", "description": "The parameter's type name."},
        "name": {"type": "string", "description": "The parameter's name (empty when moc recorded none)."},
    },
}

METHOD = {
    "type": "object",
    "required": ["index", "kind", "access", "name", "signature", "declaration", "return", "parameters", "tag",
                 "flags", "revision", "function"],
    "properties": {
        "index": {"type": "integer", "minimum": 0, "description": "Index of the method in the class's method table."},
        "kind": {"enum": METHOD_KINDS,
                 "description": "signal, slot or method (an invokable) in the methods list; constructor in the "
                 "constructors list."},
        "access": {"enum": METHOD_ACCESS,
                   "description": "Access of the method (access3 is moc's unused fourth access value)."},
        "name": {"type": "string", "description": "The method name."},
        "signature": {"type": "string", "description": "The normalized signature Qt connects by: name(type1,type2)."},
        "declaration": {"type": "string", "description": "A C++ declaration of the method."},
        "return": dict(STR_OR_NULL, description="The return type name; null for a constructor."),
        "parameters": {"type": "array", "maxItems": MAX_ARGC, "items": PARAMETER,
                       "description": "The parameters, in order."},
        "tag": {"type": "string", "description": "The moc tag string (usually empty)."},
        "flags": dict(FLAGS),
        "revision": {"type": "integer", "minimum": 0,
                     "description": "The Q_REVISION of the method (0 when none)."},
        "function": dict(INT_OR_NULL, description="Always null here: the function that implements the method is "
                         "derived from qt_static_metacall HLIL, which needs a live Binary Ninja session."),
    },
}

PROPERTY = {
    "type": "object",
    "required": ["index", "name", "type", "flags", "notify", "revision"],
    "properties": {
        "index": {"type": "integer", "minimum": 0, "description": "Index of the property in the property table."},
        "name": {"type": "string", "description": "The property name."},
        "type": dict(TYPE, description="The property's type."),
        "flags": dict(FLAGS),
        "notify": dict(STR_OR_NULL, description="The signature (or name) of the NOTIFY signal; null when none."),
        "revision": {"type": "integer", "minimum": 0, "description": "The Q_REVISION of the property (0 when none)."},
    },
}

ENUM_KEY = {
    "type": "object",
    "required": ["name", "value"],
    "properties": {
        "name": {"type": "string", "description": "The enumerator key name."},
        "value": {"type": ["integer", "string"],
                  "description": "The key value as C++ sees it (plain 32-bit enum values are signed); an integer "
                  "when it fits a JSON number exactly, otherwise a 0x hex string for a 64-bit enum value."},
    },
}

ENUM = {
    "type": "object",
    "required": ["name", "enum_name", "flags", "keys"],
    "properties": {
        "name": {"type": "string", "description": "The enum (or flag) type name."},
        "enum_name": {"type": "string", "description": "The underlying enum name of a flag type (else the same)."},
        "flags": {"type": "array", "maxItems": MAX_FLAGS, "items": {"type": "string"},
                  "description": "The enum flag names (Flag, Scoped, 64Bit)."},
        "keys": {"type": "array", "maxItems": MAX_COUNT, "items": ENUM_KEY, "description": "The enumerator keys."},
    },
}

CLASS_INFO = {
    "type": "object",
    "required": ["name", "value", "name_index", "value_index", "clipped"],
    "properties": {
        "name": {"type": "string", "description": "The Q_CLASSINFO key."},
        "value": {"type": "string", "description": "The Q_CLASSINFO value."},
        "name_index": dict(INT_OR_NULL, description="Index of the key string in the class's string table."),
        "value_index": dict(INT_OR_NULL, description="Index of the value string in the class's string table."),
        "clipped": {"type": "boolean", "description": "True when a long name or value was clipped in this entry "
                    "(its full text is still in the string table)."},
    },
}

TABLES = {
    "type": "object",
    "required": ["stringdata", "string_table", "strings", "data", "data_ints", "static_metacall", "meta_types"],
    "properties": {
        "stringdata": dict(HEX, description="Address of the class's string table (qt_meta_stringdata_Class)."),
        "string_table": {"type": "integer", "minimum": 0,
                         "description": "Index of the class's string table in the string_tables array returned with "
                         "this page of classes."},
        "strings": {"type": "integer", "minimum": 0, "description": "Number of strings in the class's string table."},
        "data": dict(HEX, description="Address of the class's data array (qt_meta_data_Class)."),
        "data_ints": {"type": "integer", "minimum": 0, "description": "Length of the data array in 32-bit ints "
                      "(including the end marker)."},
        "static_metacall": dict(HEX_OR_NULL, description="Address of qt_static_metacall; null when the class has "
                                "none."),
        "meta_types": dict(HEX_OR_NULL, description="Address of the QMetaType interface array (Qt 6); null when "
                           "none."),
    },
}

CLASS = {
    "type": "object",
    "required": ["name", "kind", "address", "layout", "revision", "qt", "found_by", "superclass", "related",
                 "tables", "flags", "class_infos", "methods", "constructors", "properties", "enums"],
    "properties": {
        "name": {"type": "string", "description": "The fully qualified class name."},
        "kind": {"enum": CLASS_KINDS,
                 "description": "object (Q_OBJECT), gadget (Q_GADGET) or namespace (Q_NAMESPACE or an enum-only "
                 "gadget)."},
        "address": dict(HEX, description="Address of the class's QMetaObject (its staticMetaObject)."),
        "layout": {"enum": LAYOUT_VALUES,
                   "description": "The QMetaObject record layout: qt5, qt6, or qt6-indirect (Qt 6 Windows, "
                   "superclass getters)."},
        "revision": {"type": "integer", "minimum": 0, "description": "The moc output revision of the data array."},
        "qt": {"type": "string", "description": "A label for the Qt release range of the revision."},
        "found_by": {"type": "string", "description": "How the class was found: 'search' (its data array), "
                     "'symbol'/'superclass symbol', a link such as 'superclass link', 'superclass getter', "
                     "'related link', 'related getter' or 'subclass link'."},
        "superclass": dict(REF, description="The superclass link."),
        "related": {"type": "array", "maxItems": MAX_RELATED, "items": REF,
                    "description": "The related meta objects (enclosing classes and Q_GADGET bases)."},
        "tables": dict(TABLES, description="The addresses and sizes of the class's moc tables."),
        "flags": {"type": "array", "maxItems": MAX_FLAGS, "items": {"type": "string"},
                  "description": "The meta-object flag names."},
        "class_infos": {"type": "array", "maxItems": MAX_COUNT, "items": CLASS_INFO,
                        "description": "The Q_CLASSINFO entries."},
        "methods": {"type": "array", "maxItems": MAX_COUNT, "items": METHOD,
                    "description": "The signals, slots and invokable methods, in table order."},
        "constructors": {"type": "array", "maxItems": MAX_COUNT, "items": METHOD,
                         "description": "The invokable constructors."},
        "properties": {"type": "array", "maxItems": MAX_COUNT, "items": PROPERTY, "description": "The properties."},
        "enums": {"type": "array", "maxItems": MAX_COUNT, "items": ENUM, "description": "The enums and flag types."},
    },
}

STRING_TABLE = {
    "type": "object",
    "required": ["address", "kind", "strings"],
    "properties": {
        "address": dict(HEX, description="Address of the string table."),
        "kind": {"enum": STRING_KINDS,
                 "description": "qt5 (QByteArrayData entries) or qt6 (the offset/size string table)."},
        "strings": {"type": "array", "maxItems": MAX_STRINGS, "items": {"type": "string"},
                    "description": "The strings of the table, in order (a class refers to them by index)."},
    },
}

CLASSES_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {
        "items": {"type": "array", "items": CLASS},
        "total": {"type": "integer", "minimum": 0},
        "offset": {"type": "integer", "minimum": 0},
        "limit": {"type": "integer", "minimum": 1},
        "returned": {"type": "integer", "minimum": 0},
        "truncated": {"type": "boolean"},
        "next_offset": INT_OR_NULL,
    },
}

RECOVER_DATA = {
    "type": "object",
    "required": ["file", "tool", "version", "pointer_size", "big_endian", "counts", "external_bases", "classes",
                 "string_tables", "functions", "connections", "warnings"],
    "properties": {
        "file": FILE,
        "tool": {"type": "string", "description": "The producing tool name recorded by the core."},
        "version": {"type": "string", "description": "The core's tool-version string (empty when not set)."},
        "pointer_size": {"enum": [4, 8], "description": "Pointer size of the target in bytes."},
        "big_endian": {"type": "boolean", "description": "True when the target stores multi-byte values big-endian."},
        "counts": {
            "type": "object",
            "required": ["classes", "string_tables", "external_bases", "warnings"],
            "properties": {
                "classes": {"type": "integer", "minimum": 0, "description": "Total classes recovered."},
                "string_tables": {"type": "integer", "minimum": 0,
                                  "description": "Total distinct string tables across all classes."},
                "external_bases": {"type": "integer", "minimum": 0,
                                   "description": "Total external base-class names referenced."},
                "warnings": {"type": "integer", "minimum": 0, "description": "Total recovery warnings."},
            },
            "description": "Totals over the whole result (before paging).",
        },
        "external_bases": {"type": "array", "maxItems": MAX_EXTERNAL_BASES, "items": {"type": "string"},
                           "description": "The external classes the recovered classes derive from (sorted)."},
        "classes": dict(CLASSES_PAGE, description="A page of the recovered classes. Each class names its string "
                        "table by tables.string_table, an index into the string_tables array returned with this "
                        "page."),
        "string_tables": {"type": "array", "maxItems": MAX_PAGE_CLASSES, "items": STRING_TABLE,
                          "description": "The distinct string tables of the classes on this page, in first-seen "
                          "order; a class's tables.string_table indexes into this array."},
        "functions": {"type": "array", "maxItems": 0, "items": {"type": "object"},
                      "description": "Always empty: method-to-function binding is derived from qt_static_metacall "
                      "HLIL, which needs a live Binary Ninja session."},
        "connections": {"type": "array", "maxItems": 0, "items": {"type": "object"},
                        "description": "Always empty: connect()/emit recovery is IL-driven and needs a live Binary "
                        "Ninja session."},
        "warnings": {"type": "array", "maxItems": MAX_WARNINGS_DATA, "items": {"type": "string"},
                     "description": "Recovery warnings (dropped regions, ambiguous classes, budget limits)."},
    },
}

PARSE_CLASS_DATA = {
    "type": "object",
    "required": ["file", "pointer_size", "big_endian", "address", "class", "string_table", "declaration"],
    "properties": {
        "file": FILE,
        "pointer_size": {"enum": [4, 8], "description": "Pointer size of the target in bytes."},
        "big_endian": {"type": "boolean", "description": "True when the target is big-endian."},
        "address": dict(HEX, description="The address that was decoded (echoed back)."),
        "class": dict(CLASS, description="The decoded class. tables.string_table is always 0 (its one string "
                      "table is returned under string_table)."),
        "string_table": dict(STRING_TABLE, description="The class's string table."),
        "declaration": {"type": "string", "description": "The class as a C++ declaration."},
    },
}

# ---------------------------------------------------------------------------
# core access
# ---------------------------------------------------------------------------


class _Core:
    """The core modules a call uses, imported lazily through the contract (never at module import time)."""

    def __init__(self, ctx: CallContext) -> None:
        self.recover = ctx.import_core(PLUGIN_ID, PACKAGE, "recover")
        self.report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
        self.memory = ctx.import_core(PLUGIN_ID, PACKAGE, "memory")
        self.model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")
        self.metaobject = ctx.import_core(PLUGIN_ID, PACKAGE, "metaobject")
        self.errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")


#: Exceptions a hostile container could provoke in the mappers (arithmetic or struct on corrupt headers).
_MAP_DEFECTS = (ArithmeticError, LookupError, ValueError, struct.error)


# ---------------------------------------------------------------------------
# container mapping: bytes -> regions (bounds-checked; never trusts the headers)
# ---------------------------------------------------------------------------


class _Mapped:
    """The regions of a mapped container and how to read it."""

    def __init__(self, regions: List[Tuple[int, bytes, str, bool, bool, bool]], ptrsize: int, big_endian: bool,
                 arch: Optional[str], layout_name: str) -> None:
        self.regions = regions
        self.ptrsize = ptrsize
        self.big_endian = big_endian
        self.arch = arch
        self.layout_name = layout_name


def _u16(data: bytes, offset: int, order: str) -> int:
    return struct.unpack_from(order + "H", data, offset)[0]


def _u32(data: bytes, offset: int, order: str) -> int:
    return struct.unpack_from(order + "I", data, offset)[0]


def _u64(data: bytes, offset: int, order: str) -> int:
    return struct.unpack_from(order + "Q", data, offset)[0]


def _slice(data: bytes, offset: int, size: int) -> bytes:
    """``size`` bytes at file ``offset``, clipped to the file (so the total mapped never exceeds the file)."""
    if offset < 0 or size <= 0 or offset >= len(data):
        return b""
    return data[offset:offset + min(size, len(data) - offset)]


def _map_elf(data: bytes) -> Optional[_Mapped]:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    is64 = data[4] == 2
    big = data[5] == 2
    order = ">" if big else "<"
    ptrsize = 8 if is64 else 4
    machine = _u16(data, 18, order)
    if is64:
        e_phoff = _u64(data, 0x20, order)
        phentsize = _u16(data, 0x36, order)
        phnum = _u16(data, 0x38, order)
    else:
        e_phoff = _u32(data, 0x1C, order)
        phentsize = _u16(data, 0x2A, order)
        phnum = _u16(data, 0x2C, order)
    regions: List[Tuple[int, bytes, str, bool, bool, bool]] = []
    for index in range(min(phnum, MAX_SEGMENTS)):
        off = e_phoff + index * phentsize
        if off + (56 if is64 else 32) > len(data):
            break
        if _u32(data, off, order) != 1:  # PT_LOAD
            continue
        if is64:
            p_flags = _u32(data, off + 4, order)
            p_offset = _u64(data, off + 8, order)
            p_vaddr = _u64(data, off + 16, order)
            p_filesz = _u64(data, off + 32, order)
        else:
            p_offset = _u32(data, off + 4, order)
            p_vaddr = _u32(data, off + 8, order)
            p_filesz = _u32(data, off + 16, order)
            p_flags = _u32(data, off + 24, order)
        chunk = _slice(data, p_offset, p_filesz)
        if not chunk:
            continue
        regions.append((p_vaddr, chunk, "", True, bool(p_flags & 2), bool(p_flags & 1)))
    if not regions:
        return None
    arch = {62: "x86_64", 3: "x86", 183: "aarch64"}.get(machine)
    return _Mapped(regions, ptrsize, big, arch, "elf")


def _map_pe(data: bytes) -> Optional[_Mapped]:
    if len(data) < 0x40:
        return None
    pe = _u32(data, 0x3C, "<")
    if pe < 0 or pe + 24 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        return None
    machine = _u16(data, pe + 4, "<")
    nsections = _u16(data, pe + 6, "<")
    opt_size = _u16(data, pe + 20, "<")
    opt = pe + 24
    if opt + 2 > len(data):
        return None
    magic = _u16(data, opt, "<")
    if magic not in (0x10B, 0x20B):
        return None
    is64 = magic == 0x20B
    image_base = _u64(data, opt + 24, "<") if is64 else _u32(data, opt + 28, "<")
    table = opt + opt_size
    regions: List[Tuple[int, bytes, str, bool, bool, bool]] = []
    for index in range(min(nsections, MAX_SEGMENTS)):
        entry = table + index * 40
        if entry + 40 > len(data):
            break
        name = data[entry:entry + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        vsize, rva, raw_size, raw_offset = struct.unpack_from("<IIII", data, entry + 8)
        characteristics = _u32(data, entry + 36, "<")
        if characteristics & 0x02000000:  # IMAGE_SCN_MEM_DISCARDABLE
            continue
        mapped = min(raw_size, vsize) if vsize else raw_size
        chunk = _slice(data, raw_offset, mapped)
        if not chunk:
            continue
        address = image_base + rva
        if address > MAX_ADDRESS:
            continue
        regions.append((address, chunk, name, True, bool(characteristics & 0x80000000),
                        bool(characteristics & 0x20000000)))
    if not regions:
        return None
    arch = {0x8664: "x86_64", 0x14C: "x86", 0xAA64: "aarch64"}.get(machine)
    return _Mapped(regions, 8 if is64 else 4, False, arch, "pe")


_MACHO_MAGICS = {
    b"\xcf\xfa\xed\xfe": (True, "<"), b"\xfe\xed\xfa\xcf": (True, ">"),
    b"\xce\xfa\xed\xfe": (False, "<"), b"\xfe\xed\xfa\xce": (False, ">"),
}


def _map_macho_thin(data: bytes, base: int = 0) -> Optional[_Mapped]:
    head = data[base:base + 4]
    if head not in _MACHO_MAGICS:
        return None
    is64, order = _MACHO_MAGICS[head]
    cputype = _u32(data, base + 4, order)
    ncmds = _u32(data, base + 16, order)
    header = 32 if is64 else 28
    seg_cmd = 0x19 if is64 else 0x01
    pos = base + header
    regions: List[Tuple[int, bytes, str, bool, bool, bool]] = []
    for _index in range(min(ncmds, MAX_SEGMENTS)):
        if pos + 8 > len(data):
            break
        cmd = _u32(data, pos, order)
        cmdsize = _u32(data, pos + 4, order)
        if cmdsize < 8:
            break
        if cmd == seg_cmd:
            if is64 and pos + 72 <= len(data):
                name = data[pos + 8:pos + 24].split(b"\0", 1)[0].decode("ascii", "replace")
                vmaddr = _u64(data, pos + 24, order)
                fileoff = _u64(data, pos + 40, order)
                filesize = _u64(data, pos + 48, order)
                initprot = _u32(data, pos + 60, order)
            elif not is64 and pos + 56 <= len(data):
                name = data[pos + 8:pos + 24].split(b"\0", 1)[0].decode("ascii", "replace")
                vmaddr = _u32(data, pos + 24, order)
                fileoff = _u32(data, pos + 32, order)
                filesize = _u32(data, pos + 36, order)
                initprot = _u32(data, pos + 48, order)
            else:
                name = ""
                vmaddr = fileoff = filesize = initprot = 0
            chunk = _slice(data, base + fileoff, filesize)
            if chunk and vmaddr <= MAX_ADDRESS:
                regions.append((vmaddr, chunk, name, bool(initprot & 1), bool(initprot & 2), bool(initprot & 4)))
        pos += cmdsize
    if not regions:
        return None
    arch = {0x01000007: "x86_64", 7: "x86", 0x0100000C: "aarch64"}.get(cputype)
    return _Mapped(regions, 8 if is64 else 4, order == ">", arch, "macho")


def _map_macho(data: bytes) -> Optional[_Mapped]:
    head = data[:4]
    if head in _MACHO_MAGICS:
        return _map_macho_thin(data)
    if head in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):  # fat (big-endian header); pick the first slice
        wide = head == b"\xca\xfe\xba\xbf"
        nfat = _u32(data, 4, ">")
        if nfat <= 0 or nfat > MAX_SEGMENTS:
            return None
        if wide:
            offset = _u64(data, 8 + 8, ">")
        else:
            offset = _u32(data, 8 + 8, ">")
        return _map_macho_thin(data, offset)
    return None


def _map_container(binary: Any, ctx: CallContext) -> _Mapped:
    """Map ``binary`` into regions for the core; a format that cannot be mapped is read as raw bytes at 0."""
    data = binary.data
    fmt = binary.format
    mapped: Optional[_Mapped] = None
    try:
        if fmt == "pe":
            mapped = _map_pe(data)
        elif fmt == "elf":
            mapped = _map_elf(data)
        elif fmt in ("macho", "macho_fat"):
            mapped = _map_macho(data)
    except _MAP_DEFECTS:
        mapped = None
    if mapped is not None and mapped.regions:
        return mapped
    if fmt in ("pe", "elf", "macho", "macho_fat"):
        ctx.warn(f"{binary.name} is {fmt!r} but its headers could not be mapped; it was read as raw bytes mapped at "
                 "address 0 and addresses are file offsets")
    else:
        ctx.warn(f"{binary.name} is not an ELF, PE or Mach-O container; it was read as raw bytes mapped at address "
                 "0 (pointer size 8, little-endian) and addresses are file offsets")
    return _Mapped([(0, data, "raw", True, True, False)], 8, False, None, "raw")


def _image(core: _Core, mapped: _Mapped) -> Any:
    regions = [core.memory.Region(start, chunk, name, readable, writable, executable)
               for start, chunk, name, readable, writable, executable in mapped.regions]
    return core.memory.MemoryImage(regions, ptrsize=mapped.ptrsize, big_endian=mapped.big_endian)


def _file_info(binary: Any) -> Dict[str, Any]:
    return {"name": binary.name, "size": binary.size, "format": binary.format}


# ---------------------------------------------------------------------------
# export -> curated JSON (addresses as hex strings, bounded)
# ---------------------------------------------------------------------------


def _addr(value: Any) -> Optional[str]:
    """An address field of the export as a hex string (``None`` stays ``None``)."""
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_ADDRESS:
        return hex_address(value)
    return None


def _enum_value(value: Any) -> Any:
    """An enum key value as an exact JSON integer, or a 0x hex string when it does not fit one (64-bit enums)."""
    if isinstance(value, int) and not isinstance(value, bool):
        if -MAX_JSON_INT <= value <= MAX_JSON_INT:
            return value
        return f"0x{value & MAX_ADDRESS:x}"
    return 0


def _ref_out(ref: Dict[str, Any]) -> Dict[str, Any]:
    return {"name": ref.get("name") or "", "kind": ref.get("kind"), "address": _addr(ref.get("address")),
            "via": ref.get("via") or ""}


def _enum_out(enum: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "name": enum.get("name") or "", "enum_name": enum.get("enum_name") or "",
        "flags": list(enum.get("flags") or []),
        "keys": [{"name": key.get("name") or "", "value": _enum_value(key.get("value"))}
                 for key in enum.get("keys") or []],
    }


def _class_out(cls: Dict[str, Any], local_table: Dict[int, int]) -> Dict[str, Any]:
    tables = cls.get("tables") or {}
    return {
        "name": cls.get("name") or "", "kind": cls.get("kind"), "address": _addr(cls.get("address")),
        "layout": cls.get("layout"), "revision": cls.get("revision"), "qt": cls.get("qt") or "",
        "found_by": cls.get("found_by") or "",
        "superclass": _ref_out(cls.get("superclass") or {}),
        "related": [_ref_out(ref) for ref in cls.get("related") or []],
        "tables": {
            "stringdata": _addr(tables.get("stringdata")),
            "string_table": local_table[tables.get("string_table")],
            "strings": tables.get("strings"),
            "data": _addr(tables.get("data")),
            "data_ints": tables.get("data_ints"),
            "static_metacall": _addr(tables.get("static_metacall")),
            "meta_types": _addr(tables.get("meta_types")),
        },
        "flags": list(cls.get("flags") or []),
        "class_infos": [dict(info) for info in cls.get("class_infos") or []],
        "methods": [dict(method) for method in cls.get("methods") or []],
        "constructors": [dict(method) for method in cls.get("constructors") or []],
        "properties": [dict(prop) for prop in cls.get("properties") or []],
        "enums": [_enum_out(enum) for enum in cls.get("enums") or []],
    }


def _table_out(table: Dict[str, Any]) -> Dict[str, Any]:
    return {"address": _addr(table.get("address")), "kind": table.get("kind"),
            "strings": list(table.get("strings") or [])}


# ---------------------------------------------------------------------------
# the tools
# ---------------------------------------------------------------------------


def _analyze(args: Dict[str, Any], ctx: CallContext, core: _Core) -> Tuple[Any, _Mapped]:
    binary = ctx.binary
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there is no Qt metadata to recover")
    mapped = _map_container(binary, ctx)
    image = _image(core, mapped)
    arch = args.get("arch") or mapped.arch
    options = core.recover.AnalysisOptions(
        scan=True,
        layouts=core.recover.layouts_for_format(mapped.layout_name),
        allow_newer=bool(args.get("allow_newer")),
        max_classes=args["max_classes"],
        runtime_links=(mapped.layout_name == "pe"),
    )
    try:
        md = core.recover.analyze_image(image, options=options, arch=arch, should_cancel=ctx.should_stop)
    except core.errors.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except core.errors.ParseError as exc:
        raise AnalysisError(f"the Qt metadata of {binary.name} could not be decoded: {exc}") from None
    except _MAP_DEFECTS as exc:
        raise AnalysisError(f"the Qt metadata of {binary.name} could not be decoded: the qt-meta core failed on it "
                            f"({type(exc).__name__}: {str(exc)[:200]}); its container or moc tables are probably "
                            "corrupt") from None
    return md, mapped


def _recover(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    md, mapped = _analyze(args, ctx, core)
    export = core.report.metadata_export(md)
    all_classes = export["classes"]
    global_tables = export["string_tables"]
    external_bases = list(md.external_bases)
    warnings = list(export.get("warnings") or [])
    if len(md.classes) >= args["max_classes"]:
        ctx.mark_truncated(f"recovery kept at most max_classes={args['max_classes']} classes; more may exist")
    if not all_classes:
        ctx.warn(f"no Qt meta object was found in {ctx.binary.name}: it may not be a Qt binary, or its metadata is "
                 "stripped, compressed, or (for a position-independent binary) reached only through relocations the "
                 "raw-bytes mapping does not apply")
    page = ctx.page(all_classes, args["offset"], args["limit"])
    used = sorted({cls["tables"]["string_table"] for cls in page["items"]})
    local_table = {global_index: local for local, global_index in enumerate(used)}
    string_tables = [_table_out(global_tables[global_index]) for global_index in used]
    page["items"] = [_class_out(cls, local_table) for cls in page["items"]]
    if len(external_bases) > MAX_EXTERNAL_BASES:
        ctx.mark_truncated(f"only the first {MAX_EXTERNAL_BASES} external base names are listed")
        external_bases = external_bases[:MAX_EXTERNAL_BASES]
    if len(warnings) > MAX_WARNINGS_DATA:
        ctx.mark_truncated(f"only the first {MAX_WARNINGS_DATA} recovery warnings are listed")
        warnings = warnings[:MAX_WARNINGS_DATA]
    return {
        "file": _file_info(ctx.binary),
        "tool": export.get("tool") or "",
        "version": export.get("version") or "",
        "pointer_size": md.ptrsize,
        "big_endian": bool(md.big_endian),
        "counts": {
            "classes": len(all_classes),
            "string_tables": len(global_tables),
            "external_bases": len(md.external_bases),
            "warnings": len(export.get("warnings") or []),
        },
        "external_bases": external_bases,
        "classes": page,
        "string_tables": string_tables,
        "functions": [],
        "connections": [],
        "warnings": warnings,
    }


def _layouts_arg(core: _Core, names: Any) -> Optional[Tuple[Any, ...]]:
    if not names:
        return None
    mapping = {"qt5": core.metaobject.Layout.QT5, "qt6": core.metaobject.Layout.QT6,
               "qt6_indirect": core.metaobject.Layout.QT6_INDIRECT}
    return tuple(mapping[name] for name in names)


def _parse_class_at(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    binary = ctx.binary
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there is no Qt metadata to decode")
    address = parse_address(args["address"], "address")
    mapped = _map_container(binary, ctx)
    image = _image(core, mapped)
    arch = args.get("arch") or mapped.arch
    layouts = _layouts_arg(core, args.get("layouts"))
    try:
        cls = core.recover.parse_class_at(image, address, layouts=layouts, arch=arch, should_cancel=ctx.should_stop)
    except core.errors.AnalysisCancelled:
        ctx.check()
        raise
    except core.errors.ParseError as exc:
        raise InputError(f"no Qt meta object could be decoded at {hex_address(address)} in {binary.name}: {exc}",
                         details={"address": hex_address(address)}) from None
    except _MAP_DEFECTS as exc:
        raise AnalysisError(f"decoding the meta object at {hex_address(address)} in {binary.name} failed "
                            f"({type(exc).__name__}: {str(exc)[:200]}); the container or moc tables are probably "
                            "corrupt") from None
    md = core.model.QtMetadata((cls,), image.ptrsize, image.big_endian)
    export = core.report.metadata_export(md)
    class_dict = export["classes"][0]
    global_index = class_dict["tables"]["string_table"]
    table = export["string_tables"][global_index]
    declaration = core.report.class_declaration(cls)
    return {
        "file": _file_info(binary),
        "pointer_size": md.ptrsize,
        "big_endian": bool(md.big_endian),
        "address": hex_address(address),
        "class": _class_out(class_dict, {global_index: 0}),
        "string_table": _table_out(table),
        "declaration": declaration,
    }


ARCH_SCHEMA = {
    "enum": ARCH_VALUES,
    "description": "Target architecture for the Qt 6 Windows superclass-getter decoder (x86_64, x86 or aarch64); "
    "default: detected from the container. Ignored for non-getter binaries.",
}

TOOLS = [
    define_tool(
        name="qt-meta.recover",
        title="Recover Qt meta objects from a binary",
        description=(
            "Recover every Qt meta object of an ELF, PE or Mach-O binary from the metadata moc generates, with no "
            "RTTI or symbols: for each class its name, kind (object, gadget or namespace), QMetaObject address, "
            "record layout and moc revision, superclass and related links, signals, slots, invokable methods and "
            "constructors with signatures, properties, enums and flag types, and Q_CLASSINFO entries. Classes are "
            "paged; each class names its string table by an index into the string_tables returned with the page. "
            "Recovery is RTTI-free and uses no symbols, so the functions and connections arrays are always empty "
            "(method-to-function binding and connect()/emit recovery need a live Binary Ninja session)."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "allow_newer": {"type": "boolean", "default": False,
                                "description": "Read moc revisions newer than Qt 6.9 with the latest known rules "
                                "(default false)."},
                "max_classes": {"type": "integer", "minimum": 1, "maximum": MAX_MAX_CLASSES,
                                "default": DEFAULT_MAX_CLASSES,
                                "description": f"Most classes to keep (default {DEFAULT_MAX_CLASSES})."},
                "arch": dict(ARCH_SCHEMA),
                "offset": offset_schema("Index of the first class to return."),
                "limit": limit_schema(50, MAX_PAGE_CLASSES, "Most classes to return (default 50)."),
            },
            ["path"],
        ),
        impl=_recover,
        data_schema=RECOVER_DATA,
    ),
    define_tool(
        name="qt-meta.parse_class_at",
        title="Decode the Qt meta object at an address",
        description=(
            "Decode the single QMetaObject at a given address of an ELF, PE or Mach-O binary (the plugin's Parse "
            "Meta Object Here), trying each record layout leniently. Returns the one class in the same shape as "
            "qt-meta.recover, its string table, and the class as a C++ declaration. The address is a virtual "
            "address in the mapped image (for a raw file, a file offset). Fails with invalid_input when no meta "
            "object decodes at the address."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "address": address_schema("Address of the QMetaObject (its staticMetaObject) to decode."),
                "layouts": {
                    "type": "array",
                    "maxItems": 3,
                    "uniqueItems": True,
                    "items": {"enum": ["qt5", "qt6", "qt6_indirect"]},
                    "description": "Record layouts to try (default: all three). qt5, qt6, or qt6_indirect (Qt 6 "
                    "Windows superclass getters).",
                },
                "arch": dict(ARCH_SCHEMA),
            },
            ["path", "address"],
        ),
        impl=_parse_class_at,
        data_schema=PARSE_CLASS_DATA,
    ),
]
