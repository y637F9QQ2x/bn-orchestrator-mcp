"""Adapter for the pdb-export plugin (PDB Export): eight raw_bytes tools over its PDB reader and PE identity.

The plugin writes the names, prototypes and types that Binary Ninja recovered
into a PDB file matched to the analysed PE image.  Its pure core has three
parts, and two of them read file bytes:

* the reader, ``core.reader.read_pdb(data) -> PdbFile``: a bounds-checked
  parser of MSF 7.0 PDB files (the plugin's own output, and Microsoft's and
  LLVM's PDBs) whose queries (``functions``, ``data``, ``typedefs``,
  ``find_type``, ``field_list``, ``type_text``, ``type_size``,
  ``procedure_refs``) answer what a debugger asks of a PDB.  It gives each
  file one work budget proportional to the file's size, and a query the
  budget cuts short returns a partial answer and says so (``budget.cuts``);
* the PE identity, ``core.identity.read_pe_image(read, size)``: the machine,
  the CodeView (``RSDS``) GUID, age and PDB path that a debugger matches a
  PDB against, the image base and the section headers.

``pdb-export.parse_pdb``, ``list_functions``, ``list_variables``,
``list_publics``, ``list_types``, ``list_typedefs`` and ``decode_type`` read a
PDB file through the reader; ``pdb-export.identify_image`` reads a PE image
through the PE identity.  All of them are raw_bytes tools.

The third part, the writer (``PdbModel`` and ``write_pdb``), is not exposed:
its model holds the functions, data variables and the whole type graph that
the plugin collects from a live Binary Ninja view, which the server cannot
produce.  Exporting a PDB is live-Binary-Ninja only (the plugin changes
nothing in the view).
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from ..errors import AnalysisError, InputError, UnsupportedBinaryError
from .base import (
    PATH_SCHEMA,
    RAW_BYTES,
    SAFE_INTEGER,
    CallContext,
    ToolResult,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "pdb-export"
PACKAGE = "pdb_export"

#: pdb_export.core.identity.MAX_PE_SECTIONS: the PE identity parser refuses an image with more sections; a PDB's
#: copy of an image's section headers is listed up to the same count (section_count stays complete).
MAX_SECTIONS = 96
#: pdb_export.core.reader.MAX_NAMED_STREAMS: the reader refuses a named stream map with more entries.
MAX_NAMED_STREAMS = 4096
#: Feature codes of the PDB info stream listed (real PDBs carry one to three; the rest is cut and reported).
MAX_FEATURES = 64
#: pdb_export.core.models.MAX_PARAMETERS: parameters listed per function (param_count stays complete).
MAX_PARAMETERS = 1024
#: The largest type index a CodeView record can hold (type indices are 32-bit).
MAX_TYPE_INDEX = 0xFFFFFFFF
#: Longest name accepted in arguments (CodeView records hold names of up to 0xFF00 bytes).
MAX_NAME_CHARS = 65535
#: Work units of an adapter loop between two looks at the call's deadline.
CHECK_EVERY = 4096

#: PE machine types by name: the names orchestrator.file_info uses (others are reported by value only).
MACHINE_NAMES = {
    0x014C: "x86",
    0x8664: "x86_64",
    0xAA64: "arm64",
    0xA641: "arm64ec",
    0x01C0: "arm",
    0x01C4: "armnt",
    0x0200: "ia64",
    0x5032: "riscv32",
    0x5064: "riscv64",
}
#: Feature codes of the PDB info stream (PdbRaw_FeatureSig in the LLVM project's PDB documentation).
FEATURE_NAMES = {
    20091201: "vc110",
    20140508: "vc140",
    0x4D544F4E: "no_type_merge",
    0x494E494D: "minimal_debug_info",
}
#: What a structure-like or enumeration type record is (see _tag_kinds).
TAG_KINDS = ("struct", "class", "interface", "union", "enum")
#: What decode_type can find for a name or a type index (see _index_kind).
TYPE_KINDS = TAG_KINDS + ("typedef", "basic", "pointer", "modifier", "array", "function", "bitfield", "other")
#: What a member of a structure or enumeration is (see _member_kinds).
MEMBER_KINDS = ("member", "base_class", "virtual_base_class", "indirect_virtual_base_class", "vfunctab",
                "static_member", "method", "overloaded_method", "nested_type", "enumerator")
#: The signature of the MSF 2.0 container of PDB files written before Visual C++ 7.0, which the reader does not read.
PDB20_SIGNATURE = b"Microsoft C/C++ program database 2.00"

# ---------------------------------------------------------------------------
# schema fragments
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
NULLABLE_STR = {"type": ["string", "null"]}
COUNT = {"type": "integer", "minimum": 0}
NULLABLE_COUNT = {"type": ["integer", "null"], "minimum": 0}
GUID_TEXT = {"type": "string", "pattern": "^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$"}

FILE_INFO = {
    "type": "object",
    "required": ["name", "size", "sha256"],
    "description": "The file that was read.",
    "properties": {
        "name": {"type": "string", "description": "Base name of the file."},
        "size": dict(COUNT, description="Size of the file in bytes."),
        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "SHA-256 of the file (hex)."},
    },
}

MACHINE = {
    "type": "object",
    "required": ["value", "name"],
    "properties": {
        "value": {"type": "string", "pattern": "^0x[0-9a-f]{4}$",
                  "description": "IMAGE_FILE_MACHINE value as a 4-digit hex string, for example 0x8664."},
        "name": {"enum": sorted(MACHINE_NAMES.values()) + [None],
                 "description": "Name of the machine type (x86, x86_64, arm64, arm64ec, arm, armnt, ia64, riscv32 "
                 "or riscv64), or null for another value."},
    },
}


def _page_of(item: Dict[str, Any], description: str) -> Dict[str, Any]:
    """The envelope's page shape with its ``items`` element schema documented."""
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "description": description,
        "properties": {
            "items": {"type": "array", "items": item, "description": "The items of this page, in list order."},
            "total": dict(COUNT, description="Items in the whole list (after the name filter)."),
            "offset": dict(COUNT, description="Index of the first item of this page."),
            "limit": {"type": "integer", "minimum": 1, "description": "Most items this page could hold."},
            "returned": dict(COUNT, description="Items in this page."),
            "truncated": {"type": "boolean", "description": "True when the page does not hold the whole list."},
            "next_offset": dict(NULLABLE_COUNT, description="offset of the next page, or null after the last page."),
        },
    }


SECTION = {
    "type": "object",
    "required": ["name", "virtual_address", "virtual_size", "characteristics"],
    "properties": {
        "name": {"type": "string", "description": "Section name (up to 8 characters, for example .text)."},
        "virtual_address": dict(HEX, description="RVA of the section."),
        "virtual_size": dict(COUNT, description="Size of the section in memory, in bytes."),
        "characteristics": dict(HEX, description="IMAGE_SCN_* characteristics flags."),
    },
}

IMAGE_SECTION = {
    "type": "object",
    "required": ["name", "virtual_address", "virtual_size", "raw_size", "characteristics"],
    "properties": dict(SECTION["properties"],
                       raw_size=dict(COUNT, description="Size of the section's data in the file, in bytes.")),
}

COUNTS = {
    "type": "object",
    "required": ["modules", "functions", "variables", "publics", "types", "typedefs", "type_records", "id_records",
                 "procedure_refs", "unresolved_procedure_refs"],
    "description": "How much the PDB describes (budget_cuts names any count that is only a lower bound).",
    "properties": {
        "modules": dict(COUNT, description="Modules (object files) of the DBI stream."),
        "functions": dict(COUNT, description="Function (procedure) records: pdb-export.list_functions lists them."),
        "variables": dict(COUNT, description="Global and static variable records: pdb-export.list_variables lists "
                          "them."),
        "publics": dict(COUNT, description="Public symbols: pdb-export.list_publics lists them."),
        "types": dict(COUNT, description="Definitions of structures, classes, interfaces, unions and enumerations: "
                      "pdb-export.list_types lists them."),
        "typedefs": dict(COUNT, description="Typedef names (S_UDT records): pdb-export.list_typedefs lists them."),
        "type_records": dict(COUNT, description="Records of the type stream (TPI)."),
        "id_records": dict(COUNT, description="Records of the ID stream (IPI)."),
        "procedure_refs": dict(COUNT, description="Global procedure references (S_PROCREF), which debuggers follow "
                               "to a module's function record."),
        "unresolved_procedure_refs": dict(COUNT, description="Procedure references whose function record is not "
                                          "where they point (0 in a consistent PDB)."),
    },
}

PARSE_DATA = {
    "type": "object",
    "required": ["file", "msf", "guid", "age", "dbi_age", "signature", "version", "machine", "named_streams",
                 "features", "counts", "section_count", "sections", "budget_cuts"],
    "properties": {
        "file": FILE_INFO,
        "msf": {
            "type": "object",
            "required": ["block_size", "blocks", "streams"],
            "description": "Geometry of the MSF 7.0 container.",
            "properties": {
                "block_size": dict(COUNT, description="Block size in bytes (512, 1024, 2048 or 4096)."),
                "blocks": dict(COUNT, description="Blocks in the file."),
                "streams": dict(COUNT, description="Streams in the stream directory, deleted ones included."),
            },
        },
        "guid": dict(GUID_TEXT, description="The PDB's GUID (info stream), upper case. A debugger loads the PDB for "
                     "an image only when it equals the GUID of the image's CodeView record "
                     "(pdb-export.identify_image)."),
        "age": dict(COUNT, description="The info stream's age: how many times the PDB was written. The image's "
                    "CodeView record names an age too (pdb-export.identify_image)."),
        "dbi_age": dict(COUNT, description="The DBI stream's age. It can be lower than age: Microsoft's public PDBs "
                        "commonly have dbi_age 1 with age 2 or 3."),
        "signature": dict(COUNT, description="The info stream's 32-bit time stamp (when the PDB was written, in Unix "
                          "seconds; some writers store 0 or another value)."),
        "version": dict(COUNT, description="The info stream's format version (in practice 20000404, VC70, for every "
                        "modern PDB)."),
        "machine": dict(MACHINE, description="The machine type the DBI stream records."),
        "named_streams": {
            "type": "array",
            "maxItems": MAX_NAMED_STREAMS,
            "description": "The named streams of the info stream (such as /names and /LinkInfo), sorted by name.",
            "items": {
                "type": "object",
                "required": ["name", "stream"],
                "properties": {
                    "name": {"type": "string", "description": "Stream name."},
                    "stream": dict(COUNT, description="Stream number."),
                },
            },
        },
        "features": {
            "type": "array",
            "maxItems": MAX_FEATURES,
            "description": f"Feature codes at the end of the info stream, in file order (cut at {MAX_FEATURES}).",
            "items": {
                "type": "object",
                "required": ["code", "name"],
                "properties": {
                    "code": dict(COUNT, description="The 32-bit feature code."),
                    "name": {"enum": list(FEATURE_NAMES.values()) + [None],
                             "description": "vc110 or vc140 (the format revision of the writer), no_type_merge (type "
                             "records not merged), minimal_debug_info (/DEBUG:FASTLINK: symbols and types stay in "
                             "the object files), or null for another code."},
                },
            },
        },
        "counts": COUNTS,
        "section_count": dict(COUNT, description="Section headers in the PDB's copy of the image's section table."),
        "sections": {
            "type": "array",
            "maxItems": MAX_SECTIONS,
            "items": SECTION,
            "description": "The PDB's copy of the image's section headers, which turn a section number and offset "
                           f"into an RVA (cut at {MAX_SECTIONS}, the most a PE image has; section_count is complete).",
        },
        "budget_cuts": {
            "type": "array",
            "items": {"type": "string", "description": "Name of a reader query, such as functions or type_text."},
            "description": "Reader queries that the file's work budget cut short (empty when every count and text "
                           "is complete).",
        },
    },
}

PARAMETER = {
    "type": "object",
    "required": ["name", "type"],
    "properties": {
        "name": {"type": "string", "description": "Parameter name (the PDB's parameter record)."},
        "type": dict(NULLABLE_STR, description="C-like type text of the parameter, or null when it has none."),
    },
}

FUNCTION = {
    "type": "object",
    "required": ["name", "rva", "length", "type", "type_index", "param_count", "params", "local", "noreturn",
                 "flags"],
    "properties": {
        "name": {"type": "string", "description": "Function name as the record holds it (undecorated, possibly "
                 "qualified, for example Greeter::greet)."},
        "rva": dict(NULLABLE_HEX, description="RVA of the function's first byte, or null when its section is not in "
                    "the PDB's section headers."),
        "length": dict(COUNT, description="Length of the function in bytes."),
        "type": dict(NULLABLE_STR, description="C-like prototype text, for example 'int (int, char const *)', or null "
                     "when the record names no type."),
        "type_index": dict(NULLABLE_HEX, description="Type index of the prototype (pdb-export.decode_type), or null "
                           "when the record names no type."),
        "param_count": dict(COUNT, description="Parameter records in the function's scope (complete count)."),
        "params": {"type": "array", "maxItems": MAX_PARAMETERS, "items": PARAMETER,
                   "description": f"The parameter records, in order (cut at {MAX_PARAMETERS}; param_count is "
                   "complete)."},
        "local": {"type": "boolean", "description": "True for a file-static function (S_LPROC32)."},
        "noreturn": {"type": "boolean", "description": "True when the record says the function does not return."},
        "flags": dict(HEX, description="The record's CV_PROCFLAGS byte (0x8: does not return)."),
    },
}

VARIABLE = {
    "type": "object",
    "required": ["name", "rva", "type", "type_index", "local"],
    "properties": {
        "name": {"type": "string", "description": "Variable name."},
        "rva": dict(NULLABLE_HEX, description="RVA of the variable, or null when its section is not in the PDB's "
                    "section headers."),
        "type": dict(NULLABLE_STR, description="C-like type text, for example 'struct point', or null when the "
                     "record names no type."),
        "type_index": dict(NULLABLE_HEX, description="Type index of the variable's type (pdb-export.decode_type), or "
                           "null when the record names no type."),
        "local": {"type": "boolean", "description": "True for a file-static variable (S_LDATA32 or S_LTHREAD32)."},
    },
}

PUBLIC = {
    "type": "object",
    "required": ["name", "rva", "section", "offset", "function", "flags"],
    "properties": {
        "name": {"type": "string", "description": "Public symbol name; C++ names keep their decoration here."},
        "rva": dict(NULLABLE_HEX, description="RVA of the symbol, or null when its section is not in the PDB's "
                    "section headers."),
        "section": dict(COUNT, description="1-based section number (0 for an absolute symbol)."),
        "offset": dict(HEX, description="Offset of the symbol in its section."),
        "function": {"type": "boolean", "description": "True when the flags mark code or a function."},
        "flags": dict(HEX, description="The record's CV_PUBSYMFLAGS (0x1 code, 0x2 function, 0x4 managed, 0x8 MSIL)."),
    },
}

TYPE_ITEM = {
    "type": "object",
    "required": ["name", "kind", "type_index", "size", "member_count"],
    "properties": {
        "name": {"type": "string", "description": "Type name as the record holds it (unnamed types carry a "
                 "placeholder such as <unnamed-tag>)."},
        "kind": {"enum": list(TAG_KINDS), "description": "What the type is: struct, class, interface, union or enum."},
        "type_index": dict(HEX, description="Type index of the definition: pdb-export.decode_type with this "
                           "type_index decodes exactly this definition, also when several share its name."),
        "size": dict(NULLABLE_COUNT, description="Size in bytes (for an enumeration, the size of its underlying type), "
                     "or null when unknown."),
        "member_count": dict(COUNT, description="Members the record declares: fields, base classes, methods and "
                             "nested types, or enumerators."),
    },
}

TYPEDEF_ITEM = {
    "type": "object",
    "required": ["name", "type_index", "type", "size"],
    "properties": {
        "name": {"type": "string", "description": "The typedef name (an S_UDT record)."},
        "type_index": dict(NULLABLE_HEX, description="Type index of the type it names, or null for no type."),
        "type": dict(NULLABLE_STR, description="C-like text of the type it names, for example 'unsigned long' or "
                     "'struct point *', or null for no type."),
        "size": dict(NULLABLE_COUNT, description="Size in bytes of the type it names, or null when unknown (void, a "
                     "function type, a missing record)."),
    },
}

DEFINITION = {
    "type": ["object", "null"],
    "required": ["name", "kind", "type_index", "member_count", "underlying"],
    "description": "The structure, class, interface, union or enumeration definition whose members are listed: the "
                   "type itself, the definition of a forward reference, or the one a typedef names directly; null "
                   "when there is none (a basic type, a pointer, a function type, or a type the PDB only declares).",
    "properties": {
        "name": {"type": "string", "description": "Name of the definition."},
        "kind": {"enum": list(TAG_KINDS), "description": "struct, class, interface, union or enum."},
        "type_index": dict(HEX, description="Type index of the definition."),
        "member_count": dict(COUNT, description="Members the record declares (members.total counts the ones decoded)."),
        "underlying": dict(NULLABLE_STR, description="For an enumeration, the C-like text of its underlying integer "
                           "type; null otherwise."),
    },
}

MEMBER = {
    "type": "object",
    "required": ["kind", "name", "offset", "type", "bit_position", "bit_size", "value"],
    "properties": {
        "kind": {"enum": list(MEMBER_KINDS),
                 "description": "member (a data member), base_class, virtual_base_class, indirect_virtual_base_class, "
                 "vfunctab (the virtual function table pointer), static_member, method, overloaded_method (a method "
                 "list), nested_type, or enumerator."},
        "name": dict(NULLABLE_STR, description="Member name, or null for a base class or the virtual function "
                     "table pointer."),
        "offset": dict(NULLABLE_COUNT, description="Byte offset of a data member or base class; null for the other "
                       "kinds and for an offset outside 0 to 2**53-1 (corrupt data)."),
        "type": dict(NULLABLE_STR, description="C-like type text (for a bit-field, of its storage unit); null for an "
                     "enumerator."),
        "bit_position": dict(NULLABLE_COUNT, description="For a bit-field, its first bit in the storage unit at "
                             "offset, counted from the least significant bit; null otherwise."),
        "bit_size": dict(NULLABLE_COUNT, description="For a bit-field, its width in bits; null otherwise."),
        "value": {"type": ["integer", "string", "null"], "pattern": "^-?[0-9]+$",
                  "description": "For an enumerator, its value: an integer, or a decimal string when it is beyond "
                  "+-(2**53-1); null otherwise."},
    },
}

DECODE_DATA = {
    "type": "object",
    "required": ["file", "name", "kind", "type_index", "type", "size", "definition", "members"],
    "properties": {
        "file": FILE_INFO,
        "name": dict(NULLABLE_STR, description="The name looked up, or the type's own name when it was given by "
                     "type_index (null for an unnamed kind such as a pointer)."),
        "kind": {"enum": list(TYPE_KINDS),
                 "description": "What was found: struct, class, interface, union or enum (a definition or a forward "
                 "reference), typedef (an S_UDT name), basic (a built-in type), pointer, modifier (const or "
                 "volatile), array, function, bitfield, or other (any other type record)."},
        "type_index": dict(NULLABLE_HEX, description="Type index of the type (for a typedef, of the type it names), or "
                           "null when a typedef names no type."),
        "type": dict(NULLABLE_STR, description="C-like text of the type (for a typedef, of the type it names), or "
                     "null for no type."),
        "size": dict(NULLABLE_COUNT, description="Size in bytes, or null when unknown."),
        "definition": DEFINITION,
        "members": _page_of(MEMBER, "The members of definition, as a page (an empty page when definition is null)."),
    },
}

CODEVIEW = {
    "type": ["object", "null"],
    "required": ["guid", "age", "pdb_path", "pdb_name", "symbol_server_key"],
    "description": "The image's CodeView (RSDS) debug record, which names the PDB a debugger loads for it, or null "
                   "when the image has none.",
    "properties": {
        "guid": dict(GUID_TEXT, description="The GUID the PDB must carry (pdb-export.parse_pdb guid), upper case."),
        "age": dict(COUNT, description="The age the record names (compare the ages pdb-export.parse_pdb reports)."),
        "pdb_path": dict(NULLABLE_STR, description="The PDB path the linker recorded, or null when empty."),
        "pdb_name": dict(NULLABLE_STR, description="The file name part of pdb_path, the name debuggers look the PDB "
                         "up by, or null when empty."),
        "symbol_server_key": {"type": "string", "pattern": "^[0-9A-F]{33,40}$",
                              "description": "The symbol-server directory key: the GUID as 32 upper-case hex digits, "
                              "then the age in hex (a symbol store keeps the PDB under <pdb_name>/<key>/)."},
    },
}

IDENTIFY_DATA = {
    "type": "object",
    "required": ["file", "machine", "pe32_plus", "image_base", "timestamp", "codeview", "section_count", "sections"],
    "properties": {
        "file": FILE_INFO,
        "machine": dict(MACHINE, description="The COFF header's machine type."),
        "pe32_plus": {"type": "boolean", "description": "True for a PE32+ (64-bit) optional header."},
        "image_base": dict(HEX, description="The preferred image base of the optional header."),
        "timestamp": dict(COUNT, description="The COFF header's TimeDateStamp (Unix seconds; reproducible builds "
                          "store a hash here instead)."),
        "codeview": CODEVIEW,
        "section_count": dict(COUNT, description="Sections of the image."),
        "sections": {"type": "array", "maxItems": MAX_SECTIONS, "items": IMAGE_SECTION,
                     "description": f"The image's section headers (at most {MAX_SECTIONS}: the core refuses more)."},
    },
}


def _list_data(key: str, item: Dict[str, Any], count: str, what: str) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": ["file", "count", key],
        "properties": {
            "file": FILE_INFO,
            "count": dict(COUNT, description=count),
            key: _page_of(item, what),
        },
    }


FUNCTIONS_DATA = _list_data("functions", FUNCTION, "Functions in the PDB, before the name filter.",
                            "Functions sorted by RVA (unknown RVAs last), then by name, as a page.")
VARIABLES_DATA = _list_data("variables", VARIABLE, "Global and static variables in the PDB, before the name filter.",
                            "Variables sorted by RVA (unknown RVAs last), then by name, as a page.")
PUBLICS_DATA = _list_data("publics", PUBLIC, "Public symbols in the PDB, before the name filter.",
                          "Public symbols sorted by RVA (unknown RVAs last), then by name, as a page.")
TYPES_DATA = _list_data("types", TYPE_ITEM, "Type definitions in the PDB, before the name filter.",
                        "Definitions of structures, classes, interfaces, unions and enumerations sorted by name, then "
                        "by type index, as a page.")
TYPEDEFS_DATA = _list_data("typedefs", TYPEDEF_ITEM, "Typedef names in the PDB, before the name filter.",
                           "Typedef names sorted by name, as a page.")

# ---------------------------------------------------------------------------
# input schema fragments
# ---------------------------------------------------------------------------

PDB_PATH_SCHEMA = dict(PATH_SCHEMA, description=PATH_SCHEMA["description"] + " The PDB file (MSF 7.0, as every "
                       "linker since Visual C++ 7.0 writes it).")
NAME_FILTER_SCHEMA = {
    "type": "string",
    "minLength": 1,
    "maxLength": 256,
    "description": "Keep only the items whose name contains this text (case-insensitive).",
}


def _list_input(what: str, default: int) -> Dict[str, Any]:
    return object_schema(
        {
            "path": dict(PDB_PATH_SCHEMA),
            "name_contains": dict(NAME_FILTER_SCHEMA),
            "offset": offset_schema(f"Index of the first {what} to return."),
            "limit": limit_schema(default, 1000, f"Most {what}s to return (default {default})."),
        },
        ["path"],
    )


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _file_info(ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    return {"name": binary.name, "size": binary.size, "sha256": binary.sha256}


def _machine(value: int) -> Dict[str, Any]:
    return {"value": f"0x{value:04x}", "name": MACHINE_NAMES.get(value)}


def _guid(value: Any) -> str:
    return str(value).upper()


def _needle(args: Dict[str, Any]) -> Optional[str]:
    text = args.get("name_contains")
    return text.casefold() if text else None


def _matches(needle: Optional[str], name: str) -> bool:
    return needle is None or needle in name.casefold()


def _rva(value: Optional[int]) -> Optional[str]:
    return hex_address(value) if value is not None else None


def _tag_kinds(cv: Any) -> Dict[int, str]:
    """TAG_KINDS by the CodeView leaf kinds of pdb_export.core.codeview (cv.TAG_LEAVES)."""
    return {cv.LF_STRUCTURE: "struct", cv.LF_CLASS: "class", cv.LF_INTERFACE: "interface", cv.LF_UNION: "union",
            cv.LF_ENUM: "enum"}


def _member_kinds(cv: Any) -> Dict[int, str]:
    """MEMBER_KINDS by the field-list leaf kinds the reader decodes (every one but the LF_INDEX continuation)."""
    return {cv.LF_MEMBER: "member", cv.LF_BCLASS: "base_class", cv.LF_VBCLASS: "virtual_base_class",
            cv.LF_IVBCLASS: "indirect_virtual_base_class", cv.LF_VFUNCTAB: "vfunctab",
            cv.LF_STMEMBER: "static_member", cv.LF_ONEMETHOD: "method", cv.LF_METHOD: "overloaded_method",
            cv.LF_NESTTYPE: "nested_type", cv.LF_ENUMERATE: "enumerator"}


def _record_kinds(cv: Any) -> Dict[int, str]:
    """What decode_type calls the type records that are not structures, unions or enumerations."""
    return {cv.LF_POINTER: "pointer", cv.LF_MODIFIER: "modifier", cv.LF_ARRAY: "array", cv.LF_PROCEDURE: "function",
            cv.LF_MFUNCTION: "function", cv.LF_BITFIELD: "bitfield"}


class _Reader:
    """One parsed PDB and the core modules a call uses (imported lazily through the contract)."""

    def __init__(self, ctx: CallContext) -> None:
        self.ctx = ctx
        self.core = ctx.import_core(PLUGIN_ID, PACKAGE)
        self.cv = ctx.import_core(PLUGIN_ID, PACKAGE, "codeview")
        msf = ctx.import_core(PLUGIN_ID, PACKAGE, "msf")
        binary = ctx.binary
        self.name = binary.name
        if binary.size == 0:
            raise UnsupportedBinaryError(f"{binary.name} is empty: it is not a PDB file")
        if not binary.data.startswith(msf.MSF_MAGIC):
            if binary.data.startswith(PDB20_SIGNATURE):
                raise UnsupportedBinaryError(f"{binary.name} is a PDB in the MSF 2.0 format of Visual C++ 6.0 and "
                                             "earlier, which the reader does not read (it reads MSF 7.0)")
            raise UnsupportedBinaryError(f"{binary.name} is not a PDB file: it does not start with the MSF 7.0 "
                                         f"signature (it is {binary.format!r} data)")
        ctx.require_document(binary, "PDB files")  # the reader holds every record of the file in memory
        try:
            self.pdb = self.core.read_pdb(binary.data)
        except self.core.ParseError as exc:
            raise AnalysisError(f"{binary.name} is an MSF 7.0 file, but its PDB streams cannot be read: "
                                f"{exc}") from None
        ctx.check()

    def answer(self, build: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
        """``build()`` with the reader's errors translated, and its budget cuts reported."""
        try:
            data = build()
        except self.core.ParseError as exc:  # a query hit data the parse accepted but the query cannot handle
            raise AnalysisError(f"the PDB reader could not answer a query about {self.name}: {exc}; the file is "
                                "probably damaged") from None
        cuts = list(self.pdb.budget.cuts)
        if cuts:
            self.ctx.mark_truncated(f"the PDB reader's work budget for {self.name} ran out in {', '.join(cuts)}: those "
                                    "results are incomplete (counts are at least the numbers shown, and type text "
                                    "past the budget reads '...')")
        return data

    def text(self, index: int) -> Optional[str]:
        """C-like text of a type index (null for "no type")."""
        if index == self.cv.T_NOTYPE:
            return None
        return self.pdb.type_text(index)

    def index(self, index: int) -> Optional[str]:
        return None if index == self.cv.T_NOTYPE else hex_address(index)

    def size_of(self, index: int) -> Optional[int]:
        """Size of a type in bytes (null when the reader knows none: void, a function type, a missing record)."""
        size = self.pdb.type_size(index)
        return self.count(size, "type sizes") if size else None

    def count(self, value: Any, what: str) -> Optional[int]:
        """A size or offset read from the file, or null (with a warning) when it is outside 0 .. 2**53-1."""
        if 0 <= value <= SAFE_INTEGER:
            return value
        self.ctx.warn(f"some {what} in {self.name} are outside 0 to 2**53-1 (corrupt data) and are reported as null")
        return None

    def definitions(self) -> List[Any]:
        """Every definition (not a forward reference) of a structure, class, interface, union or enumeration.

        The type records the reader's find_type indexes by name, in type-stream order; several may share a name
        (unnamed types share a placeholder), and find_type finds the first.
        """
        cv = self.cv
        found = []
        for position, record in enumerate(self.pdb.tpi.records):
            if position % CHECK_EVERY == 0:
                self.ctx.check()
            fields = record.fields
            if record.kind in cv.TAG_LEAVES and fields is not None and not fields["properties"] & cv.PROP_FWDREF:
                found.append(record)
        return found

    def definition_of(self, index: int) -> Any:
        """The definition behind a type index (itself, or the definition of a forward reference), or None."""
        record = self.pdb.type_record(self.pdb.resolve(index))
        if record is None or record.kind not in self.cv.TAG_LEAVES or record.fields is None:
            return None
        return None if record.fields["properties"] & self.cv.PROP_FWDREF else record

    def tag_size(self, record: Any) -> Optional[int]:
        """Size of a definition: the record's own size, or for an enumeration the size of its underlying type."""
        if record.kind == self.cv.LF_ENUM:
            return self.size_of(record.index)
        return self.count(record.fields["size"], "type sizes")

    def describe_definition(self, record: Any) -> Dict[str, Any]:
        fields = record.fields
        return {
            "name": fields["name"],
            "kind": _tag_kinds(self.cv)[record.kind],
            "type_index": hex_address(record.index),
            "member_count": fields["count"],
            "underlying": self.text(fields["underlying"]) if record.kind == self.cv.LF_ENUM else None,
        }

    def member(self, member: Any, kinds: Dict[int, str]) -> Dict[str, Any]:
        """One field-list entry: a data member, base class, method, nested type or enumerator."""
        cv = self.cv
        if member.kind == cv.LF_ENUMERATE:
            value = member.value
            if not -SAFE_INTEGER <= value <= SAFE_INTEGER:
                self.ctx.warn("some enumerator values are beyond the range JSON holds exactly (+-(2**53-1)); they are "
                              "returned as decimal strings")
                value = str(value)
            return {"kind": "enumerator", "name": member.name, "offset": None, "type": None, "bit_position": None,
                    "bit_size": None, "value": value}
        member_type = member.type_index
        bit_position = bit_size = None
        bitfield = self.pdb.type_record(member_type)
        if bitfield is not None and bitfield.kind == cv.LF_BITFIELD and bitfield.fields is not None:
            bit_position, bit_size = bitfield.fields["position"], bitfield.fields["length"]
            member_type = bitfield.fields["type"]
        offset = member.offset
        return {
            "kind": kinds[member.kind],
            "name": member.name,
            "offset": None if offset is None else self.count(offset, "member offsets"),
            "type": self.text(member_type),
            "bit_position": bit_position,
            "bit_size": bit_size,
            "value": None,
        }


# ---------------------------------------------------------------------------
# pdb-export.parse_pdb
# ---------------------------------------------------------------------------


def _parse_pdb(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    reader = _Reader(ctx)

    def build() -> Dict[str, Any]:
        pdb = reader.pdb
        info = pdb.info
        refs = pdb.procedure_refs()
        features = info.features
        if len(features) > MAX_FEATURES:
            ctx.mark_truncated(f"the info stream of {reader.name} holds {len(features)} feature codes; the first "
                               f"{MAX_FEATURES} are listed")
        sections = pdb.section_headers
        if len(sections) > MAX_SECTIONS:
            ctx.mark_truncated(f"{reader.name} copies {len(sections)} section headers; the first {MAX_SECTIONS} are "
                               "listed (section_count is complete)")
        counts = {
            "modules": len(pdb.dbi.modules),
            "functions": len(pdb.functions()),
            "variables": len(pdb.data()),
            "publics": len(pdb.publics),
            "types": len(reader.definitions()),
            "typedefs": len(pdb.typedefs()),
            "type_records": len(pdb.tpi.records),
            "id_records": len(pdb.ipi.records),
            "procedure_refs": len(refs),
            "unresolved_procedure_refs": sum(1 for ref in refs if ref["target"] is None),
        }
        if counts["unresolved_procedure_refs"]:
            ctx.warn(f"{counts['unresolved_procedure_refs']} procedure reference(s) of {reader.name} point at no "
                     "function record; debuggers cannot follow them")
        return {
            "file": _file_info(ctx),
            "msf": {"block_size": pdb.msf.block_size, "blocks": pdb.msf.num_blocks, "streams": len(pdb.msf.streams)},
            "guid": _guid(info.guid),
            "age": info.age,
            "dbi_age": pdb.dbi.age,
            "signature": info.signature,
            "version": info.version,
            "machine": _machine(pdb.dbi.machine),
            "named_streams": [{"name": name, "stream": stream} for name, stream in sorted(info.named_streams.items())],
            "features": [{"code": code, "name": FEATURE_NAMES.get(code)} for code in features[:MAX_FEATURES]],
            "counts": counts,
            "section_count": len(sections),
            "sections": [
                {"name": section.name, "virtual_address": hex_address(section.virtual_address),
                 "virtual_size": section.virtual_size, "characteristics": hex_address(section.characteristics)}
                for section in sections[:MAX_SECTIONS]
            ],
            "budget_cuts": list(pdb.budget.cuts),
        }

    return reader.answer(build)


# ---------------------------------------------------------------------------
# pdb-export.list_functions / list_variables / list_publics
# ---------------------------------------------------------------------------


def _list_functions(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    reader = _Reader(ctx)
    cv = reader.cv
    no_type = cv.simple_type_name(cv.T_NOTYPE)  # the reader's text of a parameter record without a type

    def function(row: Dict[str, Any]) -> Dict[str, Any]:
        params = row["params"]
        if len(params) > MAX_PARAMETERS:
            ctx.mark_truncated(f"parameter lists are cut to their first {MAX_PARAMETERS} entries (param_count is "
                               "complete)")
        return {
            "name": row["name"],
            "rva": _rva(row["rva"]),
            "length": row["length"],
            "type": reader.text(row["type_index"]),
            "type_index": reader.index(row["type_index"]),
            "param_count": len(params),
            "params": [{"name": name, "type": None if text == no_type else text}
                       for name, text in params[:MAX_PARAMETERS]],
            "local": bool(row["local"]),
            "noreturn": bool(row["flags"] & cv.PROC_NEVER_RETURNS),
            "flags": hex_address(row["flags"]),
        }

    def build() -> Dict[str, Any]:
        rows = reader.pdb.functions()
        needle = _needle(args)
        page = ctx.page([row for row in rows if _matches(needle, row["name"])], args["offset"], args["limit"])
        page["items"] = [function(row) for row in page["items"]]
        return {"file": _file_info(ctx), "count": len(rows), "functions": page}

    return reader.answer(build)


def _list_variables(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    reader = _Reader(ctx)

    def build() -> Dict[str, Any]:
        rows = reader.pdb.data()
        needle = _needle(args)
        page = ctx.page([row for row in rows if _matches(needle, row["name"])], args["offset"], args["limit"])
        page["items"] = [
            {"name": row["name"], "rva": _rva(row["rva"]), "type": reader.text(row["type_index"]),
             "type_index": reader.index(row["type_index"]), "local": bool(row["local"])}
            for row in page["items"]
        ]
        return {"file": _file_info(ctx), "count": len(rows), "variables": page}

    return reader.answer(build)


def _list_publics(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    reader = _Reader(ctx)

    def build() -> Dict[str, Any]:
        publics = reader.pdb.publics
        needle = _needle(args)
        selected = sorted((item for item in publics if _matches(needle, item.name)),
                          key=lambda item: (item.rva is None, item.rva or 0, item.name))
        page = ctx.page(selected, args["offset"], args["limit"])
        page["items"] = [
            {"name": item.name, "rva": _rva(item.rva), "section": item.segment, "offset": hex_address(item.offset),
             "function": bool(item.is_function), "flags": hex_address(item.flags)}
            for item in page["items"]
        ]
        return {"file": _file_info(ctx), "count": len(publics), "publics": page}

    return reader.answer(build)


# ---------------------------------------------------------------------------
# pdb-export.list_types / list_typedefs
# ---------------------------------------------------------------------------


def _list_types(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    reader = _Reader(ctx)

    def build() -> Dict[str, Any]:
        definitions = reader.definitions()
        kinds = _tag_kinds(reader.cv)
        needle = _needle(args)
        selected = sorted((record for record in definitions if _matches(needle, record.fields["name"])),
                          key=lambda record: (record.fields["name"], record.index))
        page = ctx.page(selected, args["offset"], args["limit"])
        page["items"] = [
            {"name": record.fields["name"], "kind": kinds[record.kind], "type_index": hex_address(record.index),
             "size": reader.tag_size(record), "member_count": record.fields["count"]}
            for record in page["items"]
        ]
        return {"file": _file_info(ctx), "count": len(definitions), "types": page}

    return reader.answer(build)


def _list_typedefs(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    reader = _Reader(ctx)

    def build() -> Dict[str, Any]:
        typedefs = reader.pdb.typedefs()
        needle = _needle(args)
        page = ctx.page(sorted(name for name in typedefs if _matches(needle, name)), args["offset"], args["limit"])
        page["items"] = [
            {"name": name, "type_index": reader.index(typedefs[name]), "type": reader.text(typedefs[name]),
             "size": reader.size_of(typedefs[name])}
            for name in page["items"]
        ]
        return {"file": _file_info(ctx), "count": len(typedefs), "typedefs": page}

    return reader.answer(build)


# ---------------------------------------------------------------------------
# pdb-export.decode_type
# ---------------------------------------------------------------------------


def _type_index_argument(value: Any) -> int:
    index = parse_address(value, "type_index")
    if index > MAX_TYPE_INDEX:
        raise InputError(f"type_index {hex_address(index)} is not a type index: type indices are 32-bit")
    return index


def _index_kind(reader: _Reader, index: int) -> str:
    """What the type at ``index`` (a built-in type or an existing record) is, before a forward reference is resolved."""
    cv = reader.cv
    if index < cv.FIRST_TYPE_INDEX:
        return "basic" if (index >> 8) & 0xF == cv.MODE_DIRECT else "pointer"
    kinds = _record_kinds(cv)
    kinds.update(_tag_kinds(cv))
    return kinds.get(reader.pdb.type_record(index).kind, "other")


def _decode_type(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    name = args.get("name")
    raw_index = args.get("type_index")
    if (name is None) == (raw_index is None):
        raise InputError("give exactly one of name (a type or typedef name) and type_index")
    wanted = None if raw_index is None else _type_index_argument(raw_index)
    reader = _Reader(ctx)

    def build() -> Dict[str, Any]:
        pdb, cv = reader.pdb, reader.cv
        if name is not None:
            record = pdb.find_type(name)
            if record is not None:
                index, kind = record.index, _tag_kinds(cv)[record.kind]
            else:
                typedefs = pdb.typedefs()
                if name not in typedefs:
                    raise InputError(f"{reader.name} defines no structure, class, interface, union, enumeration or "
                                     f"typedef named {name!r} (pdb-export.list_types and pdb-export.list_typedefs list "
                                     "the names; a type the PDB only declares has no definition)",
                                     details={"name": name})
                index, kind = typedefs[name], "typedef"
            shown = name
        else:
            index = wanted
            own = pdb.type_record(index)
            known = cv.simple_type_name(index) if index < cv.FIRST_TYPE_INDEX else own
            if index == cv.T_NOTYPE or known is None:
                begin, end = pdb.tpi.index_begin, pdb.tpi.index_end
                held = (f"its type records are {hex_address(begin)} to {hex_address(end - 1)}" if end > begin
                        else "it holds no type records")
                raise InputError(f"{hex_address(index)} is not a type index of {reader.name}: {held}, and the built-in "
                                 "types are below 0x1000", details={"type_index": hex_address(index)})
            kind = _index_kind(reader, index)
            named = own is not None and own.kind in cv.TAG_LEAVES and own.fields is not None
            shown = own.fields["name"] if named else None
        definition = reader.definition_of(index)
        if definition is None and kind in TAG_KINDS:
            ctx.warn(f"{reader.name} only declares {pdb.type_text(index)}: it holds no definition with its members")
        if definition is not None:
            size = reader.tag_size(definition)
            entries = pdb.field_list(definition.fields["field"])
        else:
            size = reader.size_of(index)
            entries = []
        page = ctx.page(entries, args["offset"], args["limit"])
        kinds = _member_kinds(cv)
        page["items"] = [reader.member(member, kinds) for member in page["items"]]
        return {
            "file": _file_info(ctx),
            "name": shown,
            "kind": kind,
            "type_index": reader.index(index),
            "type": reader.text(index),
            "size": size,
            "definition": reader.describe_definition(definition) if definition is not None else None,
            "members": page,
        }

    return reader.answer(build)


# ---------------------------------------------------------------------------
# pdb-export.identify_image
# ---------------------------------------------------------------------------


def _identify_image(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    binary.require_format("pe")  # MZ without a PE header, ELF, Mach-O, raw data: no CodeView record to read
    identity = ctx.import_core(PLUGIN_ID, PACKAGE, "identity")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")  # the core's ParseError
    data = binary.data

    def read(offset: int, length: int) -> bytes:
        return data[offset:offset + length]

    try:
        image = identity.read_pe_image(read, len(data))
    except errors.ParseError as exc:
        raise AnalysisError(f"{binary.name} has a PE signature but its headers cannot be parsed: {exc}") from None
    if image is None:  # the loader's sniff and the core disagree about the header: treat it as malformed
        raise AnalysisError(f"{binary.name} looks like a PE image, but the core found no PE header in it")
    warnings = []
    record = image.identity.codeview
    codeview = None
    if record is None:
        warnings.append(f"{binary.name} has no CodeView (RSDS) debug record (an older NB10 record is not read): no "
                        "PDB can be matched to it by GUID and age")
    else:
        codeview = {
            "guid": _guid(record.guid),
            "age": record.age,
            "pdb_path": record.pdb_path or None,
            "pdb_name": record.pdb_name or None,
            "symbol_server_key": record.symbol_store_key,
        }
    sections = image.sections
    return ToolResult(
        {
            "file": _file_info(ctx),
            "machine": _machine(image.identity.machine),
            "pe32_plus": bool(image.identity.pe32_plus),
            "image_base": hex_address(image.image_base),
            "timestamp": image.timestamp,
            "codeview": codeview,
            "section_count": len(sections),
            "sections": [
                {"name": section.name, "virtual_address": hex_address(section.virtual_address),
                 "virtual_size": section.virtual_size, "raw_size": section.raw_size,
                 "characteristics": hex_address(section.characteristics)}
                for section in sections
            ],
        },
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

_LIMIT_NOTE = ("PDB files larger than BN_ORCH_MAX_DOCUMENT_BYTES (default 16 MiB) are refused with limit_exceeded: "
               "the reader holds every record in memory. The reader checks a PDB's hash tables strictly and refuses "
               "some files that debuggers accept, some of Microsoft's public PDBs among them (analysis_failed).")

TOOLS = [
    define_tool(
        name="pdb-export.parse_pdb",
        title="Parse a PDB file's identity, sections and symbol counts",
        description=(
            "Read a PDB file (MSF 7.0: what PDB Export writes, and what Microsoft's and LLVM's linkers write) with "
            "the plugin's bounds-checked reader and summarize it: the GUID and ages a debugger matches against an "
            "image's CodeView record (compare pdb-export.identify_image), the machine type, the named streams and "
            "feature codes, the copy of the image's section headers, and how many functions, variables, public "
            "symbols, type definitions, typedef names and procedure references it holds. The list tools of this "
            "plugin page through each of them. " + _LIMIT_NOTE
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema({"path": dict(PDB_PATH_SCHEMA)}, ["path"]),
        impl=_parse_pdb,
        data_schema=PARSE_DATA,
    ),
    define_tool(
        name="pdb-export.list_functions",
        title="List the functions of a PDB file with their prototypes",
        description=(
            "List the function records of a PDB file, sorted by RVA: each function's name, RVA, length, C-like "
            "prototype text and type index, its parameter records (name and type), whether it is file-static and "
            "whether it returns. A public-symbols-only PDB (such as Microsoft's public symbols) holds few or none: "
            "use pdb-export.list_publics there. Filter by name and page through the list. " + _LIMIT_NOTE
        ),
        requirement=RAW_BYTES,
        input_schema=_list_input("function", 100),
        impl=_list_functions,
        data_schema=FUNCTIONS_DATA,
    ),
    define_tool(
        name="pdb-export.list_variables",
        title="List the global variables of a PDB file",
        description=(
            "List the global and static variable records of a PDB file, sorted by RVA: each variable's name, RVA, "
            "C-like type text and type index, and whether it is file-static. Filter by name and page through the "
            "list. " + _LIMIT_NOTE
        ),
        requirement=RAW_BYTES,
        input_schema=_list_input("variable", 100),
        impl=_list_variables,
        data_schema=VARIABLES_DATA,
    ),
    define_tool(
        name="pdb-export.list_publics",
        title="List the public symbols of a PDB file",
        description=(
            "List the public symbols of a PDB file, sorted by RVA: each symbol's name (C++ names keep their "
            "decoration), RVA, section number and offset, and whether it marks code or a function. Every PDB has "
            "them, Microsoft's public symbols included. Filter by name and page through the list. " + _LIMIT_NOTE
        ),
        requirement=RAW_BYTES,
        input_schema=_list_input("public symbol", 100),
        impl=_list_publics,
        data_schema=PUBLICS_DATA,
    ),
    define_tool(
        name="pdb-export.list_types",
        title="List the structures, unions and enumerations of a PDB file",
        description=(
            "List the definitions of structures, classes, interfaces, unions and enumerations in a PDB file's type "
            "stream (forward references are left out), sorted by name: each one's kind, type index, size and the "
            "number of members its record declares. Decode one with pdb-export.decode_type. Filter by name and page "
            "through the list. " + _LIMIT_NOTE
        ),
        requirement=RAW_BYTES,
        input_schema=_list_input("type", 100),
        impl=_list_types,
        data_schema=TYPES_DATA,
    ),
    define_tool(
        name="pdb-export.list_typedefs",
        title="List the typedef names of a PDB file",
        description=(
            "List the typedef names (S_UDT records) of a PDB file, sorted by name: what type each one names (C-like "
            "text and type index) and its size. Debuggers find a type by such a name (dt module!Name). Filter by "
            "name and page through the list. " + _LIMIT_NOTE
        ),
        requirement=RAW_BYTES,
        input_schema=_list_input("typedef name", 100),
        impl=_list_typedefs,
        data_schema=TYPEDEFS_DATA,
    ),
    define_tool(
        name="pdb-export.decode_type",
        title="Decode a PDB type's members, bit-fields or enumerators",
        description=(
            "Decode one type of a PDB file, given by name (a structure, class, union or enumeration name from "
            "pdb-export.list_types, or a typedef name from pdb-export.list_typedefs) or by type_index (from any "
            "list): what it is, its C-like text and size, and, for a structure, class, union or enumeration (or a "
            "typedef or forward reference that names one), the definition's members as a page: data members with "
            "their offsets, types and bit-fields, base classes, methods and nested types, or enumerators with their "
            "values. A name finds the first definition with that name, as debuggers do; type_index picks one when "
            "several share a name. " + _LIMIT_NOTE
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PDB_PATH_SCHEMA),
                "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS,
                         "description": "Name of a structure, class, union or enumeration, or a typedef name. Give "
                         "either name or type_index."},
                "type_index": {"type": ["integer", "string"], "minimum": 0, "maximum": MAX_TYPE_INDEX,
                               "pattern": "^(0[xX][0-9a-fA-F]{1,8}|[0-9]{1,10})$",
                               "description": "A type index, as an integer or a decimal or 0x hex string (for example "
                               "0x1009 from a list's type_index). Give either name or type_index."},
                "offset": offset_schema("Index of the first member to return."),
                "limit": limit_schema(200, 2000, "Most members to return (default 200)."),
            },
            ["path"],
        ),
        impl=_decode_type,
        data_schema=DECODE_DATA,
    ),
    define_tool(
        name="pdb-export.identify_image",
        title="Identify the PDB a PE image expects",
        description=(
            "Read a PE image's identity as PDB Export does before it writes a matched PDB: the machine type, PE32 or "
            "PE32+, the image base, the COFF time stamp, the section headers, and the CodeView (RSDS) debug record "
            "that names the PDB a debugger loads for the image (its GUID, age, PDB path and file name, and the "
            "symbol-server key). Compare guid and age with pdb-export.parse_pdb on a PDB to see whether they belong "
            "together. An image without a CodeView record gets codeview null and a warning."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {"path": dict(PATH_SCHEMA, description=PATH_SCHEMA["description"] + " The PE image (EXE, DLL or SYS).")},
            ["path"],
        ),
        impl=_identify_image,
        data_schema=IDENTIFY_DATA,
    ),
]
