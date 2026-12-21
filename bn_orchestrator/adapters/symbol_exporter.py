"""Adapter for the symbol-exporter plugin (Symbol Exporter).

Five tools, each wrapping the plugin's pure-stdlib core exactly as the plugin's
own Binary Ninja glue (``symbol_exporter/bn_adapter.py``) uses it:

* ``symbol-exporter.identify`` (raw_bytes) -- ``core.identity.read_identity``:
  the GNU build-id, PE CodeView GUID/age or Mach-O UUID a debugger matches a
  separate symbol file against.
* ``symbol-exporter.list_symbols`` (raw_bytes) -- ``core.symbol_reader.read_symbol_file``:
  the ``.symtab`` of an ELF file merged with its DWARF (an exported symbol
  file, or any unstripped ELF binary).
* ``symbol-exporter.parse_map`` (raw_bytes) -- ``core.map_writer.parse_linker_map``
  and ``symbols_from_map``: an MSVC- or IDA-style linker map.
* ``symbol-exporter.verify_script`` (none) -- ``core.script_gen.check_script``:
  validate a GDB/LLDB loader script against the safe command subset.
* ``symbol-exporter.compute_export`` (bn_analysis) -- the plugin's export
  pipeline (``normalize_symbols``, ``plan_sections``, ``chunk_symbols``,
  ``mapping_symbols``, ``write_dwarf``/``write_elf_symtab``,
  ``write_linker_map``, ``gdb_script``, ``lldb_script``) fed with functions,
  data variables, sections and types the caller obtained from Binary Ninja.
  The symbol file is reported by size, SHA-256 and a read-back check, never
  written or returned in bulk.
"""

from __future__ import annotations

import dataclasses
import hashlib
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..errors import AnalysisError, InputError, InternalError, UnsupportedBinaryError
from ..loader import sniff_format
from .base import (
    BN_ANALYSIS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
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

PLUGIN_ID = "symbol-exporter"
PACKAGE = "symbol_exporter"

MAX_SAFE_INT = (1 << 53) - 1
#: Sections listed in one answer (ELF files may have up to 65536; the rest is summarised and marked truncated).
MAX_LISTED_SECTIONS = 1024
#: Skipped-entry descriptions kept in compute_export (the total is always reported).
MAX_SKIP_DETAILS = 50
#: Characters of generated text (linker map, scripts) returned inline.
MAX_TEXT_CHARS = 16384
#: Symbol files / variables echoed by verify_script.
MAX_SCRIPT_ITEMS = 64
#: Longest script verify_script accepts (the core accepts up to 64 Mi characters).
MAX_SCRIPT_CHARS = 1_000_000
#: Bounds of the caller-supplied Binary Ninja data (what a model can relay; far below the core's limits).
MAX_FUNCTIONS = 20_000
MAX_DATA_VARIABLES = 20_000
MAX_INPUT_SECTIONS = 4096
MAX_TYPES = 4000
MAX_RANGES = 64
MAX_PARAMETERS = 64
MAX_MEMBERS = 512
MAX_ENUMERATORS = 1024
MAX_SCOPE = 16
MAX_NAME_CHARS = 4096
MAX_VERIFY_LIMIT = 1000  # core.script_gen.MAX_VERIFY_LIMIT is 100_000; scripts stay readable below 1000

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
INT_OR_NULL = {"type": ["integer", "null"], "minimum": 0}
STR_OR_NULL = {"type": ["string", "null"]}
PAGE = {"type": "object", "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]}
TEXT_ARTIFACT = {
    "type": "object",
    "required": ["size", "sha256", "lines", "text", "truncated"],
    "properties": {
        "size": {"type": "integer", "minimum": 0},
        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "lines": {"type": "integer", "minimum": 0},
        "text": {"type": "string", "maxLength": MAX_TEXT_CHARS},
        "truncated": {"type": "boolean"},
    },
}
#: The file-identity object returned by identify / list_symbols / parse_map.
FILE_SCHEMA = {
    "type": "object",
    "required": ["name", "size", "sha256"],
    "properties": {
        "name": {"type": "string", "description": "File name of the analysed file."},
        "size": {"type": "integer", "minimum": 0, "description": "File size in bytes."},
        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "SHA-256 of the file (hex)."},
    },
}


def _page_of(item: Dict[str, Any]) -> Dict[str, Any]:
    """The envelope page shape with its ``items`` element schema documented."""
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {"items": {"type": "array", "items": item}, "total": {"type": "integer", "minimum": 0}},
    }


_PARAMETER_OUT = {
    "type": "object",
    "required": ["name", "type"],
    "properties": {
        "name": dict(STR_OR_NULL, description="Parameter name, or null when unknown."),
        "type": dict(STR_OR_NULL, description="Parameter type name (an analysis.types entry), or null."),
    },
}
_RANGE_OUT = {
    "type": "object",
    "required": ["start", "size"],
    "properties": {
        "start": dict(HEX, description="Range start address."),
        "size": dict(INT_OR_NULL, description="Range size in bytes (null above 2**53-1)."),
    },
}
#: One exported/listed symbol (symbol_reader Symbol); shared by list_symbols and compute_export (the latter
#: adds ``section``).
SYMBOL_ITEM = {
    "type": "object",
    "required": ["name", "address", "size", "kind", "binding", "thumb", "type", "alias", "scope",
                 "linkage_name", "parameters", "variadic", "noreturn", "ranges"],
    "properties": {
        "name": {"type": "string", "description": "Symbol name (raw / mangled as supplied)."},
        "address": dict(HEX, description="Absolute symbol address."),
        "size": dict(INT_OR_NULL, description="Symbol size in bytes (null above 2**53-1)."),
        "kind": {"enum": ["function", "object", "label"],
                 "description": "function (ELF FUNC), object (OBJECT) or label (untyped NOTYPE)."},
        "binding": {"enum": ["global", "local", "weak"], "description": "ELF symbol binding."},
        "thumb": {"type": "boolean", "description": "ARM Thumb function (bit 0 of the ELF value is set)."},
        "type": dict(STR_OR_NULL, description="Type name (return type or object type), or null."),
        "alias": {"type": "boolean",
                  "description": "An extra name at the same address: an ELF symbol-table entry only, no DWARF."},
        "scope": {"type": "array", "items": {"type": "string"},
                  "description": "Enclosing namespaces/classes, outermost first."},
        "linkage_name": dict(STR_OR_NULL, description="Mangled name (DW_AT_linkage_name), or null."),
        "parameters": {"type": ["array", "null"], "items": _PARAMETER_OUT,
                       "description": "Prototype parameters in order, or null when the prototype is unknown."},
        "variadic": {"type": "boolean", "description": "Trailing ... in the prototype."},
        "noreturn": {"type": "boolean", "description": "The function cannot return."},
        "ranges": {"type": "array", "items": _RANGE_OUT,
                   "description": "Merged address ranges of a function split into chunks (empty otherwise)."},
        "section": dict(STR_OR_NULL,
                        description="Name of the section the symbol falls in (present only for compute_export)."),
    },
}

_ELF_TYPES = {0: "none", 1: "relocatable", 2: "executable", 3: "shared", 4: "core"}
_SECTION_TYPES = {0: "null", 1: "progbits", 2: "symtab", 3: "strtab", 4: "rela", 5: "hash", 6: "dynamic", 7: "note",
                  8: "nobits", 9: "rel", 11: "dynsym", 14: "init_array", 15: "fini_array", 18: "symtab_shndx"}
_KINDS = {"FUNC": "function", "OBJECT": "object", "NOTYPE": "label"}
_KIND_FILTERS = ("all", "function", "object", "label")
_LINE_RE = re.compile(r"^line (\d+)")
_UNSAFE_FILE_CHARS = re.compile(r"[^A-Za-z0-9._-]")
#: An enumeration constant written as text: signed decimal or 0x hex (the schema bounds its digits).
ENUM_VALUE_PATTERN = r"^-?(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$"
_PATH_SPLIT = re.compile(r"[\\/]")


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

class _Ints:
    """Integers from untrusted data as JSON-safe values: ``None`` (with one warning) above 2**53-1."""

    def __init__(self, ctx: CallContext) -> None:
        self.ctx = ctx

    def __call__(self, value: int) -> Optional[int]:
        if value > MAX_SAFE_INT:
            self.ctx.warn("some sizes or offsets exceed 2**53-1 and are reported as null")
            return None
        return value


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _guid_text(guid: bytes) -> str:
    text = guid.hex().upper()
    return f"{text[:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:32]}"


def _clip_text(text: str) -> Tuple[str, bool]:
    """At most MAX_TEXT_CHARS characters, cut at a line boundary when possible."""
    if len(text) <= MAX_TEXT_CHARS:
        return text, False
    cut = text.rfind("\n", 0, MAX_TEXT_CHARS)
    return text[: cut + 1 if cut > 0 else MAX_TEXT_CHARS], True


def _text_artifact(text: str) -> Dict[str, Any]:
    encoded = text.encode("utf-8")
    shown, truncated = _clip_text(text)
    return {"size": len(encoded), "sha256": _sha256(encoded), "lines": text.count("\n"), "text": shown,
            "truncated": truncated}


def _flags_text(flags: int) -> str:
    """ELF section flags as ``A``/``W``/``X`` letters (``-`` for none)."""
    letters = "".join(letter for bit, letter in ((0x2, "A"), (0x1, "W"), (0x4, "X")) if flags & bit)
    return letters or "-"


def _name_filter(args: Dict[str, Any]) -> Optional[str]:
    needle = args.get("name_contains")
    return needle.lower() if needle else None


# ---------------------------------------------------------------------------
# symbol-exporter.identify (raw_bytes)
# ---------------------------------------------------------------------------

IDENTIFY_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "format", "matchable", "uuid", "uuid_hex", "gdb_build_id", "gdb_build_id_path", "codeview",
                 "elf"],
    "properties": {
        "file": FILE_SCHEMA,
        "format": {"enum": ["elf", "pe", "macho"], "description": "Detected object format."},
        "matchable": {"type": "boolean",
                      "description": "True when the file carries an identity a debugger can match a symbol file to."},
        "uuid": dict(STR_OR_NULL, description="The identity as text (build-id, CodeView GUID+age, or UUID), or null."),
        "uuid_hex": {"type": ["string", "null"], "pattern": "^[0-9a-f]+$",
                     "description": "The raw identity bytes as hex, or null."},
        "gdb_build_id": {"type": ["string", "null"], "pattern": "^[0-9a-f]+$",
                         "description": "GNU build-id as hex (ELF only), or null."},
        "gdb_build_id_path": dict(STR_OR_NULL, description="GDB .build-id/<xx>/<rest>.debug path, or null."),
        "codeview": {
            "type": ["object", "null"],
            "required": ["guid", "age", "symbol_server_key"],
            "description": "PE CodeView (RSDS) record, or null for a non-PE file or one without it.",
            "properties": {"guid": {"type": "string", "description": "CodeView GUID, dashed form."},
                           "age": {"type": "integer", "minimum": 0, "description": "CodeView age."},
                           "symbol_server_key": {"type": "string", "pattern": "^[0-9A-F]{33,40}$",
                                                 "description": "PDB symbol-server key (GUID+age, upper-case hex)."}},
        },
        "elf": {
            "type": ["object", "null"],
            "required": ["bits", "endianness", "type", "machine", "flags", "osabi", "abi_version"],
            "description": "ELF header fields, or null for a non-ELF file.",
            "properties": {
                "bits": {"type": "integer", "description": "ELF class: 32 or 64."},
                "endianness": {"enum": ["little", "big"], "description": "Byte order."},
                "type": {"type": "string",
                         "description": "ELF e_type name (none, relocatable, executable, shared or core), or a "
                                        "0x-hex string for an unrecognised value."},
                "machine": {"type": "integer", "description": "ELF e_machine number (EM_* value)."},
                "flags": dict(HEX, description="ELF e_flags as a hex string."),
                "osabi": {"type": "integer", "description": "ELF EI_OSABI byte."},
                "abi_version": {"type": "integer", "description": "ELF EI_ABIVERSION byte."},
            },
        },
    },
}


def _identify(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    binary.require_format("elf", "pe", "macho")  # DOS-only MZ, fat Mach-O, raw data: no identity the core reads
    identity_module = ctx.import_core(PLUGIN_ID, PACKAGE, "identity")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    data = binary.data

    def read(offset: int, length: int) -> bytes:
        return data[offset:offset + length]

    try:
        identity = identity_module.read_identity(read, len(data))
    except errors.ParseError as exc:
        raise AnalysisError(f"{binary.name} is {binary.format.upper()} data but its headers cannot be parsed: "
                            f"{exc}") from None
    if identity is None:  # the sniff and the core disagree about the header: treat as malformed
        raise AnalysisError(f"{binary.name} looks like {binary.format.upper()} data but the core found no "
                            "recognisable header")
    warnings: List[str] = []
    uuid = identity.uuid
    codeview = None
    if identity.format == "pe" and uuid is not None:
        guid = uuid[:16]
        age = int.from_bytes(uuid[16:20], "big") if len(uuid) == 20 else 0
        codeview = {"guid": _guid_text(guid), "age": age, "symbol_server_key": f"{guid.hex().upper()}{age:X}"}
    elf = None
    if identity.elf is not None:
        header = identity.elf
        elf = {
            "bits": header.bits,
            "endianness": "little" if header.little_endian else "big",
            "type": _ELF_TYPES.get(header.e_type, f"0x{header.e_type:x}"),
            "machine": header.machine,
            "flags": hex_address(header.flags),
            "osabi": header.osabi,
            "abi_version": header.abi_version,
        }
    if uuid is None:
        what = {"elf": "a GNU build-id note", "pe": "a CodeView (RSDS) debug record",
                "macho": "an LC_UUID load command"}[identity.format]
        warnings.append(f"{binary.name} has no {what}: debuggers cannot match a separate symbol file to it by "
                        "identity, so load symbol files for it by address")
    return ToolResult(
        {
            "file": {"name": binary.name, "size": binary.size, "sha256": binary.sha256},
            "format": identity.format,
            "matchable": uuid is not None,
            "uuid": identity.uuid_text,
            "uuid_hex": uuid.hex() if uuid is not None else None,
            "gdb_build_id": identity.gdb_build_id.hex() if identity.gdb_build_id else None,
            "gdb_build_id_path": identity.gdb_build_id_path,
            "codeview": codeview,
            "elf": elf,
        },
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# symbol-exporter.list_symbols (raw_bytes)
# ---------------------------------------------------------------------------

LIST_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "elf", "build_id", "dwarf", "sections", "section_count", "counts", "symbols"],
    "properties": {
        "file": FILE_SCHEMA,
        "elf": {
            "type": "object",
            "required": ["bits", "endianness", "type", "machine", "flags", "osabi", "entry"],
            "description": "ELF header fields of the symbol file.",
            "properties": {
                "bits": {"type": "integer", "description": "ELF class: 32 or 64."},
                "endianness": {"enum": ["little", "big"], "description": "Byte order."},
                "type": {"type": "string",
                         "description": "ELF e_type name (none, relocatable, executable, shared or core), or a "
                                        "0x-hex string for an unrecognised value."},
                "machine": {"type": "integer", "description": "ELF e_machine number (EM_* value)."},
                "flags": dict(HEX, description="ELF e_flags as a hex string."),
                "osabi": {"type": "integer", "description": "ELF EI_OSABI byte."},
                "entry": dict(HEX, description="ELF entry-point address as a hex string."),
            },
        },
        "build_id": {"type": ["string", "null"], "pattern": "^[0-9a-f]+$",
                     "description": "GNU build-id as hex, or null when the file has none."},
        "dwarf": {
            "type": "object",
            "required": ["present", "units", "types"],
            "description": "Summary of the merged DWARF information.",
            "properties": {
                "present": {"type": "boolean", "description": "True when the file carries DWARF debug info."},
                "units": {"type": "integer", "minimum": 0, "description": "Number of DWARF compilation units."},
                "types": {"type": "integer", "minimum": 0, "description": "Number of DWARF types read."},
            },
        },
        "sections": {
            "type": "array",
            "maxItems": MAX_LISTED_SECTIONS,
            "description": "The ELF section table (the first MAX_LISTED_SECTIONS sections).",
            "items": {
                "type": "object",
                "required": ["name", "type", "address", "size", "flags"],
                "properties": {
                    "name": {"type": "string", "description": "Section name."},
                    "type": {"type": "string",
                             "description": "ELF sh_type name (null, progbits, symtab, strtab, rela, hash, "
                                            "dynamic, note, nobits, rel, dynsym, init_array, fini_array, "
                                            "symtab_shndx), or a 0x-hex string for an unrecognised value."},
                    "address": dict(HEX, description="Section virtual address as a hex string."),
                    "size": dict(INT_OR_NULL, description="Section size in bytes (null above 2**53-1)."),
                    "flags": {"type": "string",
                              "description": "ELF section flags as the letters A (alloc), W (write), X (exec), "
                                             "or '-' when none."},
                },
            },
        },
        "section_count": {"type": "integer", "minimum": 0, "description": "Total number of ELF sections."},
        "counts": {
            "type": "object",
            "required": ["functions", "objects", "labels", "matched"],
            "description": "Symbol counts over the whole file.",
            "properties": {
                "functions": {"type": "integer", "minimum": 0, "description": "Function symbols."},
                "objects": {"type": "integer", "minimum": 0, "description": "Data-object symbols."},
                "labels": {"type": "integer", "minimum": 0, "description": "Untyped (NOTYPE) label symbols."},
                "matched": {"type": "integer", "minimum": 0, "description": "Symbols passing the kind/name filter."},
            },
        },
        "symbols": _page_of(SYMBOL_ITEM),
    },
}


def _symbol_item(symbol: Any, base: int, ints: _Ints, section: Optional[str] = None) -> Dict[str, Any]:
    params = None
    if symbol.params is not None:
        params = [{"name": parameter.name, "type": parameter.type_name} for parameter in symbol.params]
    item = {
        "name": symbol.name,
        "address": hex_address(base + symbol.addr),
        "size": ints(symbol.size),
        "kind": _KINDS[symbol.kind.value],
        "binding": symbol.binding.value,
        "thumb": symbol.thumb,
        "type": symbol.type_name,
        "alias": symbol.symtab_only,
        "scope": list(symbol.scope),
        "linkage_name": symbol.linkage_name,
        "parameters": params,
        "variadic": symbol.variadic,
        "noreturn": symbol.noreturn,
        "ranges": [{"start": hex_address(base + start), "size": ints(end - start)} for start, end in symbol.ranges],
    }
    if section is not None:
        item["section"] = section
    return item


def _filtered(symbols: Sequence[Any], kind: str, needle: Optional[str]) -> List[Any]:
    result = []
    for symbol in symbols:
        if kind != "all" and _KINDS[symbol.kind.value] != kind:
            continue
        if needle is not None and needle not in symbol.name.lower():
            continue
        result.append(symbol)
    return result


def _list_symbols(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    binary.require_format("elf")  # the core reads ELF symbol tables only (PE/Mach-O symbols are not its input)
    reader = ctx.import_core(PLUGIN_ID, PACKAGE, "symbol_reader")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    try:
        symbol_file = reader.read_symbol_file(binary.data, 0)
    except errors.SymbolExporterError as exc:
        raise AnalysisError(f"{binary.name} is ELF data but its section or symbol tables cannot be read: "
                            f"{exc}") from None
    ctx.check()
    ints = _Ints(ctx)
    image = symbol_file.image
    header = image.header
    if image.symtab_index is None:
        ctx.warn(f"{binary.name} has no .symtab section (it is stripped); the core does not read .dynsym, so no "
                 "symbols are listed")
    sections = [
        {"name": section.name, "type": _SECTION_TYPES.get(section.sh_type, f"0x{section.sh_type:x}"),
         "address": hex_address(section.addr), "size": ints(section.size), "flags": _flags_text(section.flags)}
        for section in image.sections[:MAX_LISTED_SECTIONS]
    ]
    if len(image.sections) > MAX_LISTED_SECTIONS:
        ctx.mark_truncated(f"only the first {MAX_LISTED_SECTIONS} of {len(image.sections)} sections are listed")
    kinds = [_KINDS[symbol.kind.value] for symbol in symbol_file.symbols]
    selected = _filtered(symbol_file.symbols, args["kind"], _name_filter(args))
    symbols_page = ctx.page(selected, args["offset"], args["limit"])  # convert only the page (files may hold millions)
    symbols_page["items"] = [_symbol_item(symbol, 0, ints) for symbol in symbols_page["items"]]
    return {
        "file": {"name": binary.name, "size": binary.size, "sha256": binary.sha256},
        "elf": {
            "bits": header.bits,
            "endianness": "little" if header.little_endian else "big",
            "type": _ELF_TYPES.get(header.e_type, f"0x{header.e_type:x}"),
            "machine": header.e_machine,
            "flags": hex_address(header.e_flags),
            "osabi": header.osabi,
            "entry": hex_address(header.e_entry),
        },
        "build_id": symbol_file.build_id.hex() if symbol_file.build_id else None,
        "dwarf": {"present": symbol_file.has_dwarf, "units": len(symbol_file.units), "types": len(symbol_file.types)},
        "sections": sections,
        "section_count": len(image.sections),
        "counts": {"functions": kinds.count("function"), "objects": kinds.count("object"),
                   "labels": kinds.count("label"), "matched": len(selected)},
        "symbols": symbols_page,
    }


# ---------------------------------------------------------------------------
# symbol-exporter.parse_map (raw_bytes)
# ---------------------------------------------------------------------------

MAP_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "module_name", "preferred_base", "entry_point", "sections", "section_count", "counts",
                 "publics"],
    "properties": {
        "file": FILE_SCHEMA,
        "module_name": dict(STR_OR_NULL, description="Module name from the map header, or null."),
        "preferred_base": dict(HEX_OR_NULL, description="Preferred load address as a hex string, or null."),
        "entry_point": {
            "type": ["object", "null"],
            "required": ["section", "offset"],
            "description": "Entry point as a section:offset location, or null when the map gives none.",
            "properties": {
                "section": {"type": "integer", "description": "Section number of the entry point."},
                "offset": dict(INT_OR_NULL, description="Offset into the section (null above 2**53-1)."),
            },
        },
        "sections": {
            "type": "array",
            "maxItems": MAX_LISTED_SECTIONS,
            "description": "The map's section table (the first MAX_LISTED_SECTIONS sections).",
            "items": {
                "type": "object",
                "required": ["number", "offset", "length", "name", "class"],
                "properties": {
                    "number": {"type": "integer", "description": "Section number as the map lists it."},
                    "offset": dict(INT_OR_NULL, description="Section offset (null above 2**53-1)."),
                    "length": dict(INT_OR_NULL, description="Section length in bytes (null above 2**53-1)."),
                    "name": {"type": "string", "description": "Section name."},
                    "class": {"type": "string", "description": "Section class/attribute text from the map."},
                },
            },
        },
        "section_count": {"type": "integer", "minimum": 0, "description": "Total number of map sections."},
        "counts": {
            "type": "object",
            "required": ["publics", "statics", "functions", "importable", "matched"],
            "description": "Symbol counts over the whole map.",
            "properties": {
                "publics": {"type": "integer", "minimum": 0, "description": "Public (non-static) symbols."},
                "statics": {"type": "integer", "minimum": 0, "description": "Static symbols."},
                "functions": {"type": "integer", "minimum": 0, "description": "Symbols marked as functions."},
                "importable": {"type": "integer", "minimum": 0,
                               "description": "Symbols that could be imported as addressed symbols."},
                "matched": {"type": "integer", "minimum": 0, "description": "Publics passing the name filter."},
            },
        },
        "publics": _page_of({
            "type": "object",
            "required": ["name", "section", "offset", "address", "function", "object", "static"],
            "properties": {
                "name": {"type": "string", "description": "Symbol name."},
                "section": {"type": "integer", "description": "Section number the symbol lives in."},
                "offset": dict(INT_OR_NULL, description="Offset into the section (null above 2**53-1)."),
                "address": dict(HEX_OR_NULL, description="Absolute address as a hex string, or null."),
                "function": {"type": "boolean", "description": "True when the map marks it a function."},
                "object": dict(STR_OR_NULL, description="Owning object/.obj file name, or null."),
                "static": {"type": "boolean", "description": "True for a static (non-public) symbol."},
            },
        }),
    },
}


def _parse_map(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    binary.require_format("raw")  # a linker map is text; executables, empty files and other containers are not
    data = binary.data
    if b"\x00" in data:
        raise UnsupportedBinaryError(f"{binary.name} contains NUL bytes: it is binary data, not a text linker map",
                                     details={"format": binary.format})
    map_writer = ctx.import_core(PLUGIN_ID, PACKAGE, "map_writer")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    try:
        linker_map = map_writer.parse_linker_map(data)
        importable = map_writer.symbols_from_map(linker_map)
    except errors.SymbolExporterError as exc:
        raise AnalysisError(f"{binary.name} cannot be parsed as a linker map: {exc}") from None
    if not (linker_map.sections or linker_map.publics or linker_map.preferred_base is not None
            or linker_map.entry_point is not None):
        raise UnsupportedBinaryError(
            f"{binary.name} has no section table, publics list, preferred load address or entry point: it is not "
            "an MSVC- or IDA-style linker map", details={"format": binary.format})
    ctx.check()
    ints = _Ints(ctx)
    sections = [
        {"number": section.number, "offset": ints(section.offset), "length": ints(section.length),
         "name": section.name, "class": section.klass}
        for section in linker_map.sections[:MAX_LISTED_SECTIONS]
    ]
    if len(linker_map.sections) > MAX_LISTED_SECTIONS:
        ctx.mark_truncated(f"only the first {MAX_LISTED_SECTIONS} of {len(linker_map.sections)} map sections are "
                           "listed")
    needle = _name_filter(args)
    publics = [
        {"name": public.name, "section": public.section, "offset": ints(public.offset),
         "address": hex_address(public.address) if public.address is not None else None,
         "function": public.is_function, "object": public.object_name or None, "static": public.static}
        for public in linker_map.publics
        if needle is None or needle in public.name.lower()
    ]
    if not linker_map.publics:
        ctx.warn(f"{binary.name} lists no publics")
    entry = linker_map.entry_point
    return {
        "file": {"name": binary.name, "size": binary.size, "sha256": binary.sha256},
        "module_name": linker_map.module_name,
        "preferred_base": hex_address(linker_map.preferred_base) if linker_map.preferred_base is not None else None,
        "entry_point": {"section": entry[0], "offset": ints(entry[1])} if entry is not None else None,
        "sections": sections,
        "section_count": len(linker_map.sections),
        "counts": {
            "publics": sum(1 for public in linker_map.publics if not public.static),
            "statics": sum(1 for public in linker_map.publics if public.static),
            "functions": sum(1 for public in linker_map.publics if public.is_function),
            "importable": len(importable),
            "matched": len(publics),
        },
        "publics": ctx.page(publics, args["offset"], args["limit"]),
    }


# ---------------------------------------------------------------------------
# symbol-exporter.verify_script (none)
# ---------------------------------------------------------------------------

VERIFY_DATA_SCHEMA = {
    "type": "object",
    "required": ["valid", "dialect", "problem", "line", "commands", "symbol_files", "variables", "sections",
                 "addresses"],
    "properties": {
        "valid": {"type": "boolean", "description": "True when the script stays within the safe command subset."},
        "dialect": {"enum": ["gdb", "lldb"], "description": "Debugger the script is for."},
        "problem": dict(STR_OR_NULL, description="The first problem found, or null when the script is valid."),
        "line": dict(INT_OR_NULL, description="1-based line of the problem, or null."),
        "commands": {"type": "integer", "minimum": 0, "description": "Number of commands the script holds."},
        "symbol_files": {"type": "array", "maxItems": MAX_SCRIPT_ITEMS, "items": {"type": "string"},
                         "description": "Symbol-file paths the script loads."},
        "variables": {
            "type": "array",
            "maxItems": MAX_SCRIPT_ITEMS,
            "description": "Convenience variables the script sets.",
            "items": {
                "type": "object",
                "required": ["name", "value"],
                "properties": {"name": {"type": "string", "description": "Variable name."},
                               "value": dict(HEX, description="Assigned address as a hex string.")},
            },
        },
        "sections": {
            "type": "array",
            "maxItems": MAX_LISTED_SECTIONS,
            "description": "Section addresses the script loads the symbol file at.",
            "items": {
                "type": "object",
                "required": ["name", "address"],
                "properties": {"name": {"type": "string", "description": "Section name."},
                               "address": dict(HEX, description="Section address as a hex string.")},
            },
        },
        "addresses": _page_of(dict(HEX, description="An evaluated look-up address as a hex string.")),
    },
}


def _verify_script(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    script_gen = ctx.import_core(PLUGIN_ID, PACKAGE, "script_gen")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    dialect = args["dialect"]
    try:
        check = script_gen.check_script(args["script"], dialect)
    except errors.ParseError as exc:  # the verdict, not a failure: the script breaks the safe command subset
        match = _LINE_RE.match(exc.reason)
        return {"valid": False, "dialect": dialect, "problem": exc.reason,
                "line": int(match.group(1)) if match else None, "commands": 0, "symbol_files": [], "variables": [],
                "sections": [], "addresses": ctx.page([], args["offset"], args["limit"])}
    for label, count in (("symbol files", len(check.symbol_files)), ("variables", len(check.variables))):
        if count > MAX_SCRIPT_ITEMS:
            ctx.mark_truncated(f"only the first {MAX_SCRIPT_ITEMS} of {count} {label} are listed")
    if len(check.sections) > MAX_LISTED_SECTIONS:
        ctx.mark_truncated(f"only the first {MAX_LISTED_SECTIONS} of {len(check.sections)} section addresses are "
                           "listed")
    if not check.commands:
        ctx.warn("the script holds no commands (only comments or blank lines)")
    return {
        "valid": True,
        "dialect": dialect,
        "problem": None,
        "line": None,
        "commands": len(check.commands),
        "symbol_files": list(check.symbol_files[:MAX_SCRIPT_ITEMS]),
        "variables": [{"name": name, "value": hex_address(value)}
                      for name, value in check.variables[:MAX_SCRIPT_ITEMS]],
        "sections": [{"name": name, "address": hex_address(value)}
                     for name, value in check.sections[:MAX_LISTED_SECTIONS]],
        "addresses": ctx.page([hex_address(value) for value in check.addresses], args["offset"], args["limit"]),
    }


# ---------------------------------------------------------------------------
# symbol-exporter.compute_export (bn_analysis)
# ---------------------------------------------------------------------------

def _name_schema(description: str) -> Dict[str, Any]:
    return {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS, "description": description}


def _size_schema(description: str) -> Dict[str, Any]:
    return {"type": "integer", "minimum": 0, "maximum": MAX_SAFE_INT, "description": description}


_BINDING_SCHEMA = {"type": "string", "enum": ["global", "local", "weak"],
                   "description": "Symbol binding (default global): BN SymbolBinding Global/Local/Weak."}
_TYPE_REF = {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS,
             "description": "Name of an entry of analysis.types (the DWARF writer drops references to missing types)."}

ANALYSIS_SCHEMA = object_schema(
    {
        "arch": {
            **object_schema(
                {
                    "name": {"type": "string", "minLength": 1, "maxLength": 128,
                             "description": "Binary Ninja architecture name (bn_binary_info arch), e.g. x86_64, "
                             "x86, aarch64, armv7, thumb2, mips32, ppc, rv64gc."},
                    "address_size": {"type": "integer", "minimum": 1, "maximum": 8,
                                     "description": "Address size in bytes; required for architectures the plugin "
                                     "does not know by name."},
                    "endianness": {"type": "string", "enum": ["little", "big"],
                                   "description": "Byte order (default little; ignored for known architecture names)."},
                    "platform": {"type": "string", "maxLength": 128,
                                 "description": "Binary Ninja platform name (bn_binary_info platform), used for "
                                 "RISC-V float-ABI flags."},
                },
                ["name"],
            ),
            "description": "The view's default architecture, from bn_binary_info.",
        },
        "image_base": address_schema("The view's image base, from bn_binary_info."),
        "entry_point": address_schema("The entry point address (get_entry_points), written to the linker map."),
        "module_name": {"type": "string", "minLength": 1, "maxLength": 4096,
                        "description": "File name or full path of the analysed binary (bn_binary_info filename; "
                        "a .bndb suffix is dropped): its file name is the DWARF compile-unit name and, without its "
                        "extension, the linker map's module name; an absolute directory becomes DW_AT_comp_dir."},
        "sections": {
            "type": "array",
            "maxItems": MAX_INPUT_SECTIONS,
            "description": "The view's sections from list_sections (or list_segments for a view without sections). "
            "kind: code for ReadOnlyCodeSectionSemantics (or an executable segment), rodata for "
            "ReadOnlyDataSectionSemantics, data for ReadWriteDataSectionSemantics (or a writable segment). Leave out "
            "external (synthetic import) sections. Symbols outside them get synthetic .text/.data sections.",
            "items": object_schema(
                {
                    "name": {"type": "string", "minLength": 1, "maxLength": 128, "description": "Section name."},
                    "start": address_schema("First address of the section."),
                    "end": address_schema("First address after the section."),
                    "kind": {"type": "string", "enum": ["code", "rodata", "data"],
                             "description": "Section contents (selects the ELF flags)."},
                    "overlay": {"type": "boolean",
                                "description": "True for .tbss and sections running past their segment: they give "
                                "way to overlapping sections."},
                },
                ["name", "start", "end", "kind"],
            ),
        },
        "functions": {
            "type": "array",
            "maxItems": MAX_FUNCTIONS,
            "description": "Functions to export, from bn_functions (address, name; use the raw, possibly mangled "
            "name) plus function_at / decompile_function for sizes and prototypes. size is the length of the "
            "contiguous range starting at the entry; ranges lists every merged address range of a function split "
            "into chunks (used only with two or more ranges, one containing the entry).",
            "items": object_schema(
                {
                    "address": address_schema("Function start address."),
                    "name": _name_schema("Symbol name (raw / mangled name preferred)."),
                    "size": _size_schema("Bytes of the contiguous range starting at the entry (default: the merged range holding the entry, else 0)."),
                    "ranges": {
                        "type": "array",
                        "maxItems": MAX_RANGES,
                        "description": "All address ranges of the function (BN Function.address_ranges).",
                        "items": object_schema(
                            {"start": address_schema("Range start."), "end": address_schema("Range end (exclusive).")},
                            ["start", "end"],
                        ),
                    },
                    "return_type": dict(_TYPE_REF),
                    "parameters": {
                        "type": "array",
                        "maxItems": MAX_PARAMETERS,
                        "description": "Prototype parameters in order (omit when the prototype is unknown).",
                        "items": object_schema(
                            {"name": {"type": "string", "minLength": 1, "maxLength": 256,
                                      "description": "Parameter name."},
                             "type": dict(_TYPE_REF)},
                        ),
                    },
                    "variadic": {"type": "boolean", "description": "Trailing ... in the prototype."},
                    "noreturn": {"type": "boolean", "description": "The function cannot return (BN can_return false)."},
                    "binding": dict(_BINDING_SCHEMA),
                    "thumb": {"type": "boolean", "description": "ARM Thumb function (BN function arch name starts with thumb; default: whether analysis.arch.name does). Ignored on architectures without Thumb."},
                    "scope": {"type": "array", "maxItems": MAX_SCOPE,
                              "items": {"type": "string", "minLength": 1, "maxLength": 256},
                              "description": "Enclosing namespaces/classes, outermost first."},
                    "debug_name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS,
                                   "description": "Unqualified (demangled) name for DWARF, when it differs."},
                    "linkage_name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS,
                                     "description": "Mangled name for DW_AT_linkage_name."},
                    "alias": {"type": "boolean",
                              "description": "An extra name at the same address: symbol table entry only, no DWARF."},
                },
                ["address", "name"],
            ),
        },
        "data_variables": {
            "type": "array",
            "maxItems": MAX_DATA_VARIABLES,
            "description": "Named data variables to export, from list_data_items / get_data_decl: address, name, "
            "size (the variable type's width) and type name.",
            "items": object_schema(
                {
                    "address": address_schema("Variable address."),
                    "name": _name_schema("Symbol name."),
                    "size": _size_schema("Bytes the variable occupies (default 0)."),
                    "type": dict(_TYPE_REF),
                    "binding": dict(_BINDING_SCHEMA),
                },
                ["address", "name"],
            ),
        },
        "types": {
            "type": "array",
            "maxItems": MAX_TYPES,
            "description": "Optional type graph for DWARF, translated from get_type_info / list_local_types / "
            "get_user_defined_type. Types refer to each other by name; anonymous derived types use the canonical "
            "names int*, char const, int[4], void(int, ...).",
            "items": object_schema(
                {
                    "name": _name_schema("Type name (struct/union/class/enum keep their keyword: 'struct node')."),
                    "size": _size_schema("Size in bytes (0 for typedef, const, volatile and function types)."),
                    "encoding": {"type": "string",
                                 "enum": ["signed", "unsigned", "signed_char", "unsigned_char", "boolean", "float",
                                          "utf", "pointer", "struct", "union", "class", "enum", "array", "function",
                                          "typedef", "const", "volatile"],
                                 "description": "Kind of type."},
                    "target": dict(_TYPE_REF, description="Pointee, element, typedef target, return type or enum "
                                   "underlying type (omit for void)."),
                    "members": {
                        "type": "array",
                        "maxItems": MAX_MEMBERS,
                        "description": "Structure/union/class members.",
                        "items": object_schema(
                            {"name": {"type": "string", "minLength": 1, "maxLength": 256,
                                      "description": "Member name (omit for a base class)."},
                             "offset": _size_schema("Byte offset."),
                             "type": dict(_TYPE_REF),
                             "bit_offset": _size_schema("Bit offset from the start of the structure (bit-fields)."),
                             "bit_size": {"type": "integer", "minimum": 0, "maximum": 65536,
                                          "description": "Bit-field width (0 for ordinary members)."},
                             "base_class": {"type": "boolean", "description": "A C++ base-class subobject."}},
                            ["offset", "type"],
                        ),
                    },
                    "enumerators": {
                        "type": "array",
                        "maxItems": MAX_ENUMERATORS,
                        "description": "Enumeration constants.",
                        "items": object_schema(
                            {"name": {"type": "string", "minLength": 1, "maxLength": 256,
                                      "description": "Constant name."},
                             "value": {"type": ["integer", "string"], "minimum": -MAX_SAFE_INT,
                                       "maximum": MAX_SAFE_INT, "pattern": ENUM_VALUE_PATTERN,
                                       "description": "Constant value, -2**63 .. 2**64-1: an integer, or a "
                                       "decimal or 0x hex string (needed beyond +-(2**53-1), such as "
                                       "0xffffffffffffffff)."}},
                            ["name", "value"],
                        ),
                    },
                    "count": {"type": "integer", "minimum": 0, "maximum": MAX_SAFE_INT,
                              "description": "Array element count."},
                    "parameters": {"type": "array", "maxItems": MAX_PARAMETERS, "items": dict(_TYPE_REF),
                                   "description": "Function-type parameter type names."},
                    "variadic": {"type": "boolean", "description": "Function type with a trailing ...."},
                    "declaration": {"type": "boolean",
                                    "description": "Forward declaration (incomplete struct/union/class/enum)."},
                },
                ["name", "size", "encoding"],
            ),
        },
    },
    ["arch", "image_base"],
    description="Symbols, sections and types obtained from Binary Ninja.",
)

EXPORT_DATA_SCHEMA = {
    "type": "object",
    "required": ["architecture", "image_base", "origin", "identity", "counts", "skipped", "sections", "symbol_file",
                 "linker_map", "gdb_script", "lldb_script", "symbols"],
    "properties": {
        "architecture": {
            "type": "object",
            "required": ["name", "machine", "bits", "endianness", "flags", "thumb_bit"],
            "description": "The resolved target architecture.",
            "properties": {
                "name": {"type": "string", "description": "Architecture name."},
                "machine": {"type": "integer", "description": "ELF e_machine number (EM_* value)."},
                "bits": {"enum": [32, 64], "description": "Address size in bits."},
                "endianness": {"enum": ["little", "big"], "description": "Byte order."},
                "flags": dict(HEX, description="ELF e_flags as a hex string."),
                "thumb_bit": {"type": "boolean",
                              "description": "True on ARM targets that mark Thumb functions in bit 0."},
            },
        },
        "image_base": dict(HEX, description="The view's image base as a hex string."),
        "origin": dict(HEX, description="Lowest mapped address; symbol addresses are relative to it."),
        "identity": {
            "type": ["object", "null"],
            "required": ["format", "uuid"],
            "description": "Identity embedded in the symbol file (from the analysed file), or null when none.",
            "properties": {
                "format": {"enum": ["elf", "pe", "macho"], "description": "Object format the identity came from."},
                "uuid": dict(STR_OR_NULL, description="The identity as text, or null."),
            },
        },
        "counts": {
            "type": "object",
            "required": ["functions", "objects", "labels", "aliases", "types", "sections"],
            "description": "Counts of what was exported.",
            "properties": {
                "functions": {"type": "integer", "minimum": 0, "description": "Function symbols exported."},
                "objects": {"type": "integer", "minimum": 0, "description": "Data-object symbols exported."},
                "labels": {"type": "integer", "minimum": 0, "description": "Label (NOTYPE) symbols exported."},
                "aliases": {"type": "integer", "minimum": 0,
                            "description": "Symbol-table-only aliases (extra names at an address)."},
                "types": {"type": "integer", "minimum": 0, "description": "DWARF types written."},
                "sections": {"type": "integer", "minimum": 0, "description": "Planned sections."},
            },
        },
        "skipped": {
            "type": "object",
            "required": ["total", "items"],
            "description": "Supplied entries that cannot be represented and were dropped.",
            "properties": {
                "total": {"type": "integer", "minimum": 0, "description": "Total skipped entries."},
                "items": {
                    "type": "array",
                    "maxItems": MAX_SKIP_DETAILS,
                    "description": f"Up to {MAX_SKIP_DETAILS} skip details.",
                    "items": {
                        "type": "object",
                        "required": ["where", "name", "address", "reason"],
                        "properties": {
                            "where": {"type": "string",
                                      "description": "JSON path of the skipped analysis entry."},
                            "name": dict(STR_OR_NULL, description="Name of the skipped entry, or null."),
                            "address": dict(HEX_OR_NULL, description="Address of the skipped entry, or null."),
                            "reason": {"type": "string", "description": "Why the entry was skipped."},
                        },
                    },
                },
            },
        },
        "sections": {
            "type": "array",
            "maxItems": MAX_LISTED_SECTIONS,
            "description": "The planned output sections (the first MAX_LISTED_SECTIONS).",
            "items": {
                "type": "object",
                "required": ["name", "start", "size", "kind", "synthetic"],
                "properties": {
                    "name": {"type": "string", "description": "Section name."},
                    "start": dict(HEX, description="Section start address as a hex string."),
                    "size": dict(INT_OR_NULL, description="Section size in bytes (null above 2**53-1)."),
                    "kind": {"enum": ["code", "rodata", "data"], "description": "Section contents class."},
                    "synthetic": {"type": "boolean",
                                  "description": "True for a .text/.data section the exporter synthesised."},
                },
            },
        },
        "symbol_file": {
            "type": "object",
            "required": ["format", "size", "sha256", "dwarf", "build_id", "verified"],
            "description": "The generated symbol file, reported by size/hash and a read-back check (never returned).",
            "properties": {
                "format": {"type": "string", "description": "Container format sniffed from the generated bytes."},
                "size": {"type": "integer", "minimum": 0, "description": "Symbol-file size in bytes."},
                "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "SHA-256 of the file (hex)."},
                "dwarf": {"type": "boolean", "description": "True when the read-back file carries DWARF."},
                "build_id": {"type": ["string", "null"], "pattern": "^[0-9a-f]+$",
                             "description": "Embedded build-id as hex, or null."},
                "verified": {
                    "type": "object",
                    "required": ["symbols", "functions", "objects", "types", "dwarf_units"],
                    "description": "Counts from reading the generated file back.",
                    "properties": {
                        "symbols": {"type": "integer", "minimum": 0, "description": "Symbols read back."},
                        "functions": {"type": "integer", "minimum": 0, "description": "Function symbols read back."},
                        "objects": {"type": "integer", "minimum": 0, "description": "Object symbols read back."},
                        "types": {"type": "integer", "minimum": 0, "description": "DWARF types read back."},
                        "dwarf_units": {"type": "integer", "minimum": 0,
                                        "description": "DWARF compilation units read back."},
                    },
                },
            },
        },
        "linker_map": TEXT_ARTIFACT,
        "gdb_script": TEXT_ARTIFACT,
        "lldb_script": TEXT_ARTIFACT,
        "symbols": _page_of(SYMBOL_ITEM),
    },
}


class _Skips:
    """Entries the core cannot represent (as the plugin's own collector counts them)."""

    def __init__(self) -> None:
        self.total = 0
        self.items: List[Dict[str, Any]] = []

    def add(self, where: str, name: Optional[str], address: Optional[int], reason: str) -> None:
        self.total += 1
        if len(self.items) < MAX_SKIP_DETAILS:
            self.items.append({"where": where, "name": name,
                               "address": hex_address(address) if address is not None else None, "reason": reason})


def _arch_spec(analysis: Dict[str, Any], arch_module: Any, errors: Any, identity: Any) -> Any:
    arch = analysis["arch"]
    name = arch["name"]
    address_size = arch.get("address_size")
    if address_size is None:
        try:
            address_size = arch_module.resolve_arch(name).address_size
        except errors.ExportError:
            raise InputError(f"analysis.arch.name {name!r} is not an architecture the plugin knows by name; pass "
                             "analysis.arch.address_size (and endianness) too") from None
    little = arch.get("endianness", "little") != "big"
    # the schema bounds address_size to 1..8 and the name to 128 characters, the only inputs infer_arch rejects
    spec = arch_module.infer_arch(name, address_size, little, arch.get("platform", ""))
    header = identity.elf if identity is not None else None
    if (header is not None and header.bits == spec.bits and header.little_endian == spec.little_endian
            and header.machine != arch_module.EM_NONE):  # as bn_adapter.arch_spec_for_view: copy the ELF ABI
        spec = arch_module.with_elf_header(spec, machine=header.machine, flags=header.flags, osabi=header.osabi,
                                           abi_version=header.abi_version)
    return spec


def _read_identity(ctx: CallContext, args: Dict[str, Any]) -> Any:
    """The analysed file's identity, read from ``path`` as bn_adapter.view_identity reads the raw view."""
    if "path" not in args:
        return None
    binary = ctx.binary
    identity_module = ctx.import_core(PLUGIN_ID, PACKAGE, "identity")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    data = binary.data

    def read(offset: int, length: int) -> bytes:
        return data[offset:offset + length]

    try:
        identity = identity_module.read_identity(read, len(data))
    except errors.ParseError as exc:
        ctx.warn(f"the identity of {binary.name} cannot be read ({exc}); the symbol file carries no build-id note")
        return None
    if identity is None:
        ctx.warn(f"{binary.name} is not an ELF, PE or Mach-O file; the symbol file carries no build-id note")
    return identity


def _sections(analysis: Dict[str, Any], layout: Any, origin: int) -> List[Any]:
    kinds = {"code": layout.SectionKind.CODE, "rodata": layout.SectionKind.RODATA, "data": layout.SectionKind.DATA}
    result = []
    for index, item in enumerate(analysis.get("sections", [])):
        start, end = parse_address(item["start"], "section start"), parse_address(item["end"], "section end")
        if end <= start:
            raise InputError(f"$.analysis.sections[{index}] ({item['name']!r}) ends at or before its start")
        # the name is sanitised and the range checked above, so Section cannot reject it
        result.append(layout.Section(layout.sanitize_section_name(item["name"]), start - origin, end - origin,
                                     kinds[item["kind"]], overlay=item.get("overlay", False)))
    return result


def _functions(analysis: Dict[str, Any], models: Any, errors: Any, spec: Any, origin: int,
               skips: _Skips) -> List[Any]:
    bindings = {"global": models.SymbolBinding.GLOBAL, "local": models.SymbolBinding.LOCAL,
                "weak": models.SymbolBinding.WEAK}
    default_thumb = analysis["arch"]["name"].strip().lower().startswith("thumb")
    result = []
    for index, item in enumerate(analysis.get("functions", [])):
        where = f"$.analysis.functions[{index}]"
        address = parse_address(item["address"], f"{where}.address")
        name = item["name"]
        if address < origin:
            skips.add(where, name, address, "below the lowest mapped address")
            continue
        if spec.thumb_bit and address & 1:
            skips.add(where, name, address, "odd address for an ARM function")
            continue
        # bn_adapter._thumb: Thumb only on an architecture with the Thumb bit; a function's architecture defaults
        # to the view's, so a thumb* view makes its functions Thumb unless the caller says otherwise.
        thumb = bool(spec.thumb_bit and item.get("thumb", default_thumb))
        merged: List[List[int]] = []
        for low, high in sorted((parse_address(r["start"], "range start"), parse_address(r["end"], "range end"))
                                for r in item.get("ranges", [])):
            if high <= low:
                continue
            if merged and low <= merged[-1][1]:  # merged where they touch, as bn_adapter._merged_ranges
                merged[-1][1] = max(merged[-1][1], high)
            else:
                merged.append([low, high])
        size = item.get("size")
        if size is None:  # bn_adapter.function_size: the merged range that holds the entry
            size = next((high - address for low, high in merged if low <= address < high), 0)
        # as bn_adapter._collect_functions: every range must lie at or above the origin and one must hold the entry
        ranges: Tuple[Tuple[int, int], ...] = tuple((low - origin, high - origin) for low, high in merged
                                                    if low >= origin)
        if len(ranges) < 2 or len(ranges) != len(merged) or not any(low <= address - origin < high
                                                                    for low, high in ranges):
            ranges = ()
        fields: Dict[str, Any] = {
            "size": size, "thumb": thumb, "binding": bindings[item.get("binding", "global")],
            "ranges": ranges, "scope": tuple(item.get("scope", ())), "debug_name": item.get("debug_name"),
            "linkage_name": item.get("linkage_name"), "symtab_only": item.get("alias", False),
        }
        if not fields["symtab_only"]:
            fields["type_name"] = item.get("return_type")
            fields["noreturn"] = item.get("noreturn", False)
            if "parameters" in item:
                try:
                    fields["params"] = tuple(models.Parameter(p.get("name"), p.get("type"))
                                             for p in item["parameters"])
                except errors.ExportError as exc:
                    skips.add(where, name, address, f"cannot be represented ({exc})")
                    continue
                fields["variadic"] = item.get("variadic", False)
        try:
            result.append(models.Symbol(name, address - origin, **fields))
        except errors.ExportError as exc:
            skips.add(where, name, address, f"cannot be represented ({exc})")
    return result


def _data_variables(analysis: Dict[str, Any], models: Any, errors: Any, origin: int, skips: _Skips) -> List[Any]:
    bindings = {"global": models.SymbolBinding.GLOBAL, "local": models.SymbolBinding.LOCAL,
                "weak": models.SymbolBinding.WEAK}
    result = []
    for index, item in enumerate(analysis.get("data_variables", [])):
        where = f"$.analysis.data_variables[{index}]"
        address = parse_address(item["address"], f"{where}.address")
        if address < origin:
            skips.add(where, item["name"], address, "below the lowest mapped address")
            continue
        try:
            result.append(models.Symbol(item["name"], address - origin, item.get("size", 0), models.SymbolKind.OBJECT,
                                        type_name=item.get("type"),
                                        binding=bindings[item.get("binding", "global")]))
        except errors.ExportError as exc:
            skips.add(where, item["name"], address, f"cannot be represented ({exc})")
    return result


def _types(analysis: Dict[str, Any], models: Any, errors: Any, skips: _Skips) -> List[Any]:
    result = []
    for index, item in enumerate(analysis.get("types", [])):
        where = f"$.analysis.types[{index}]"
        try:
            members = tuple(models.Member(m.get("name"), m["offset"], m["type"], m.get("bit_offset", 0),
                                          m.get("bit_size", 0), m.get("base_class", False))
                            for m in item.get("members", []))
            enumerators = tuple(models.Enumerator(e["name"], _enum_value(e["value"]))
                                for e in item.get("enumerators", []))
            result.append(models.TypeInfo(item["name"], item["size"], item["encoding"], item.get("target"),
                                          members=members, enumerators=enumerators, count=item.get("count"),
                                          params=tuple(item.get("parameters", ())),
                                          variadic=item.get("variadic", False),
                                          declaration=item.get("declaration", False)))
        except errors.ExportError as exc:
            skips.add(where, item["name"], None, f"type cannot be represented ({exc})")
    return result


def _enum_value(value: Any) -> int:
    """An enumeration constant (``ENUM_VALUE_PATTERN`` text or an integer) as an int; the core checks its range."""
    if isinstance(value, int):
        return value
    text = value.strip()
    sign = -1 if text.startswith("-") else 1
    digits = text.lstrip("-")
    return sign * (int(digits, 16) if digits[:2].lower() == "0x" else int(digits, 10))


def _module_stem(name: Optional[str]) -> str:
    """bn_adapter.module_name: the file name made filesystem-safe, without its extension."""
    stem = _UNSAFE_FILE_CHARS.sub("_", name or "").strip("._")[:128] or "symbols"
    head, dot, _ = stem.rpartition(".")
    return head if dot and head else stem


def _file_source(module_name: Optional[str]) -> Tuple[str, str]:
    """bn_adapter._file_source: ``(path, file name)`` of the analysed file, the name without a ``.bndb`` suffix.

    ``module_name`` may be a bare file name or a full path (bn_binary_info reports either); separators of both
    platforms split it, whatever the platform the server runs on.
    """
    value = (module_name or "").strip()
    if not value:
        return "", ""
    name = _PATH_SPLIT.split(value)[-1]
    if name.lower().endswith(".bndb"):
        name = name[:-5]
    return (value, name) if name else ("", "")


def _compile_unit(models: Any, default_cu: str, module_name: Optional[str]) -> Tuple[str, Optional[str], str]:
    """``(cu_name, comp_dir, file name)`` exactly as bn_adapter.collect derives them from the view's file name."""
    path, label = _file_source(module_name)
    directory = path[: len(path) - len(_PATH_SPLIT.split(path)[-1])].rstrip("\\/")
    comp_dir = models.sanitize_name(directory) if directory and (directory.startswith("/") or ":" in directory) \
        else None
    return models.sanitize_name(label) or default_cu, comp_dir, label


def _type_size(types: Dict[str, Any], models: Any, name: str) -> int:
    """bn_adapter._type_size: the size of a supplied type, looking through typedefs and qualifiers."""
    passthrough = (models.TypeEncoding.TYPEDEF, models.TypeEncoding.CONST, models.TypeEncoding.VOLATILE)
    for _ in range(64):
        info = types.get(name)
        if info is None:
            return 0
        if info.encoding not in passthrough:
            return info.size
        if info.target is None:
            return 0
        name = info.target
    return 0


def _complete_data_types(raw: List[Any], supplied: List[Any], models: Any, errors: Any) -> Tuple[List[Any], List[Any]]:
    """Give data symbols the size and type bn_adapter._collect_data gives them.

    A variable without a size takes the size of its (supplied) type; a variable without a type, or whose type is
    not supplied, gets ``unsigned char[size]`` so that its extent survives in the DWARF information.
    """
    by_name: Dict[str, Any] = {}
    for info in supplied:
        by_name.setdefault(info.name, info)
    extra: Dict[str, Any] = {}
    result = []
    for symbol in raw:
        if symbol.kind is not models.SymbolKind.OBJECT:
            result.append(symbol)
            continue
        size, type_name = symbol.size, symbol.type_name
        if type_name is not None and type_name not in by_name:
            type_name = None  # bn_adapter only names types it registered
        if not size and type_name is not None:
            size = _type_size(by_name, models, type_name)
        if type_name is None and size > 0:
            try:
                byte = "unsigned char"
                if byte not in by_name and byte not in extra:
                    extra[byte] = models.TypeInfo(byte, 1, models.TypeEncoding.UNSIGNED_CHAR)
                array = models.derived_type_name(models.TypeEncoding.ARRAY, byte, count=size)
                if array not in by_name and array not in extra:
                    extra[array] = models.TypeInfo(array, size, models.TypeEncoding.ARRAY, byte, count=size)
                type_name = array
            except errors.ExportError:  # a size the type graph cannot hold: keep the variable untyped
                type_name = None
        if (size, type_name) != (symbol.size, symbol.type_name):
            try:
                symbol = dataclasses.replace(symbol, size=size, type_name=type_name)
            except errors.ExportError:
                pass
        result.append(symbol)
    return result, list(supplied) + list(extra.values())


def _compute_export(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    analysis = args["analysis"]
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    arch_module = ctx.import_core(PLUGIN_ID, PACKAGE, "arch")
    models = ctx.import_core(PLUGIN_ID, PACKAGE, "models")
    layout = ctx.import_core(PLUGIN_ID, PACKAGE, "layout")
    derived = ctx.import_core(PLUGIN_ID, PACKAGE, "derived")
    dwarf_writer = ctx.import_core(PLUGIN_ID, PACKAGE, "dwarf_writer")
    elf_writer = ctx.import_core(PLUGIN_ID, PACKAGE, "elf_writer")
    map_writer = ctx.import_core(PLUGIN_ID, PACKAGE, "map_writer")
    script_gen = ctx.import_core(PLUGIN_ID, PACKAGE, "script_gen")
    symbol_reader = ctx.import_core(PLUGIN_ID, PACKAGE, "symbol_reader")

    identity = _read_identity(ctx, args)
    spec = _arch_spec(analysis, arch_module, errors, identity)
    image_base = parse_address(analysis["image_base"], "analysis.image_base")
    section_starts = [parse_address(item["start"], "section start") for item in analysis.get("sections", [])]
    origin = min([image_base] + section_starts)  # bn_adapter._origin: the lowest mapped address
    real_sections = _sections(analysis, layout, origin)
    skips = _Skips()
    raw = _functions(analysis, models, errors, spec, origin, skips)
    raw += _data_variables(analysis, models, errors, origin, skips)
    supplied_types = _types(analysis, models, errors, skips) if args["include_dwarf"] else []
    missing: List[str] = []
    if args["include_dwarf"]:
        known = {info.name for info in supplied_types}
        references = {symbol.type_name for symbol in raw if symbol.type_name is not None}
        references |= {p.type_name for symbol in raw for p in symbol.params or () if p.type_name is not None}
        missing = sorted(references - known)
        raw, supplied_types = _complete_data_types(raw, supplied_types, models, errors)
    if skips.total:
        ctx.warn(f"{skips.total} supplied entries cannot be represented and were skipped (see data.skipped)")
    ctx.check()
    try:  # the same pipeline as bn_adapter.collect
        symbols = models.normalize_symbols(raw)
        planned = layout.plan_sections(symbols, real_sections)
        symbols = models.normalize_symbols(list(symbols) + derived.chunk_symbols(symbols))
        symbols = models.normalize_symbols(list(symbols) + derived.mapping_symbols(symbols, planned, spec))
        planned = layout.plan_sections(symbols, planned)
        types = models.normalize_types(supplied_types)
    except errors.ExportError as exc:
        raise InputError(f"the supplied analysis cannot be exported: {exc}") from None
    if not any(symbol.kind is not models.SymbolKind.LABEL for symbol in symbols):
        raise InputError("nothing to export: the analysis holds no function or data symbol that can be represented",
                         details={"skipped": skips.total})
    if missing:
        ctx.warn(f"{len(missing)} type names are referenced but not defined in analysis.types (for example "
                 f"{missing[0]!r}); the DWARF writer drops those references (data variables get unsigned "
                 "char[size] instead)")
    ctx.check()

    entry = None
    if "entry_point" in analysis:
        entry_address = parse_address(analysis["entry_point"], "analysis.entry_point")
        entry = entry_address - origin if entry_address >= origin else None
    cu_name, comp_dir, file_label = _compile_unit(models, dwarf_writer.DEFAULT_CU_NAME, analysis.get("module_name"))
    build_id = identity.uuid if identity is not None else None
    runtime = parse_address(args["runtime_base"], "runtime_base") if "runtime_base" in args else image_base
    image_offset = image_base - origin
    elf_module = identity is not None and identity.format == "elf"
    lldb_uuid = identity.uuid_text if identity is not None and identity.format in ("elf", "pe") else None
    try:
        if args["include_dwarf"]:
            elf = dwarf_writer.write_dwarf(symbols, types, spec, origin, cu_name=cu_name, comp_dir=comp_dir,
                                           sections=planned, build_id=build_id)
        else:
            elf = elf_writer.write_elf_symtab(symbols, spec, origin, sections=planned, build_id=build_id)
        ctx.check()
        linker_map = map_writer.write_linker_map(symbols, origin, module_name=_module_stem(file_label),
                                                 bits=spec.bits, sections=planned, entry=entry,
                                                 preferred_base=image_base)
        common = {"symbol_file": args["symbol_file"], "verify_limit": args["verify_limit"], "sections": planned,
                  "image_offset": image_offset, "file_base": origin}
        gdb = script_gen.gdb_script(symbols, runtime, build_id_path=identity.gdb_build_id_path if elf_module
                                    else None, **common)
        lldb = script_gen.lldb_script(symbols, runtime, uuid=lldb_uuid, elf_module=elf_module, **common)
    except errors.ExportError as exc:
        raise InputError(f"the supplied analysis cannot be exported: {exc}") from None
    ctx.check()
    try:  # read the file back exactly as the plugin's round-trip tests do
        verified = symbol_reader.read_symbol_file(elf, origin)
    except errors.SymbolExporterError as exc:
        raise InternalError(f"the generated symbol file does not read back: {exc}") from None
    verified_kinds = [symbol.kind for symbol in verified.symbols]

    ints = _Ints(ctx)
    index = layout.SectionIndex(planned)
    sections_out = [
        {"name": section.name, "start": hex_address(origin + section.start), "size": ints(section.size),
         "kind": section.kind.value, "synthetic": section.synthetic}
        for section in planned[:MAX_LISTED_SECTIONS]
    ]
    if len(planned) > MAX_LISTED_SECTIONS:
        ctx.mark_truncated(f"only the first {MAX_LISTED_SECTIONS} of {len(planned)} planned sections are listed")
    items = []
    for symbol in symbols:
        section = index.section_of(symbol.addr)
        items.append(_symbol_item(symbol, origin, ints, section.name if section is not None else None))
    kinds = [symbol.kind for symbol in symbols]
    return {
        "architecture": {"name": spec.name, "machine": spec.machine, "bits": spec.bits,
                         "endianness": spec.byte_order, "flags": hex_address(spec.flags), "thumb_bit": spec.thumb_bit},
        "image_base": hex_address(image_base),
        "origin": hex_address(origin),
        "identity": ({"format": identity.format, "uuid": identity.uuid_text} if identity is not None else None),
        "counts": {
            "functions": sum(1 for s in symbols if s.kind is models.SymbolKind.FUNC and not s.symtab_only),
            "objects": kinds.count(models.SymbolKind.OBJECT),
            "labels": kinds.count(models.SymbolKind.LABEL),
            "aliases": sum(1 for s in symbols if s.symtab_only),
            "types": len(types),
            "sections": len(planned),
        },
        "skipped": {"total": skips.total, "items": skips.items},
        "sections": sections_out,
        "symbol_file": {
            "format": sniff_format(elf).format,
            "size": len(elf),
            "sha256": _sha256(elf),
            "dwarf": verified.has_dwarf,
            "build_id": verified.build_id.hex() if verified.build_id else None,
            "verified": {"symbols": len(verified.symbols),
                         "functions": verified_kinds.count(models.SymbolKind.FUNC),
                         "objects": verified_kinds.count(models.SymbolKind.OBJECT),
                         "types": len(verified.types), "dwarf_units": len(verified.units)},
        },
        "linker_map": _text_artifact(linker_map),
        "gdb_script": _text_artifact(gdb),
        "lldb_script": _text_artifact(lldb),
        "symbols": ctx.page(items, args["offset"], args["limit"]),
    }


# ---------------------------------------------------------------------------
# tool specifications
# ---------------------------------------------------------------------------

_NAME_CONTAINS = {"type": "string", "minLength": 1, "maxLength": 256,
                  "description": "Only items whose name contains this text (case-insensitive)."}

TOOLS = [
    define_tool(
        name="symbol-exporter.identify",
        title="Identify a binary for symbol-file matching",
        description=(
            "Read the identity a debugger matches a separate symbol file against: the GNU build-id note of an ELF "
            "file, the CodeView (RSDS) GUID and age of a PE file, or the LC_UUID of a Mach-O file. Returns LLDB's "
            "module UUID, GDB's build-id and .build-id path, the PDB symbol-server key for PE files, and the ELF "
            "header fields (class, byte order, machine, flags, OS ABI)."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema({"path": dict(PATH_SCHEMA)}, ["path"]),
        impl=_identify,
        data_schema=IDENTIFY_DATA_SCHEMA,
    ),
    define_tool(
        name="symbol-exporter.list_symbols",
        title="List the symbols of an ELF symbol file",
        description=(
            "Read the .symtab of an ELF file (an exported symbol file or any unstripped ELF binary) merged with its "
            "DWARF information: names, addresses, sizes, kinds, bindings, Thumb flags, return types, prototypes, "
            "scopes and split-function ranges, plus the ELF header, sections, build-id and DWARF summary. Symbols "
            "are paged and can be filtered by kind and name."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "kind": {"type": "string", "enum": list(_KIND_FILTERS), "default": "all",
                         "description": "Only symbols of this kind (default all)."},
                "name_contains": dict(_NAME_CONTAINS),
                "offset": offset_schema("Index of the first symbol to return."),
                "limit": limit_schema(100, 1000, "Most symbols to return (default 100)."),
            },
            ["path"],
        ),
        impl=_list_symbols,
        data_schema=LIST_DATA_SCHEMA,
    ),
    define_tool(
        name="symbol-exporter.parse_map",
        title="Parse a linker map file",
        description=(
            "Parse an MSVC- or IDA-style linker map (text): module name, preferred load address, entry point, the "
            "section table and the publics and static symbols with their section:offset locations and absolute "
            "addresses. Publics are paged and can be filtered by name; counts say how many could be imported as "
            "symbols."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "name_contains": dict(_NAME_CONTAINS),
                "offset": offset_schema("Index of the first public to return."),
                "limit": limit_schema(100, 1000, "Most publics to return (default 100)."),
            },
            ["path"],
        ),
        impl=_parse_map,
        data_schema=MAP_DATA_SCHEMA,
    ),
    define_tool(
        name="symbol-exporter.verify_script",
        title="Verify a GDB or LLDB symbol-loading script",
        description=(
            "Check a GDB or LLDB script that loads a symbol file against the safe command subset the plugin "
            "generates (add-symbol-file, set $var, info symbol; target symbols/modules add, target modules load, "
            "image lookup): quoting, control characters, hexadecimal addresses and $variable expressions. Returns "
            "a verdict with the first problem and its line, or the symbol files, variables, section addresses and "
            "looked-up addresses with every expression evaluated."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "script": {"type": "string", "maxLength": MAX_SCRIPT_CHARS, "description": "The script text."},
                "dialect": {"type": "string", "enum": ["gdb", "lldb"], "description": "Debugger the script is for."},
                "offset": offset_schema("Index of the first evaluated address to return."),
                "limit": limit_schema(100, 1000, "Most evaluated addresses to return (default 100)."),
            },
            ["script", "dialect"],
        ),
        impl=_verify_script,
        data_schema=VERIFY_DATA_SCHEMA,
    ),
    define_tool(
        name="symbol-exporter.compute_export",
        title="Compute an ELF/DWARF symbol export",
        description=(
            "Run the plugin's export pipeline on functions, data variables, sections and types taken from Binary "
            "Ninja: plan non-overlapping sections, add chunk and ARM/AArch64 mapping symbols, build the ELF symbol "
            "file (with DWARF types and prototypes unless include_dwarf is false), the MSVC-style linker map and "
            "the GDB/LLDB loading scripts. Returns the exported symbols (paged) with their sections, entries that "
            "cannot be represented, the symbol file's size, SHA-256 and read-back counts (the file itself is not "
            "returned), and the map and scripts as text (clipped at 16 KiB). Optional path: the analysed file, "
            "whose build-id or CodeView GUID is embedded as the plugin does."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_binary_info", "bn_functions", "function_at", "decompile_function", "list_sections",
                    "list_segments", "list_data_items", "get_data_decl", "get_entry_points", "get_type_info",
                    "list_local_types"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "path": dict(PATH_SCHEMA, description="Optional: absolute path of the analysed file, read only for "
                             "its identity (build-id / CodeView GUID / LC_UUID); inside BN_ORCH_ALLOWED_ROOTS."),
                "include_dwarf": {"type": "boolean", "default": True,
                                  "description": "Write DWARF types and prototypes (default true)."},
                "symbol_file": {"type": "string", "minLength": 1, "maxLength": 1024, "default": "symbols.elf",
                                "description": "Path the scripts load the symbol file from (default symbols.elf)."},
                "runtime_base": address_schema("Image base of the running module the scripts target (default: "
                                               "analysis.image_base)."),
                "verify_limit": {"type": "integer", "minimum": 0, "maximum": MAX_VERIFY_LIMIT, "default": 16,
                                 "description": "Verification lookups appended to each script (default 16)."},
                "offset": offset_schema("Index of the first exported symbol to return."),
                "limit": limit_schema(100, 1000, "Most exported symbols to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_compute_export,
        data_schema=EXPORT_DATA_SCHEMA,
    ),
]
