"""Adapter for the nim-recover plugin (Nim Recover): one none tool, one raw_bytes tool, one bn_analysis tool.

The plugin recovers what the Nim compiler leaves in a binary: demangled
procedure and module names, NimStringV1/NimStringV2 string literals and
run-time type names.  Three parts of its pure core are useful without a live
Binary Ninja session:

* ``demangle`` (``none``) -- decode one or more Nim mangled symbol names to
  ``module::name`` with scheme, kind, counter, resolved module path and any
  C++ wrapper parameters (``nim_recover.core.demangle.demangle``).  No file is
  needed.
* ``analyze`` (``raw_bytes``) -- detect whether a file is a Nim program, and
  recover its string literals, run-time type names and standard-library source
  paths (``nim_recover.core.recover.analyze``).  The core consumes a mapped
  ``image.MemoryImage``, not a container, so this adapter maps the ELF or PE
  sections itself (skipping zero-fill memory) and, for ELF, feeds the file's
  own symbol table in so that functions are demangled and grouped into modules.
* ``classify_symbols`` (``bn_analysis``) -- demangle the function and data
  symbols Binary Ninja lists and group them into Nim modules and component
  paths, the read-only rename plan the plugin's Rename Functions and Group
  into Components would apply (``recover.analyze`` on an empty image plus the
  supplied symbols, then ``report.function_names`` and ``recover.component_path``).

Nothing here needs or derives Binary Ninja analysis from bytes: the live
plugin applies the result (renames, data types, labels, components), which this
adapter does not do.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional, Tuple

from ..errors import AnalysisError, InputError, UnsupportedBinaryError
from .base import (
    BN_ANALYSIS,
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

PLUGIN_ID = "nim-recover"
PACKAGE = "nim_recover"

# -- fixed taxonomies verified against the core --------------------------------
#: nim_recover.core.demangle SCHEME_* constants (the complete set of naming schemes).
SCHEMES = ("nim-2.4", "nim-1.6", "nim-1.6.0", "nim-hash", "nim-itanium", "nim-init", "nim-init-legacy",
           "nim-fixed", "nim-generated")
#: nim_recover.core.demangle KIND_* constants (the complete set of symbol kinds).
KINDS = ("proc", "init", "datinit", "hcrinit", "main", "runtime", "rtti", "literal", "marker")
#: nim_recover.core.modulename category constants.
CATEGORIES = ("stdlib", "project", "nimble")
#: nim_recover.core.demangle NimSymbol.wrapper values (empty, or the C++ mangling that was removed).
WRAPPERS = ("", "itanium", "msvc")
#: nim_recover.core.strings KIND_V1 / KIND_V2, or "" when no literal layout was found.
STRING_KINDS = ("v1", "v2", "")
#: nim_recover.core.modulename STYLE_ORDS / STYLE_DIGITS (the unique-module-name style), or null.
STYLES = ("ords", "digits")
#: The analysis parts recover.analyze can run (NimAnalysis.decoded).
DECODED_PARTS = ("symbols", "strings", "rtti")

# -- caps ----------------------------------------------------------------------
#: nim_recover.core.demangle.MAX_SYMBOL: longest symbol the core looks at.
MAX_SYMBOL = 4096
#: Names demangle accepts in one call (a crafted name can cost a fraction of a second; see the core's note).
MAX_NAMES_IN = 1000
#: Binary Ninja symbols classify_symbols accepts (a large Nim program has tens of thousands).
MAX_BN_SYMBOLS = 200_000
#: Longest text taken from the binary (nim_recover.core.report.MAX_NAME); names and paths are cut to it.
MAX_TEXT = 4096
#: Longest string-literal value shown (the full value, up to 64 MiB, stays in the binary).
VALUE_CHARS = 512
#: C++ wrapper parameter types listed per symbol.
MAX_PARAMS = 64
#: NimStringV2 constant addresses listed per literal.
MAX_REFS = 64
#: Evidence / build-hint / marker lines kept (the core produces only a handful).
MAX_LINES = 256
#: Demangled symbols, modules, type chains, type information records and source paths analyze returns before
#: it marks the result truncated (the one list that grows without bound, the string literals, is paged instead).
MAX_SYMBOLS_OUT = 1000
MAX_MODULES = 5000
MAX_CHAINS = 1000
MAX_INFOS = 1000
MAX_SOURCES = 1000
#: Section headers read from an ELF or PE file.
MAX_SECTIONS = 4096

# -- ELF / PE constants --------------------------------------------------------
_SHF_WRITE = 0x1
_SHF_ALLOC = 0x2
_SHF_EXECINSTR = 0x4
_SHT_SYMTAB = 2
_SHT_STRTAB = 3
_SHT_NOBITS = 8
_SHT_DYNSYM = 11
_STT_NOTYPE = 0
_STT_OBJECT = 1
_STT_FUNC = 2
#: Zero-fill section names (ELF and Mach-O): no literal, type name or source path lives in them.
_SKIPPED_SECTIONS = frozenset({".bss", ".tbss", ".sbss", "__bss", "__common", "__thread_bss"})
_IMAGE_SCN_CNT_CODE = 0x20
_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_SCN_MEM_WRITE = 0x80000000

# ---------------------------------------------------------------------------
# data-schema fragments
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
STR = {"type": "string"}
STR_OR_NULL = {"type": ["string", "null"]}
STR_LIST = {"type": "array", "maxItems": MAX_LINES, "items": {"type": "string"}}

MODULE = {
    "type": ["object", "null"],
    "required": ["category", "path", "name", "package", "nim_version", "raw"],
    "properties": {
        "category": {"enum": list(CATEGORIES),
                     "description": "Where the module lives: stdlib (standard library), project (the analysed "
                     "program) or nimble (a Nimble package)."},
        "path": dict(STR, description="The module path inside its root, without .nim (std/strutils, main)."),
        "name": dict(STR, description="Last component of the path (strutils, main)."),
        "package": dict(STR_OR_NULL, description="Nimble package name for a nimble module, else null."),
        "nim_version": dict(STR_OR_NULL, description="Compiler version the path reveals (from a nim-x.y.z library "
                            "directory), else null."),
        "raw": dict(STR, description="The module path exactly as it was decoded, before classification."),
    },
}

SYMBOL = {
    "type": "object",
    "required": ["address", "raw", "kind", "name", "qualified", "function", "scheme", "module", "encoded_module",
                 "counter", "wrapper", "params", "owner", "suffix", "type_name", "exact"],
    "properties": {
        "address": dict(HEX, description="Address of the symbol (a 0x hex string)."),
        "raw": dict(STR, description="The mangled symbol name as stored in the binary."),
        "kind": {"enum": list(KINDS),
                 "description": "proc (procedure or global), init/datinit/hcrinit (module initialisation), main "
                 "(generated entry point), runtime (runtime procedure by its plain name), rtti (type information), "
                 "literal (literal temporary), marker (GC marker)."},
        "name": dict(STR, description="The decoded Nim identifier (operators and escapes decoded)."),
        "qualified": dict(STR, description="module::name, or just name when the module is unknown."),
        "function": {"type": "boolean", "description": "True when the symbol is a function (else a data symbol)."},
        "scheme": {"enum": list(SCHEMES),
                   "description": "The naming scheme the symbol matched (nim-2.4, nim-1.6, nim-hash, nim-itanium "
                   "for --debugger:native names, nim-init, nim-fixed for runtime/entry points, nim-generated)."},
        "module": dict(MODULE, description="The resolved module the symbol belongs to, or null when unknown."),
        "encoded_module": dict(STR, description="The module as written in the symbol (a unique module name or a "
                               "mangled path); empty when the symbol spells no module."),
        "counter": dict(STR, description="The disambiguator (u56, c3, 56) or signature hash; empty when none."),
        "wrapper": {"enum": list(WRAPPERS),
                    "description": "itanium or msvc when a C++ compiler's mangling was removed (params then holds "
                    "its parameter types); empty otherwise."},
        "params": {"type": "array", "maxItems": MAX_PARAMS, "items": {"type": "string"},
                   "description": "C++ wrapper parameter types, rendered Nim-like; empty unless wrapper is set."},
        "owner": dict(STR_OR_NULL, description="The owning module or routine of a --debugger:native name, else null."),
        "suffix": dict(STR, description="A compiler suffix that was stripped (.cold, @16); empty when none."),
        "type_name": dict(STR_OR_NULL, description="The type a type-information symbol describes, when the symbol "
                          "spells it, else null."),
        "exact": {"type": "boolean", "description": "False when the identifier could only be decoded approximately."},
    },
}

MODULE_ROW = {
    "type": "object",
    "required": ["key", "module", "component", "function_count", "data_count", "init_count"],
    "properties": {
        "key": {"type": "array", "items": {"type": "string"}, "maxItems": 8,
                "description": "The module's grouping identity (category first)."},
        "module": dict(MODULE, description="The module path and classification."),
        "component": {"type": "array", "items": {"type": "string"}, "maxItems": 8,
                      "description": "The component path its functions are grouped under "
                      "(Nim/<category>/[package/]<module>)."},
        "function_count": {"type": "integer", "minimum": 0,
                           "description": "Number of the module's procedure symbols."},
        "data_count": {"type": "integer", "minimum": 0, "description": "Number of the module's data symbols."},
        "init_count": {"type": "integer", "minimum": 0,
                       "description": "Number of the module's initialisation procedures."},
    },
}

LITERAL = {
    "type": "object",
    "required": ["address", "kind", "length", "data_address", "value", "refs"],
    "properties": {
        "address": dict(HEX, description="Address of the literal object (the NimStringV1 header or the "
                        "NimStringV2 payload)."),
        "kind": {"enum": ["v1", "v2"], "description": "NimStringV1 (refc) or NimStringV2 (ARC/ORC) layout."},
        "length": {"type": "integer", "minimum": 0, "description": "Number of characters (without the NUL)."},
        "data_address": dict(HEX, description="Address of the first character."),
        "value": dict(STR, description="The decoded text (UTF-8 where valid, other bytes as escapes; cut for "
                      "display to the first few hundred characters)."),
        "refs": {"type": "array", "maxItems": MAX_REFS, "items": HEX,
                 "description": "Addresses of NimStringV2 constants that point at this payload."},
    },
}
LITERAL_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {
        "items": {"type": "array", "items": LITERAL},
        "total": {"type": "integer", "minimum": 0},
        "offset": {"type": "integer", "minimum": 0},
        "limit": {"type": "integer", "minimum": 1},
        "returned": {"type": "integer", "minimum": 0},
        "truncated": {"type": "boolean"},
        "next_offset": {"type": ["integer", "null"], "minimum": 0},
    },
}
STRINGS = {
    "type": ["object", "null"],
    "required": ["kind", "scan_truncated", "total", "literals"],
    "properties": {
        "kind": {"enum": list(STRING_KINDS),
                 "description": "The literal layout the binary uses: v1, v2, or empty when no literal was found."},
        "scan_truncated": {"type": "boolean",
                           "description": "True when the core's literal scan hit one of its caps."},
        "total": {"type": "integer", "minimum": 0, "description": "Number of literals found (before paging)."},
        "literals": LITERAL,  # replaced with the page object at build time via LITERAL_PAGE
    },
}
STRINGS["properties"]["literals"] = LITERAL_PAGE

TYPE_CHAIN = {
    "type": "object",
    "required": ["address", "text", "types"],
    "properties": {
        "address": dict(HEX, description="Address of the type-chain string."),
        "text": dict(STR, description="The raw |A|B|...|RootObj| inheritance string (cut for display)."),
        "types": {"type": "array", "maxItems": 64, "items": {"type": "string"},
                  "description": "The qualified type names, most derived first."},
    },
}
TYPE_INFO = {
    "type": "object",
    "required": ["address", "type", "name", "name_address", "size", "align", "depth", "destructor", "trace",
                 "display"],
    "properties": {
        "address": dict(HEX, description="Address of the TNimTypeV2 record."),
        "type": dict(STR, description="The qualified type name."),
        "name": dict(STR, description="The raw name string the record points at (cut for display)."),
        "name_address": dict(HEX, description="Address of that name string."),
        "size": {"type": "integer", "minimum": 0, "description": "Size of a value of the type, in bytes."},
        "align": {"type": "integer", "minimum": 0, "description": "Alignment of the type, in bytes."},
        "depth": {"type": "integer", "minimum": 0, "description": "Inheritance depth."},
        "destructor": dict(HEX, description="Address of the destructor (0x0 when none)."),
        "trace": dict(HEX, description="Address of the trace procedure (0x0 when none)."),
        "display": dict(HEX, description="Address of the display array (0x0 when none)."),
    },
}
SOURCE_PATH = {
    "type": "object",
    "required": ["address", "path", "nim_version"],
    "properties": {
        "address": dict(HEX, description="Address of the .nim path string."),
        "path": dict(STR, description="The source file path (cut for display)."),
        "nim_version": dict(STR_OR_NULL, description="The compiler version a standard-library path reveals, "
                            "else null."),
    },
}

DETECTION = {
    "type": "object",
    "required": ["is_nim", "score", "confidence", "evidence", "markers"],
    "properties": {
        "is_nim": {"type": "boolean", "description": "True when the evidence score reaches the detection threshold."},
        "score": {"type": "number", "minimum": 0, "description": "The weighted evidence score."},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1,
                       "description": "The score scaled to 0..1 (1 at three times the threshold)."},
        "evidence": dict(STR_LIST, description="The lines of evidence that make up the score."),
        "markers": dict(STR_LIST, description="The Nim runtime strings found in the binary."),
    },
}
BUILD = {
    "type": "object",
    "required": ["nim_version", "version_range", "memory", "backend", "debug_info", "stack_traces",
                 "unique_name_style", "reasons"],
    "properties": {
        "nim_version": dict(STR_OR_NULL, description="The exact compiler version when known, else null."),
        "version_range": dict(STR, description="The compiler version or range the evidence supports (for example "
                              ">= 2.4, 1.6.2 - 1.6.18, <= 1.4); empty when unknown."),
        "memory": dict(STR, description="Memory management: 'refc (NimStringV1)', 'ARC/ORC (NimStringV2)' or empty "
                       "when unknown."),
        "backend": dict(STR, description="Compiler backend: 'C', 'C++ (MSVC)', 'C++ (Itanium ABI)' or empty."),
        "debug_info": {"type": "boolean", "description": "True when names use Nim's --debugger:native encoding."},
        "stack_traces": {"type": "boolean", "description": "True when the build keeps stack traces."},
        "unique_name_style": {"type": ["string", "null"], "enum": [*STYLES, None],
                              "description": "The unique-module-name style: ords (Nim <= 2.0), digits (Nim >= 2.2), "
                              "or null when undecided."},
        "reasons": dict(STR_LIST, description="Why these build hints were chosen."),
    },
}

DEMANGLE_ITEM = {
    "type": "object",
    "required": ["raw", "matched", "symbol"],
    "properties": {
        "raw": dict(STR, description="The input name."),
        "matched": {"type": "boolean", "description": "True when the name is a Nim symbol."},
        "symbol": {
            "type": ["object", "null"],
            "required": ["kind", "name", "qualified", "scheme", "module", "encoded_module", "counter", "wrapper",
                         "params", "owner", "suffix", "type_name", "operator", "exact"],
            "properties": {
                "kind": {"enum": list(KINDS), "description": "The symbol kind (see the analyze symbols field)."},
                "name": dict(STR, description="The decoded Nim identifier."),
                "qualified": dict(STR, description="module::name, or just name when the module is unknown."),
                "scheme": {"enum": list(SCHEMES), "description": "The naming scheme matched."},
                "module": dict(MODULE, description="The resolved module path, or null when unknown."),
                "encoded_module": dict(STR, description="The module as written in the symbol; empty when none."),
                "counter": dict(STR, description="The disambiguator or signature hash; empty when none."),
                "wrapper": {"enum": list(WRAPPERS), "description": "itanium/msvc when a C++ mangling was removed."},
                "params": {"type": "array", "maxItems": MAX_PARAMS, "items": {"type": "string"},
                           "description": "C++ wrapper parameter types; empty unless wrapper is set."},
                "owner": dict(STR_OR_NULL, description="Owner of a --debugger:native name, else null."),
                "suffix": dict(STR, description="A stripped compiler suffix; empty when none."),
                "type_name": dict(STR_OR_NULL, description="The type a type-information symbol names, else null."),
                "operator": {"type": "boolean", "description": "True when the name decoded to an operator."},
                "exact": {"type": "boolean", "description": "False when the decode is only approximate."},
            },
        },
    },
}
DEMANGLE_DATA = {
    "type": "object",
    "required": ["count", "matched", "results"],
    "properties": {
        "count": {"type": "integer", "minimum": 0, "description": "Number of names given."},
        "matched": {"type": "integer", "minimum": 0, "description": "How many were Nim symbols."},
        "results": {
            "type": "object",
            "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
            "properties": {
                "items": {"type": "array", "items": DEMANGLE_ITEM},
                "total": {"type": "integer", "minimum": 0},
                "next_offset": {"type": ["integer", "null"], "minimum": 0},
            },
        },
    },
}

FILE = {
    "type": "object",
    "required": ["name", "size", "format"],
    "properties": {
        "name": dict(STR, description="Base name of the analysed file."),
        "size": {"type": "integer", "minimum": 0, "description": "Size of the file in bytes."},
        "format": {"enum": ["elf", "pe"], "description": "Container format the adapter mapped."},
    },
}

ANALYZE_DATA = {
    "type": "object",
    "required": ["file", "pointer_size", "big_endian", "decoded", "detection", "build", "symbol_count",
                 "symbols", "modules", "strings", "type_chains", "type_infos", "source_paths"],
    "properties": {
        "file": FILE,
        "pointer_size": {"enum": [4, 8], "description": "Pointer size of the target."},
        "big_endian": {"type": "boolean", "description": "True when the target is big-endian."},
        "decoded": {"type": "array", "maxItems": 3, "items": {"enum": list(DECODED_PARTS)},
                    "description": "The analysis parts that ran (symbols, strings, rtti)."},
        "detection": DETECTION,
        "build": BUILD,
        "symbol_count": {"type": "integer", "minimum": 0,
                         "description": "Total demangled symbols (symbols may list fewer; see truncated)."},
        "symbols": {"type": "array", "maxItems": MAX_SYMBOLS_OUT, "items": SYMBOL,
                    "description": "Demangled symbols from the file's own symbol table (ELF only). For the complete "
                    "symbol plan from a Binary Ninja session use nim-recover.classify_symbols."},
        "modules": {"type": "array", "maxItems": MAX_MODULES, "items": MODULE_ROW,
                    "description": "The modules the symbols reveal, with per-module symbol counts."},
        "strings": dict(STRINGS, description="The recovered string literals (paged), or null when the string scan "
                        "did not run."),
        "type_chains": {"type": "array", "maxItems": MAX_CHAINS, "items": TYPE_CHAIN,
                        "description": "Nim 1.6 ARC/ORC inheritance chains found in data."},
        "type_infos": {"type": "array", "maxItems": MAX_INFOS, "items": TYPE_INFO,
                       "description": "Statically initialised TNimTypeV2 records with a name (Nim 2 nimTypeNames)."},
        "source_paths": {"type": "array", "maxItems": MAX_SOURCES, "items": SOURCE_PATH,
                         "description": ".nim source paths left in the binary (stack-trace builds)."},
    },
}

ENTRY = {
    "type": "object",
    "required": ["address", "raw", "kind", "name", "qualified", "short_name", "full_name", "function", "scheme",
                 "module", "component_path"],
    "properties": {
        "address": dict(HEX, description="Address of the symbol."),
        "raw": dict(STR, description="The mangled symbol name as supplied."),
        "kind": {"enum": list(KINDS), "description": "The symbol kind."},
        "name": dict(STR, description="The decoded Nim identifier."),
        "qualified": dict(STR, description="module::name, or just name when the module is unknown."),
        "short_name": dict(STR_OR_NULL, description="The name the plugin would set (module-local), or null when it "
                           "would keep the current name (entry points and runtime procedures)."),
        "full_name": dict(STR_OR_NULL, description="The full module::name the plugin would set, or null when it "
                          "would keep the current name."),
        "function": {"type": "boolean", "description": "True for a function symbol, false for a data symbol."},
        "scheme": {"enum": list(SCHEMES), "description": "The naming scheme matched."},
        "module": dict(MODULE, description="The resolved module, or null when unknown."),
        "component_path": {"type": ["array", "null"], "maxItems": 8, "items": {"type": "string"},
                           "description": "The component path the function would be grouped under, or null when the "
                           "module is unknown."},
    },
}
CLASSIFY_DATA = {
    "type": "object",
    "required": ["is_nim", "score", "build", "symbol_count", "demangled_count", "entries", "modules"],
    "properties": {
        "is_nim": {"type": "boolean", "description": "True when the symbols alone reach the detection threshold."},
        "score": {"type": "number", "minimum": 0, "description": "The weighted evidence score from the symbols."},
        "build": BUILD,
        "symbol_count": {"type": "integer", "minimum": 0, "description": "Number of symbols supplied."},
        "demangled_count": {"type": "integer", "minimum": 0,
                            "description": "How many supplied symbols decoded as Nim symbols."},
        "entries": {
            "type": "object",
            "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
            "properties": {
                "items": {"type": "array", "items": ENTRY},
                "total": {"type": "integer", "minimum": 0},
                "next_offset": {"type": ["integer", "null"], "minimum": 0},
            },
        },
        "modules": {"type": "array", "maxItems": MAX_MODULES, "items": MODULE_ROW,
                    "description": "The modules the symbols group into, with per-module symbol counts."},
    },
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _hex(value: int) -> str:
    """The output form of an address; a value pushed past 2**64 by a hostile file is wrapped and flagged."""
    if isinstance(value, int) and not isinstance(value, bool) and not 0 <= value <= MAX_ADDRESS:
        ctx = current_context()
        if ctx is not None:
            ctx.warn("some addresses lie outside 0 .. 2**64-1 (corrupt or hostile data); they are shown "
                     "modulo 2**64")
        value &= MAX_ADDRESS
    return hex_address(value)


def _module_dict(module: Any) -> Optional[Dict[str, Any]]:
    if module is None:
        return None
    return {"category": module.category, "path": module.path, "name": module.name, "package": module.package,
            "nim_version": module.nim_version, "raw": module.raw}


def _symbol_dict(core: Any, entry: Any) -> Dict[str, Any]:
    s = entry.symbol
    names = core.report.function_names(entry)
    qualified = names[1] if names else s.qualified
    return {
        "address": _hex(entry.address),
        "raw": s.raw[:MAX_TEXT],
        "kind": s.kind,
        "name": s.name[:MAX_TEXT],
        "qualified": qualified[:MAX_TEXT],
        "function": bool(entry.is_function),
        "scheme": s.scheme,
        "module": _module_dict(entry.module),
        "encoded_module": s.encoded_module[:MAX_TEXT],
        "counter": s.counter[:MAX_TEXT],
        "wrapper": s.wrapper,
        "params": [p[:MAX_TEXT] for p in s.params[:MAX_PARAMS]],
        "owner": s.owner[:MAX_TEXT] if s.owner is not None else None,
        "suffix": s.suffix[:MAX_TEXT],
        "type_name": s.type_name[:MAX_TEXT] if s.type_name is not None else None,
        "exact": bool(s.exact),
    }


def _module_row(core: Any, module: Any) -> Dict[str, Any]:
    return {
        "key": [str(part) for part in module.key[:8]],
        "module": _module_dict(module.path),
        "component": [str(part) for part in core.recover.component_path(module.path)[:8]],
        "function_count": len(module.functions),
        "data_count": len(module.data),
        "init_count": len(module.init),
    }


def _build_dict(hints: Any) -> Dict[str, Any]:
    return {
        "nim_version": hints.nim_version,
        "version_range": hints.version_range,
        "memory": hints.memory,
        "backend": hints.backend,
        "debug_info": bool(hints.debug_info),
        "stack_traces": bool(hints.stack_traces),
        "unique_name_style": hints.style,
        "reasons": [r[:MAX_TEXT] for r in hints.reasons[:MAX_LINES]],
    }


def _cap(ctx: CallContext, items: List[Any], limit: int, noun: str) -> List[Any]:
    """The first ``limit`` of ``items``; marks the result truncated when more exist."""
    if len(items) > limit:
        ctx.mark_truncated(f"only the first {limit} {noun} are listed ({len(items)} were found); the rest are "
                           "left out")
        return items[:limit]
    return items


# ---------------------------------------------------------------------------
# container mapping: ELF / PE sections -> (regions, code ranges, symbols)
# ---------------------------------------------------------------------------

_Region = Tuple[int, bytes, str, bool]  # (start, bytes, name, writable)
_Code = Tuple[int, int]
_Sym = Tuple[int, str, bool]  # (address, raw name, is function)


def _cstr(data: bytes, start: int) -> str:
    end = data.find(b"\0", start)
    if end < 0:
        end = len(data)
    return data[start:end].decode("latin-1")


def _map_elf(name: str, data: bytes) -> Tuple[List[_Region], List[_Code], List[_Sym], int, bool]:
    try:
        ei_class = data[4]
        ei_data = data[5]
        if ei_class not in (1, 2) or ei_data not in (1, 2):
            raise UnsupportedBinaryError(f"{name} is an ELF file of an unsupported class or byte order")
        ptrsize = 8 if ei_class == 2 else 4
        big_endian = ei_data == 2
        order = ">" if big_endian else "<"
        if ptrsize == 8:
            e_shoff = struct.unpack_from(order + "Q", data, 0x28)[0]
            e_shentsize = struct.unpack_from(order + "H", data, 0x3A)[0]
            e_shnum = struct.unpack_from(order + "H", data, 0x3C)[0]
            e_shstrndx = struct.unpack_from(order + "H", data, 0x3E)[0]
            sh_fmt = order + "IIQQQQIIQQ"
            sh_size = 64
        else:
            e_shoff = struct.unpack_from(order + "I", data, 0x20)[0]
            e_shentsize = struct.unpack_from(order + "H", data, 0x2E)[0]
            e_shnum = struct.unpack_from(order + "H", data, 0x30)[0]
            e_shstrndx = struct.unpack_from(order + "H", data, 0x32)[0]
            sh_fmt = order + "IIIIIIIIII"
            sh_size = 40
    except struct.error as exc:
        raise AnalysisError(f"{name} has an ELF signature but its header could not be read: {exc}") from None
    if e_shnum == 0 or e_shoff == 0:
        raise UnsupportedBinaryError(f"{name} has no ELF section headers; a stripped binary cannot be mapped from "
                                     "its sections (use nim-recover.classify_symbols with Binary Ninja's symbols)")
    if e_shentsize < sh_size or e_shoff + e_shnum * e_shentsize > len(data):
        raise AnalysisError(f"{name} has an ELF section table that lies outside the file")
    count = min(e_shnum, MAX_SECTIONS)
    sections = []
    try:
        for index in range(count):
            sections.append(struct.unpack_from(sh_fmt, data, e_shoff + index * e_shentsize))
    except struct.error as exc:
        raise AnalysisError(f"{name} has an unreadable ELF section header: {exc}") from None
    # fields: 0 sh_name, 1 sh_type, 2 sh_flags, 3 sh_addr, 4 sh_offset, 5 sh_size, 6 sh_link, ..., 9 sh_entsize
    shstr_off = sections[e_shstrndx][4] if e_shstrndx < len(sections) else 0

    def section_name(field: Tuple[int, ...]) -> str:
        if not shstr_off:
            return ""
        return _cstr(data, shstr_off + field[0])[:256]

    regions: List[_Region] = []
    code: List[_Code] = []
    for field in sections:
        flags, typ, addr, offset, size = field[2], field[1], field[3], field[4], field[5]
        if not flags & _SHF_ALLOC or typ == _SHT_NOBITS or size == 0:
            continue
        if addr < 0 or addr + size > MAX_ADDRESS + 1:
            continue
        if flags & _SHF_EXECINSTR:
            code.append((addr, addr + size))
            continue
        name_text = section_name(field)
        if name_text in _SKIPPED_SECTIONS or offset + size > len(data):
            continue
        regions.append((addr, data[offset:offset + size], name_text, bool(flags & _SHF_WRITE)))
    symbols = _elf_symbols(data, sections, order, ptrsize)
    return regions, code, symbols, ptrsize, big_endian


def _elf_symbols(data: bytes, sections: List[Tuple[int, ...]], order: str, ptrsize: int) -> List[_Sym]:
    """The defined function and data symbols of the first SYMTAB (or DYNSYM) section."""
    table = next((field for field in sections if field[1] in (_SHT_SYMTAB, _SHT_DYNSYM)), None)
    if table is None:
        return []
    link = table[6]
    if not 0 <= link < len(sections):
        return []
    str_off = sections[link][4]
    entsize = table[9] or (24 if ptrsize == 8 else 16)
    if entsize <= 0:
        return []
    base = table[4]
    total = table[5]
    if base + total > len(data):
        return []
    symbols: List[_Sym] = []
    sym_fmt = order + ("IBBHQQ" if ptrsize == 8 else "IIIBBH")
    for index in range(min(total // entsize, MAX_BN_SYMBOLS)):
        try:
            fields = struct.unpack_from(sym_fmt, data, base + index * entsize)
        except struct.error:
            break
        if ptrsize == 8:
            st_name, st_info, _other, st_shndx, st_value, _size = fields
        else:
            st_name, st_value, _size, st_info, _other, st_shndx = fields
        if (st_info & 0xF) not in (_STT_NOTYPE, _STT_OBJECT, _STT_FUNC) or st_shndx == 0:
            continue
        raw = _cstr(data, str_off + st_name)[:MAX_SYMBOL].split("@", 1)[0]
        if raw:
            symbols.append((st_value, raw, (st_info & 0xF) == _STT_FUNC))
    return symbols


def _u16(data: bytes, offset: int) -> Optional[int]:
    return struct.unpack_from("<H", data, offset)[0] if 0 <= offset and offset + 2 <= len(data) else None


def _u32(data: bytes, offset: int) -> Optional[int]:
    return struct.unpack_from("<I", data, offset)[0] if 0 <= offset and offset + 4 <= len(data) else None


def _u64(data: bytes, offset: int) -> Optional[int]:
    return struct.unpack_from("<Q", data, offset)[0] if 0 <= offset and offset + 8 <= len(data) else None


def _map_pe(name: str, data: bytes) -> Tuple[List[_Region], List[_Code], List[_Sym], int, bool]:
    e_lfanew = _u32(data, 0x3C)
    if e_lfanew is None or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise AnalysisError(f"{name} has no readable PE header")
    count = _u16(data, e_lfanew + 6)
    optional_size = _u16(data, e_lfanew + 20)
    optional = e_lfanew + 24
    magic = _u16(data, optional)
    if count is None or optional_size is None or magic not in (0x10B, 0x20B):
        raise AnalysisError(f"{name} has a PE signature but its optional header could not be read")
    ptrsize = 8 if magic == 0x20B else 4
    image_base = _u32(data, optional + 28) if magic == 0x10B else _u64(data, optional + 24)
    if image_base is None or optional_size < 64:
        raise AnalysisError(f"{name} has a PE optional header the adapter cannot read")
    table = optional + optional_size
    regions: List[_Region] = []
    code: List[_Code] = []
    for index in range(min(count, MAX_SECTIONS)):
        entry = table + 40 * index
        if entry + 40 > len(data):
            break
        name_text = data[entry:entry + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        virtual_size, rva, raw_size, raw_offset = struct.unpack_from("<IIII", data, entry + 8)
        characteristics = struct.unpack_from("<I", data, entry + 36)[0]
        mapped = min(raw_size, virtual_size) if virtual_size else raw_size
        mapped = max(0, min(mapped, len(data) - raw_offset))
        va = image_base + rva
        if va + max(virtual_size, mapped) > MAX_ADDRESS + 1:
            continue
        if characteristics & (_IMAGE_SCN_CNT_CODE | _IMAGE_SCN_MEM_EXECUTE):
            code.append((va, va + max(virtual_size, mapped)))
            continue
        if mapped > 0 and name_text not in _SKIPPED_SECTIONS:
            regions.append((va, data[raw_offset:raw_offset + mapped], name_text,
                            bool(characteristics & _IMAGE_SCN_MEM_WRITE)))
    return regions, code, [], ptrsize, False


# ---------------------------------------------------------------------------
# nim-recover.demangle (none)
# ---------------------------------------------------------------------------


def _symbol_result(sym: Any) -> Dict[str, Any]:
    return {
        "kind": sym.kind,
        "name": sym.name[:MAX_TEXT],
        "qualified": sym.qualified[:MAX_TEXT],
        "scheme": sym.scheme,
        "module": _module_dict(sym.module),
        "encoded_module": sym.encoded_module[:MAX_TEXT],
        "counter": sym.counter[:MAX_TEXT],
        "wrapper": sym.wrapper,
        "params": [p[:MAX_TEXT] for p in sym.params[:MAX_PARAMS]],
        "owner": sym.owner[:MAX_TEXT] if sym.owner is not None else None,
        "suffix": sym.suffix[:MAX_TEXT],
        "type_name": sym.type_name[:MAX_TEXT] if sym.type_name is not None else None,
        "operator": bool(sym.operator),
        "exact": bool(sym.exact),
    }


def _demangle(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    demangle = ctx.import_core(PLUGIN_ID, PACKAGE, "demangle")
    names = args["names"]
    style = args.get("style")
    allow_160 = args.get("allow_160", False)
    memo: Dict[str, Any] = {}
    results: List[Dict[str, Any]] = []
    matched = 0
    for index, name in enumerate(names):
        if index % 256 == 0:
            ctx.check()
        if name in memo:
            sym = memo[name]
        else:
            sym = memo[name] = demangle.demangle(name, style=style, allow_160=allow_160)
        if sym is None:
            results.append({"raw": name[:MAX_TEXT], "matched": False, "symbol": None})
        else:
            matched += 1
            results.append({"raw": name[:MAX_TEXT], "matched": True, "symbol": _symbol_result(sym)})
    if names and not matched:
        ctx.warn("none of the names is a Nim symbol; pass the raw (mangled) names exactly as the binary stores them")
    return {
        "count": len(names),
        "matched": matched,
        "results": ctx.page(results, args["offset"], args["limit"]),
    }


# ---------------------------------------------------------------------------
# nim-recover.analyze (raw_bytes)
# ---------------------------------------------------------------------------

_CORE_DEFECTS = (ArithmeticError, LookupError, ValueError, RecursionError, struct.error)


def _analyze(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there is no Nim metadata to recover")
    binary.require_format("elf", "pe")
    if binary.format == "elf":
        regions_raw, code, syms_raw, ptrsize, big_endian = _map_elf(binary.name, binary.data)
    else:
        regions_raw, code, syms_raw, ptrsize, big_endian = _map_pe(binary.name, binary.data)
    image_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "image")
    recover = ctx.import_core(PLUGIN_ID, PACKAGE, "recover")
    strings_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "strings")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    core = _NimCore(recover, ctx.import_core(PLUGIN_ID, PACKAGE, "report"))
    regions = [image_mod.Region(start, data, name, writable) for start, data, name, writable in regions_raw]
    image = image_mod.MemoryImage(regions, ptrsize=ptrsize, big_endian=big_endian, code=code)
    want_symbols = args["symbols"]
    symbols = [recover.SymbolInput(addr, name, is_func) for addr, name, is_func in syms_raw] if want_symbols else []
    if want_symbols and binary.format != "elf":
        ctx.warn("symbol-table parsing is only available for ELF files; for PE symbols use "
                 "nim-recover.classify_symbols with Binary Ninja's symbol list")
    options_kwargs: Dict[str, Any] = {
        "symbols": want_symbols,
        "strings": args["strings"],
        "rtti": args["rtti"],
        "max_strings": args["max_strings"],
        "max_literal": args["max_literal"],
        "allow_160": args.get("allow_160"),
    }
    if "string_kind" in args:
        options_kwargs["string_kind"] = args["string_kind"]
    options = recover.RecoverOptions(**options_kwargs)
    try:
        analysis = recover.analyze(image, symbols, options, cancelled=ctx.should_stop)
    except errors.AnalysisCancelled:
        ctx.check()
        raise
    except errors.ParseError as exc:
        raise AnalysisError(f"the Nim metadata of {binary.name} could not be decoded: {exc}") from None
    except _CORE_DEFECTS as exc:
        raise AnalysisError(f"the Nim metadata of {binary.name} could not be decoded ({type(exc).__name__}: "
                            f"{str(exc)[:200]}); its data is probably corrupt") from None
    for warning in analysis.warnings:
        ctx.warn(warning[:MAX_TEXT])
    detection = analysis.detection
    data: Dict[str, Any] = {
        "file": {"name": binary.name, "size": binary.size, "format": binary.format},
        "pointer_size": analysis.ptrsize,
        "big_endian": bool(analysis.big_endian),
        "decoded": sorted(analysis.decoded),
        "detection": {
            "is_nim": bool(detection.is_nim),
            "score": float(detection.score),
            "confidence": float(detection.confidence),
            "evidence": [item[:MAX_TEXT] for item in list(detection.evidence)[:MAX_LINES]],
            "markers": [item[:MAX_TEXT] for item in list(detection.markers)[:MAX_LINES]],
        },
        "build": _build_dict(analysis.hints),
        "symbol_count": len(analysis.entries),
        "symbols": [_symbol_dict(core, entry)
                    for entry in _cap(ctx, list(analysis.entries), MAX_SYMBOLS_OUT, "demangled symbols")],
        "modules": [_module_row(core, module)
                    for module in _cap(ctx, list(analysis.modules), MAX_MODULES, "modules")],
        "strings": _strings_data(ctx, strings_mod, analysis, args),
        "type_chains": [{"address": _hex(chain.address), "text": chain.text[:MAX_TEXT],
                         "types": [t.qualified[:MAX_TEXT] for t in chain.chain[:64]]}
                        for chain in _cap(ctx, list(analysis.chains), MAX_CHAINS, "type chains")],
        "type_infos": [_info_dict(info) for info in _cap(ctx, list(analysis.type_infos), MAX_INFOS,
                                                         "type information records")],
        "source_paths": [{"address": _hex(path.address), "path": path.path[:MAX_TEXT],
                          "nim_version": path.nim_version}
                         for path in _cap(ctx, list(analysis.sources), MAX_SOURCES, "source paths")],
    }
    if not detection.is_nim:
        ctx.warn(f"{binary.name} does not look like a Nim binary (score {detection.score:g}); the result may be "
                 "empty or coincidental")
    return data


class _NimCore:
    """The two core modules the dict builders need, so helpers take one object."""

    def __init__(self, recover: Any, report: Any) -> None:
        self.recover = recover
        self.report = report


def _info_dict(info: Any) -> Dict[str, Any]:
    return {
        "address": _hex(info.address),
        "type": info.name.type.qualified[:MAX_TEXT],
        "name": info.name.text[:MAX_TEXT],
        "name_address": _hex(info.name.address),
        "size": info.size,
        "align": info.align,
        "depth": info.depth,
        "destructor": _hex(info.destructor),
        "trace": _hex(info.trace),
        "display": _hex(info.display),
    }


def _strings_data(ctx: CallContext, strings_mod: Any, analysis: Any, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    scan = analysis.strings
    if scan is None:
        return None
    page = ctx.page(list(scan.strings), args["offset"], args["limit"])
    page["items"] = [
        {
            "address": _hex(item.address),
            "kind": item.kind,
            "length": item.length,
            "data_address": _hex(item.data_address),
            "value": strings_mod.describe_value(item.value, VALUE_CHARS),
            "refs": [_hex(ref) for ref in item.refs[:MAX_REFS]],
        }
        for item in page["items"]
    ]
    return {"kind": scan.kind, "scan_truncated": bool(scan.truncated), "total": len(scan.strings), "literals": page}


# ---------------------------------------------------------------------------
# nim-recover.classify_symbols (bn_analysis)
# ---------------------------------------------------------------------------


def _classify_symbols(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    recover = ctx.import_core(PLUGIN_ID, PACKAGE, "recover")
    image_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "image")
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    core = _NimCore(recover, report)
    supplied = args["analysis"]["symbols"]
    symbols = []
    for index, item in enumerate(supplied):
        address = parse_address(item["address"], f"analysis.symbols[{index}].address")
        symbols.append(recover.SymbolInput(address, item["name"], bool(item.get("is_function", True))))
    options = recover.RecoverOptions(symbols=True, strings=False, rtti=False, allow_160=args.get("allow_160"))
    image = image_mod.MemoryImage([], ptrsize=8)
    try:
        analysis = recover.analyze(image, symbols, options, cancelled=ctx.should_stop)
    except errors.AnalysisCancelled:
        ctx.check()
        raise
    except errors.ParseError as exc:
        raise InputError(f"the supplied symbols could not be decoded: {exc}") from None
    if not symbols:
        ctx.warn("no symbols were supplied; pass Binary Ninja's function and data symbols (bn_functions, "
                 "get_symbols)")
    entries: List[Dict[str, Any]] = []
    for entry in analysis.entries:
        names = report.function_names(entry)
        entries.append({
            "address": _hex(entry.address),
            "raw": entry.symbol.raw[:MAX_TEXT],
            "kind": entry.symbol.kind,
            "name": entry.symbol.name[:MAX_TEXT],
            "qualified": entry.symbol.qualified[:MAX_TEXT],
            "short_name": names[0][:MAX_TEXT] if names else None,
            "full_name": names[1][:MAX_TEXT] if names else None,
            "function": bool(entry.is_function),
            "scheme": entry.symbol.scheme,
            "module": _module_dict(entry.module),
            "component_path": ([str(part) for part in recover.component_path(entry.module)[:8]]
                               if entry.module is not None else None),
        })
    return {
        "is_nim": bool(analysis.is_nim),
        "score": float(analysis.detection.score),
        "build": _build_dict(analysis.hints),
        "symbol_count": len(symbols),
        "demangled_count": len(analysis.entries),
        "entries": ctx.page(entries, args["offset"], args["limit"]),
        "modules": [_module_row(core, module)
                    for module in _cap(ctx, list(analysis.modules), MAX_MODULES, "modules")],
    }


# ---------------------------------------------------------------------------
# input schemas
# ---------------------------------------------------------------------------

STYLE_SCHEMA = {"enum": list(STYLES),
                "description": "The unique-module-name style to decode with: ords (Nim <= 2.0) or digits "
                "(Nim >= 2.2); default: each name picks the more plausible reading."}
ALLOW_160_SCHEMA = {"type": "boolean", "default": False,
                    "description": "Also accept the single-underscore Nim 1.6.0 form (name_module_N), which plain "
                    "C names can resemble; default false."}

ANALYSIS_SCHEMA = object_schema(
    {
        "symbols": {
            "type": "array",
            "maxItems": MAX_BN_SYMBOLS,
            "description": "The binary's function and data symbols as {address, name, is_function}. From Binary "
            "Ninja: bn_functions gives the functions (is_function true), get_symbols / list_data_items the data "
            "symbols (is_function false); use each symbol's raw (mangled) name.",
            "items": object_schema(
                {
                    "address": address_schema("Address of the symbol."),
                    "name": {"type": "string", "maxLength": MAX_SYMBOL,
                             "description": "The raw (mangled) symbol name as Binary Ninja stores it "
                             "(greet__main_u56)."},
                    "is_function": {"type": "boolean",
                                    "description": "True for a function symbol, false for a data symbol "
                                    "(default true)."},
                },
                ["address", "name"],
            ),
        },
    },
    ["symbols"],
    description="Binary Ninja's function and data symbols for the binary.",
)

TOOLS = [
    define_tool(
        name="nim-recover.demangle",
        title="Demangle Nim symbol names",
        description=(
            "Demangle one or more Nim mangled symbol names to module::name. For each name the result says whether "
            "it is a Nim symbol and, if so, its kind (procedure, module initialisation, runtime, type information, "
            "...), the decoded identifier, the resolved module path, the naming scheme, the counter or signature "
            "hash, and any C++ backend wrapper with its parameter types. Names that are not Nim symbols are "
            "returned with matched=false. No binary is needed."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "names": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_NAMES_IN,
                    "description": "The mangled names to demangle.",
                    "items": {"type": "string", "minLength": 1, "maxLength": MAX_SYMBOL,
                              "description": "A mangled symbol name."},
                },
                "style": dict(STYLE_SCHEMA),
                "allow_160": dict(ALLOW_160_SCHEMA),
                "offset": offset_schema("Index of the first result to return."),
                "limit": limit_schema(100, 1000, "Most results to return (default 100)."),
            },
            ["names"],
        ),
        impl=_demangle,
        data_schema=DEMANGLE_DATA,
    ),
    define_tool(
        name="nim-recover.analyze",
        title="Recover Nim information from a binary",
        description=(
            "Detect whether an ELF or PE file is a Nim program and recover what the compiler left in it: the "
            "detection score and evidence, the compiler version range, memory management and backend, the "
            "NimStringV1/NimStringV2 string literals (paged), the run-time type names (Nim 1.6 inheritance chains "
            "and Nim 2 TNimTypeV2 records) and the standard-library source paths. For ELF files the symbol table "
            "is demangled into functions grouped by module. Addresses are 0x hex strings."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "symbols": {"type": "boolean", "default": True,
                            "description": "Demangle the ELF symbol table (default true); ignored for PE files."},
                "strings": {"type": "boolean", "default": True,
                            "description": "Scan for NimStringV1/NimStringV2 literals (default true)."},
                "rtti": {"type": "boolean", "default": True,
                         "description": "Recover run-time type names (default true)."},
                "string_kind": {"enum": ["v1", "v2"],
                                "description": "Force the literal layout (v1 or v2); default: chosen from the data."},
                "max_strings": {"type": "integer", "minimum": 1, "maximum": 1_000_000, "default": 10_000,
                                "description": "Most string literals to recover (default 10000)."},
                "max_literal": {"type": "integer", "minimum": 1, "maximum": 1 << 26, "default": 1 << 26,
                                "description": "Longest string literal to accept, in bytes (default 64 MiB)."},
                "allow_160": dict(ALLOW_160_SCHEMA),
                "offset": offset_schema("Index of the first string literal to return."),
                "limit": limit_schema(100, 1000, "Most string literals to return (default 100)."),
            },
            ["path"],
        ),
        impl=_analyze,
        data_schema=ANALYZE_DATA,
    ),
    define_tool(
        name="nim-recover.classify_symbols",
        title="Classify Nim symbols into modules",
        description=(
            "Demangle the function and data symbols Binary Ninja lists and group them into Nim modules and "
            "component paths: the read-only rename plan the plugin's Rename Functions and Group into Components "
            "would apply. Each entry gives the module::name the plugin would set (or null to keep entry points and "
            "runtime procedures), the module and the component path; a summary reports whether the symbols alone "
            "identify a Nim binary and the compiler version, memory management and backend they reveal. Entries "
            "are paged."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "get_symbols", "list_data_items"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "allow_160": dict(ALLOW_160_SCHEMA),
                "offset": offset_schema("Index of the first entry to return."),
                "limit": limit_schema(200, 2000, "Most entries to return (default 200)."),
            },
            ["analysis"],
        ),
        impl=_classify_symbols,
        data_schema=CLASSIFY_DATA,
    ),
]
