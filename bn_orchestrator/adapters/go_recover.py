"""Adapter for the go-recover plugin (Go Metadata Recovery): seven raw_bytes tools and one bn_analysis tool.

The plugin recovers Go runtime metadata -- build info, the pclntab (function
names, entry addresses, source positions, inlined calls), the moduledata,
type descriptors and itabs -- from the bytes of a Go executable.  Its Binary
Ninja glue (``go_recover/bn_adapter.py``) only copies the view's segments into
a ``MemoryImage`` and calls ``core.recover.analyze_image``; the core's own
file entry point ``core.recover.analyze_file`` does the same from the file
bytes (it parses the ELF/PE/Mach-O container, maps its sections and applies
pointer fixups).  So every recovery tool here is ``raw_bytes``: it reads the
file through the secure loader and calls ``analyze_file`` with the
``RecoverOptions`` the matching plugin command uses.

One decision of the plugin genuinely depends on Binary Ninja state: which
functions to create, rename or leave alone (``bn_adapter.apply_metadata``
only replaces analysis-generated names such as ``sub_401000``).  That is the
``bn_analysis`` tool ``go-recover.resolve_functions``: the caller supplies
Binary Ninja's function list, the adapter recovers the pclntab from the file
and applies the plugin's naming rules (``core.names``) to produce the plan.
Nothing here derives IL, cross-references or functions from bytes.
"""

from __future__ import annotations

import re
import struct
from typing import Any, Dict, List, Optional, Tuple

from ..errors import AnalysisError, InputError, UnsupportedBinaryError
from .base import (
    BN_ANALYSIS,
    MAX_ADDRESS,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    address_schema,
    current_context,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "go-recover"
PACKAGE = "go_recover"

#: go_recover.core.recover.MAX_PCLNTAB_CANDIDATES: at most this many pclntabs are found (one is used).
MAX_PCLNTAB_CANDIDATES = 16
#: go_recover.core.moduledata.MAX_TEXT_SECTIONS: the textsectmap is refused above this.
MAX_TEXT_SECTIONS = 256
#: go_recover.core.buildinfo.MAX_SETTINGS: build settings beyond this are refused by the core.
MAX_SETTINGS = 1 << 12
#: go_recover.core.binfmt.MAX_FAT_ARCHES: slices of a fat Mach-O file.
MAX_FAT_ARCHES = 64
#: go_recover.core.types.MAX_TYPES and the core's default RecoverOptions.max_types.
MAX_TYPES = 1 << 20
DEFAULT_MAX_TYPES = 200_000
#: go_recover.core.pclntab.MAX_INLINE_DEPTH: longest chain of inlined calls the core reports.
MAX_INLINE_DEPTH = 64
#: Packages listed by go-recover.scan (go_recover.core.report.TOP_PACKAGES).
TOP_PACKAGES = 30
#: Members (fields, methods, interface methods, itab methods) listed per type or itab; counts are always complete.
MAX_MEMBERS = 64
#: Longest string taken from the binary (go_recover.core.names.MAX_SYMBOL_LEN, as the plugin sanitizes names).
MAX_TEXT = 4096
#: Binary Ninja functions accepted by go-recover.resolve_functions (large Go programs have tens of thousands).
MAX_BN_FUNCTIONS = 200_000
#: Largest integer a JSON number holds exactly (the envelope refuses larger ones).
MAX_JSON_INT = (1 << 53) - 1

#: reflect.Kind names in output form (go_recover.core.types.Kind, snake_case).
KIND_NAMES = (
    "invalid", "bool", "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64",
    "uintptr", "float32", "float64", "complex64", "complex128", "array", "chan", "func", "interface", "map",
    "pointer", "slice", "string", "struct", "unsafe_pointer",
)
ACTIONS = ("create", "rename", "unchanged", "keep")
#: go_recover.core.moduledata.LAYOUTS keys: the runtime.moduledata field-layout generations the core decodes,
#: each named by the earliest Go release that uses it.
MODULEDATA_LAYOUTS = (
    "go1.7", "go1.8", "go1.10", "go1.16", "go1.18", "go1.20", "go1.21", "go1.23", "go1.26", "go1.27",
)
#: The Go release range per pclntab generation (go_recover.core.pclntab.PclnVersion.go_releases).
PCLNTAB_GO_RELEASES = ("go1.2-go1.15", "go1.16-go1.17", "go1.18-go1.19", "go1.20+")
_EXECUTABLE_FORMATS = ("pe", "elf", "macho", "macho_fat")
_VERSION_SOURCES = {"build info": "build_info", "runtime.buildVersion": "runtime_build_version"}
_TEXT_SOURCES = {
    "moduledata": "moduledata",
    "pclntab header": "pclntab_header",
    "runtime.text symbol": "runtime_text_symbol",
    "symbol addresses": "symbol_addresses",
    "entry point": "entry_point",
    "section": "text_section",
}
_CAMEL = re.compile(r"(?<=[a-z])(?=[A-Z])")
_NON_WORD = re.compile(r"[^a-z0-9]+")

# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
NULLABLE_STR = {"type": ["string", "null"]}
NULLABLE_INT = {"type": ["integer", "null"], "minimum": 0}
#: A map name -> non-negative count (object with integer values).
COUNT_MAP = {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
}
CONTAINER = {
    "type": ["object", "null"],
    "required": ["format", "arch", "ptrsize", "big_endian", "image_base", "entry", "fat_slices"],
    "properties": {
        "format": {"enum": ["elf", "pe", "macho"]},
        "arch": NULLABLE_STR,
        "ptrsize": {"enum": [4, 8]},
        "big_endian": {"type": "boolean"},
        "image_base": HEX,
        "entry": NULLABLE_HEX,
        "fat_slices": {"type": "array", "maxItems": MAX_FAT_ARCHES, "items": {"type": "string"}},
    },
}
FILE = {
    "type": "object",
    "required": ["name", "size", "format", "container"],
    "properties": {
        "name": {"type": "string", "description": "Base name of the analysed file."},
        "size": {"type": "integer", "minimum": 1, "description": "Size of the file in bytes."},
        "format": {"type": "string", "description": "Container format the loader detected (e.g. pe, elf, macho, "
                   "macho_fat, mz, or raw when the file is none of these: then addresses are file offsets)."},
        "container": CONTAINER,
    },
}
PCLNTAB = {
    "type": ["object", "null"],
    "required": ["address", "version", "go_releases", "ptrsize", "big_endian", "quantum", "nfunc", "magic_ok"],
    "properties": {
        "address": dict(HEX, description="Address of the pclntab (runtime.pclntab) in the mapped image."),
        "version": {"enum": ["1.2", "1.16", "1.18", "1.20"],
                    "description": "The pclntab header generation: 1.2 (Go 1.2-1.15), 1.16, 1.18 or 1.20 (Go 1.20+)."},
        "go_releases": {"type": "string", "enum": list(PCLNTAB_GO_RELEASES),
                        "description": "The range of Go releases that use this pclntab generation."},
        "ptrsize": {"enum": [4, 8], "description": "Pointer size in bytes of the target (4 or 8)."},
        "big_endian": {"type": "boolean", "description": "True when the target stores multi-byte values big-endian."},
        "quantum": {"type": "integer", "minimum": 1, "description": "Smallest instruction step of the target's PC "
                    "quantum (1 on x86, 4 on most RISC targets)."},
        "nfunc": {"type": "integer", "minimum": 0, "description": "Number of functions the pclntab header declares."},
        "magic_ok": {"type": "boolean", "description": "True when the pclntab magic matched the generation unaltered "
                     "(false flags a tampered or non-standard header)."},
    },
}
MODULEDATA = {
    "type": ["object", "null"],
    "required": ["address", "layout"],
    "properties": {
        "address": dict(HEX, description="Address of runtime.firstmoduledata in the mapped image."),
        "layout": {"type": "string",
                   "description": "The runtime.moduledata field-layout generation that fit, named by the earliest "
                   "Go release that uses it; the core's current set is " + ", ".join(MODULEDATA_LAYOUTS) + " (the "
                   "set grows with new Go releases, so treat it as open)."},
    },
}
_MODULE_REPLACE = {
    "type": ["object", "null"],
    "required": ["path", "version", "sum", "replace"],
    "properties": {
        "path": {"type": "string", "description": "Import path of the replacement module."},
        "version": dict(NULLABLE_STR, description="Version of the replacement module; null when none."),
        "sum": dict(NULLABLE_STR, description="go.sum checksum of the replacement module; null when none."),
        "replace": {"type": "null", "description": "Always null: a replacement module is not itself replaced."},
    },
}
MODULE = {
    "type": ["object", "null"],
    "required": ["path", "version", "sum", "replace"],
    "properties": {
        "path": {"type": "string", "description": "Module import path."},
        "version": dict(NULLABLE_STR, description="Module version; null when none."),
        "sum": dict(NULLABLE_STR, description="go.sum checksum of the module; null when none."),
        "replace": dict(_MODULE_REPLACE, description="The module that replaces this one (a go.mod replace "
                        "directive), or null when it is not replaced."),
    },
}
BUILDINFO_SUMMARY = {
    "type": ["object", "null"],
    "required": ["address", "main_package", "main_module", "main_version", "dependencies", "settings"],
    "properties": {
        "address": dict(NULLABLE_HEX, description="Address the build info was found at; null when it was recovered "
                        "without a located header."),
        "main_package": dict(NULLABLE_STR, description="Import path of the program's main package; null when unknown."),
        "main_module": dict(NULLABLE_STR, description="Path of the main module; null when unknown."),
        "main_version": dict(NULLABLE_STR, description="Version of the main module; null when unknown."),
        "dependencies": {"type": "integer", "minimum": 0, "description": "Number of dependency modules in the build "
                         "info (use go-recover.parse_buildinfo for the list)."},
        "settings": {"type": "integer", "minimum": 0, "description": "Number of build settings in the build info."},
    },
}
IDENTITY_KEYS = [
    "file", "is_go", "go_version", "go_version_source", "pclntab", "moduledata", "text_start", "text_start_source",
    "buildinfo", "embedded_pclntabs",
]
IDENTITY_PROPERTIES = {
    "file": FILE,
    "is_go": {"type": "boolean"},
    "go_version": NULLABLE_STR,
    "go_version_source": {"enum": [None, "build_info", "runtime_build_version"]},
    "pclntab": PCLNTAB,
    "moduledata": MODULEDATA,
    "text_start": NULLABLE_HEX,
    "text_start_source": NULLABLE_STR,
    "buildinfo": BUILDINFO_SUMMARY,
    "embedded_pclntabs": {"type": "array", "maxItems": MAX_PCLNTAB_CANDIDATES, "items": HEX},
}
IDENTIFY_DATA = {"type": "object", "required": list(IDENTITY_KEYS), "properties": dict(IDENTITY_PROPERTIES)}
SCAN_DATA = {
    "type": "object",
    "required": IDENTITY_KEYS + ["functions", "packages", "types", "itabs", "text_sections", "not_decoded"],
    "properties": dict(
        IDENTITY_PROPERTIES,
        functions={
            "type": "object",
            "required": ["decoded", "count", "noreturn"],
            "properties": {
                "decoded": {"type": "boolean", "description": "True when the pclntab function table was decoded."},
                "count": dict(NULLABLE_INT, description="Functions decoded; null when the table was not decoded."),
                "noreturn": dict(NULLABLE_INT, description="No-return runtime functions among them; null when not "
                                 "decoded."),
            },
        },
        packages={
            "type": "array",
            "maxItems": TOP_PACKAGES,
            "items": {
                "type": "object",
                "required": ["package", "functions"],
                "properties": {
                    "package": {"type": "string", "description": "Package path, or '(compiler generated)' for "
                                "functions without one."},
                    "functions": {"type": "integer", "minimum": 0, "description": "Functions in this package."},
                },
            },
        },
        types={
            "type": "object",
            "required": ["decoded", "count", "named_structs", "named_interfaces", "with_methods", "from_scan",
                         "by_kind"],
            "properties": {
                "decoded": {"type": "boolean", "description": "True when type descriptors were decoded."},
                "count": dict(NULLABLE_INT, description="Type descriptors decoded; null when not decoded."),
                "named_structs": dict(NULLABLE_INT, description="Named struct types; null when not decoded."),
                "named_interfaces": dict(NULLABLE_INT, description="Named interface types; null when not decoded."),
                "with_methods": dict(NULLABLE_INT, description="Types that carry methods; null when not decoded."),
                "from_scan": dict(NULLABLE_INT, description="Descriptors found by sweeping the type region, outside "
                                  "typelinks and itabs; null when not decoded."),
                "by_kind": dict(COUNT_MAP, description="Count of decoded descriptors per reflect kind name "
                                "(struct, interface, pointer, ...)."),
            },
        },
        itabs={
            "type": "object",
            "required": ["decoded", "count"],
            "properties": {
                "decoded": {"type": "boolean", "description": "True when itabs were decoded."},
                "count": dict(NULLABLE_INT, description="Itabs decoded; null when not decoded."),
            },
        },
        text_sections={
            "type": "array",
            "maxItems": MAX_TEXT_SECTIONS,
            "items": {
                "type": "object",
                "required": ["offset", "end_offset", "address"],
                "properties": {
                    "offset": dict(HEX, description="Virtual address where this split text section starts (a vaddr, "
                                   "not a file offset, despite the field name)."),
                    "end_offset": dict(HEX, description="Virtual address just past the end of this text section."),
                    "address": dict(HEX, description="Mapped base address this section's PC values are relative to."),
                },
            },
        },
        not_decoded={"type": "object", "additionalProperties": {"type": "string"},
                     "description": "Parts that were not decoded, each mapped to the reason (part name such as "
                     "functions, types, itabs or buildinfo -> a short English explanation)."},
    ),
}
BUILDINFO_DATA = {
    "type": "object",
    "required": ["file", "found", "go_version", "go_version_source", "address", "format", "main_package",
                 "main_module", "settings", "dependencies"],
    "properties": {
        "file": FILE,
        "found": {"type": "boolean", "description": "True when Go build info was found in the file."},
        "go_version": dict(NULLABLE_STR, description="Go toolchain version string (e.g. go1.21.3); null when "
                           "unknown."),
        "go_version_source": {"enum": [None, "build_info", "runtime_build_version"],
                              "description": "Where go_version came from: build_info (the build info blob), "
                              "runtime_build_version (the runtime.buildVersion string), or null when unknown."},
        "address": dict(NULLABLE_HEX, description="Address the build info was found at; null when recovered without "
                        "a located header."),
        "format": {"enum": [None, "inline", "pointers", "without_header"],
                   "description": "How the build info was stored: inline (data follows the header), pointers (the "
                   "header points at the strings), without_header (recovered without the magic header), or null "
                   "when none was found."},
        "main_package": dict(NULLABLE_STR, description="Import path of the program's main package; null when "
                             "unknown."),
        "main_module": MODULE,
        "settings": {
            "type": "array",
            "maxItems": MAX_SETTINGS,
            "items": {
                "type": "object",
                "required": ["key", "value"],
                "properties": {
                    "key": {"type": "string", "description": "Build setting name (e.g. -ldflags, GOARCH, "
                            "CGO_ENABLED, vcs.revision)."},
                    "value": {"type": "string", "description": "Build setting value."},
                },
            },
        },
        "dependencies": dict(PAGE, properties={"items": {"type": "array", "items": MODULE}}),
    },
}
FUNCTION_ROW = {
    "type": "object",
    "required": ["address", "end", "size", "name", "package", "file", "line", "noreturn"],
    "properties": {
        "address": dict(HEX, description="Entry (start) address of the function."),
        "end": dict(HEX, description="Address just past the end of the function."),
        "size": dict(NULLABLE_INT, description="Size of the function in bytes; null when not representable."),
        "name": {"type": "string", "description": "Full Go function name (package-qualified)."},
        "package": dict(NULLABLE_STR, description="Package path of the function; null when it has none."),
        "file": dict(NULLABLE_STR, description="Source file of the entry; null when positions were not decoded."),
        "line": dict(NULLABLE_INT, description="Source line of the entry; null when positions were not decoded."),
        "noreturn": {"type": "boolean", "description": "True when this runtime function never returns."},
    },
}
FUNCTIONS_DATA = {
    "type": "object",
    "required": ["file", "go_version", "pclntab", "text_start", "functions"],
    "properties": {
        "file": FILE,
        "go_version": dict(NULLABLE_STR, description="Go toolchain version string; null when unknown."),
        "pclntab": PCLNTAB,
        "text_start": dict(NULLABLE_HEX, description="Base address of the text segment the function addresses use; "
                           "null when unknown."),
        "functions": dict(PAGE, properties={"items": {"type": "array", "items": FUNCTION_ROW}}),
    },
}
TYPE_FIELD = {
    "type": "object",
    "required": ["name", "offset", "type", "type_name", "embedded", "tag"],
    "properties": {
        "name": {"type": "string", "description": "Field name."},
        "offset": dict(NULLABLE_INT, description="Byte offset of the field in the struct; null when not "
                       "representable."),
        "type": dict(NULLABLE_HEX, description="Address of the field's type descriptor; null when unknown."),
        "type_name": dict(NULLABLE_STR, description="Qualified name of the field's type; null when unresolved."),
        "embedded": {"type": "boolean", "description": "True for an embedded (anonymous) field."},
        "tag": dict(NULLABLE_STR, description="Struct tag text; null when none."),
    },
}
TYPE_METHOD = {
    "type": "object",
    "required": ["name", "type", "ifn", "tfn"],
    "properties": {
        "name": {"type": "string", "description": "Method name."},
        "type": dict(NULLABLE_HEX, description="Address of the method's function type descriptor; null when "
                     "unknown."),
        "ifn": dict(NULLABLE_HEX, description="Address of the interface-call wrapper; null when none."),
        "tfn": dict(NULLABLE_HEX, description="Address of the concrete method implementation; null when none."),
    },
}
TYPE_ROW = {
    "type": "object",
    "required": ["address", "name", "qualified_name", "kind", "size", "named", "pkg_path", "hash", "elem",
                 "elem_name", "key", "length", "fields_total", "fields", "methods_total", "methods",
                 "imethods_total", "imethods"],
    "properties": {
        "address": dict(HEX, description="Address of the type descriptor."),
        "name": {"type": "string", "description": "Short type name."},
        "qualified_name": {"type": "string", "description": "Import-path-qualified type name."},
        "kind": {"enum": list(KIND_NAMES),
                 "description": "reflect.Kind of the type (struct, interface, pointer, slice, ...)."},
        "size": dict(NULLABLE_INT, description="Size of a value of the type in bytes; null when not representable."),
        "named": {"type": "boolean", "description": "True for a named (declared) type."},
        "pkg_path": dict(NULLABLE_STR, description="Import path of the defining package; null when none."),
        "hash": dict(HEX, description="The type's runtime hash (abi.Type.Hash) as a hex string."),
        "elem": dict(NULLABLE_HEX, description="Address of the element type (array/slice/chan/map/pointer); null "
                     "when not applicable."),
        "elem_name": dict(NULLABLE_STR, description="Qualified name of the element type; null when unresolved."),
        "key": dict(NULLABLE_HEX, description="Address of the key type (map only); null otherwise."),
        "length": dict(NULLABLE_INT, description="Array length; null when not applicable."),
        "fields_total": {"type": "integer", "minimum": 0, "description": "Total struct fields (complete count)."},
        "fields": {"type": "array", "maxItems": MAX_MEMBERS, "items": TYPE_FIELD,
                   "description": f"Struct fields (cut at {MAX_MEMBERS}; fields_total is the complete count)."},
        "methods_total": {"type": "integer", "minimum": 0, "description": "Total methods (complete count)."},
        "methods": {"type": "array", "maxItems": MAX_MEMBERS, "items": TYPE_METHOD,
                    "description": f"Methods (cut at {MAX_MEMBERS}; methods_total is the complete count)."},
        "imethods_total": {"type": "integer", "minimum": 0,
                           "description": "Total interface methods (complete count)."},
        "imethods": {"type": "array", "maxItems": MAX_MEMBERS, "items": {"type": "string"},
                     "description": f"Interface method names (cut at {MAX_MEMBERS}; imethods_total is complete)."},
    },
}
TYPES_DATA = {
    "type": "object",
    "required": ["file", "go_version", "moduledata", "recovered", "total_recovered", "types"],
    "properties": {
        "file": FILE,
        "go_version": dict(NULLABLE_STR, description="Go toolchain version string; null when unknown."),
        "moduledata": MODULEDATA,
        "recovered": {"type": "boolean", "description": "True when runtime.firstmoduledata was found and the type "
                      "region located."},
        "total_recovered": {"type": "integer", "minimum": 0,
                            "description": "Total type descriptors recovered, before filtering and paging."},
        "types": dict(PAGE, properties={"items": {"type": "array", "items": TYPE_ROW}}),
    },
}
ITAB_ROW = {
    "type": "object",
    "required": ["address", "type", "type_name", "interface", "interface_name", "hash", "methods_total", "methods"],
    "properties": {
        "address": dict(HEX, description="Address of the itab."),
        "type": dict(HEX, description="Address of the concrete type descriptor."),
        "type_name": dict(NULLABLE_STR, description="Qualified name of the concrete type; null when unresolved."),
        "interface": dict(HEX, description="Address of the interface type descriptor."),
        "interface_name": dict(NULLABLE_STR, description="Qualified name of the interface type; null when "
                               "unresolved."),
        "hash": dict(HEX, description="The itab type hash as a hex string."),
        "methods_total": {"type": "integer", "minimum": 0, "description": "Total method slots (complete count)."},
        "methods": {"type": "array", "maxItems": MAX_MEMBERS, "items": NULLABLE_HEX,
                    "description": f"Method code addresses of the table (null for an empty slot; cut at "
                    f"{MAX_MEMBERS}; methods_total is the complete count)."},
    },
}
ITABS_DATA = {
    "type": "object",
    "required": ["file", "go_version", "moduledata", "recovered", "total_recovered", "itabs"],
    "properties": {
        "file": FILE,
        "go_version": dict(NULLABLE_STR, description="Go toolchain version string; null when unknown."),
        "moduledata": MODULEDATA,
        "recovered": {"type": "boolean", "description": "True when runtime.firstmoduledata was found and the itab "
                      "region located."},
        "total_recovered": {"type": "integer", "minimum": 0,
                            "description": "Total itabs recovered, before paging."},
        "itabs": dict(PAGE, properties={"items": {"type": "array", "items": ITAB_ROW}}),
    },
}
RANGE = {
    "type": "object",
    "required": ["start", "end", "file", "line", "inlined", "comment"],
    "properties": {
        "start": dict(HEX, description="Start address of the source range (inclusive)."),
        "end": dict(HEX, description="End address of the source range (exclusive)."),
        "file": dict(NULLABLE_STR, description="Source file for this range; null when unknown."),
        "line": dict(NULLABLE_INT, description="Source line for this range; null when unknown."),
        "inlined": {"type": "array", "maxItems": MAX_INLINE_DEPTH, "items": {"type": "string"},
                    "description": "Inlined function names, innermost first (empty when nothing is inlined here)."},
        "comment": dict(NULLABLE_STR, description="Ready-made [go-recover] file:line comment text; null when "
                        "nothing is known."),
    },
}
LINES_DATA = {
    "type": "object",
    "required": ["file", "address", "function", "at_address", "ranges"],
    "properties": {
        "file": FILE,
        "address": dict(HEX, description="The address that was looked up (echoed back)."),
        "function": {
            "type": "object",
            "required": ["address", "end", "name"],
            "properties": {
                "address": dict(HEX, description="Entry address of the function containing the looked-up address."),
                "end": dict(HEX, description="Address just past the end of that function."),
                "name": {"type": "string", "description": "Full Go name of that function."},
            },
        },
        "at_address": {"anyOf": [{"type": "null"}, RANGE],
                       "description": "The source range that contains the looked-up address, or null when none."},
        "ranges": dict(PAGE, properties={"items": {"type": "array", "items": RANGE}}),
    },
}
PLAN_ROW = {
    "type": "object",
    "required": ["address", "go_name", "symbol", "current_name", "action", "comment", "noreturn"],
    "properties": {
        "address": dict(HEX, description="Entry address of the Go function (matched against the supplied "
                        "functions)."),
        "go_name": {"type": "string", "description": "Full Go function name from the pclntab."},
        "symbol": {"type": "string", "description": "Sanitized symbol the plugin would set as the name."},
        "current_name": dict(NULLABLE_STR, description="The function's current name in Binary Ninja; null when "
                             "there is no function there yet."),
        "action": {"enum": list(ACTIONS),
                   "description": "What the plugin would do: create (no function there yet), rename (replace an "
                   "analysis-generated name such as sub_401000), unchanged (already the Go name) or keep (a user, "
                   "import or debug-info name is never replaced)."},
        "comment": dict(NULLABLE_STR, description="Ready-made [go-recover] file:line comment; null when nothing is "
                        "known."),
        "noreturn": {"type": "boolean", "description": "True when this runtime function never returns."},
    },
}
PLAN_DATA = {
    "type": "object",
    "required": ["file", "go_version", "pclntab", "summary", "plan"],
    "properties": {
        "file": FILE,
        "go_version": dict(NULLABLE_STR, description="Go toolchain version string; null when unknown."),
        "pclntab": PCLNTAB,
        "summary": {
            "type": "object",
            "required": ["go_functions", "supplied_functions", "create", "rename", "unchanged", "keep", "noreturn",
                         "supplied_not_in_pclntab"],
            "properties": {
                "go_functions": {"type": "integer", "minimum": 0,
                                 "description": "Total Go functions in the pclntab."},
                "supplied_functions": {"type": "integer", "minimum": 0,
                                       "description": "Functions the caller supplied from Binary Ninja."},
                "create": {"type": "integer", "minimum": 0,
                           "description": "Go entries with no Binary Ninja function there yet."},
                "rename": {"type": "integer", "minimum": 0,
                           "description": "Entries whose analysis-generated name would be replaced."},
                "unchanged": {"type": "integer", "minimum": 0,
                              "description": "Entries already carrying the Go name."},
                "keep": {"type": "integer", "minimum": 0,
                         "description": "Entries whose user, import or debug-info name is kept."},
                "noreturn": {"type": "integer", "minimum": 0,
                             "description": "No-return functions among the Go functions."},
                "supplied_not_in_pclntab": {"type": "integer", "minimum": 0,
                                            "description": "Supplied functions whose address is not a Go function "
                                            "entry."},
            },
        },
        "plan": dict(PAGE, properties={"items": {"type": "array", "items": PLAN_ROW}}),
    },
}

ARCH_SCHEMA = {
    "type": "string",
    "pattern": "^[a-z0-9]{1,16}$",
    "description": "GOARCH name (amd64, arm64, 386, ...) of the slice of a fat (universal) Mach-O file to analyse; "
    "default: the first slice. Ignored, with a warning, for other files.",
}
MAX_TYPES_SCHEMA = {
    "type": "integer",
    "minimum": 1,
    "maximum": MAX_TYPES,
    "default": DEFAULT_MAX_TYPES,
    "description": f"Most type descriptors to decode (default {DEFAULT_MAX_TYPES}, the plugin's default).",
}
SCAN_TYPES_SCHEMA = {
    "type": "boolean",
    "default": True,
    "description": "Also look for type descriptors that typelinks and itabs do not reach (named types are never "
    "typelinked); default true, as the plugin does.",
}
NAME_FILTER_SCHEMA = {
    "type": "string",
    "minLength": 1,
    "maxLength": 256,
    "description": "Keep only items whose name contains this text (case-sensitive).",
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


class _Core:
    """The core modules a call uses, imported lazily through the contract (never at module import time)."""

    def __init__(self, ctx: CallContext) -> None:
        self.recover = ctx.import_core(PLUGIN_ID, PACKAGE, "recover")
        self.binfmt = ctx.import_core(PLUGIN_ID, PACKAGE, "binfmt")
        self.errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
        self.names = ctx.import_core(PLUGIN_ID, PACKAGE, "names")
        self.report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")

    def text(self, value: Any, limit: int = MAX_TEXT) -> Optional[str]:
        """A string from the binary with control and invisible characters escaped (``None`` when empty)."""
        if value is None or value == "":
            return None
        return self.names.sanitize_symbol(str(value), limit)


def _label(value: str, known: Dict[str, str]) -> Optional[str]:
    if not value:
        return None
    return known.get(value) or _NON_WORD.sub("_", value.lower()).strip("_") or None


def _kind_name(kind: Any) -> str:
    return _CAMEL.sub("_", kind.name).lower()


def _hex(value: int) -> str:
    """The output form of an address the core computed from the file.

    The core adds image bases, text bases and table offsets with Python's
    unbounded integers, so a corrupt or hostile header (an image base near
    2**64) can push addresses past 64 bits.  They are wrapped modulo 2**64,
    as the machine's ``uintptr`` arithmetic would, and the call says so.
    """
    if isinstance(value, int) and not isinstance(value, bool) and not 0 <= value <= MAX_ADDRESS:
        ctx = current_context()
        if ctx is not None:
            ctx.warn("some addresses computed from the file's headers or Go tables lie outside 0 .. 2**64-1 (corrupt "
                     "or hostile data); they are shown modulo 2**64")
        value &= MAX_ADDRESS
    return hex_address(value)


def _wrapped(value: int) -> int:
    """``value`` modulo 2**64: the key under which an address the core computed is shown (see :func:`_hex`)."""
    return value & MAX_ADDRESS


def _hex_or_none(value: Optional[int]) -> Optional[str]:
    """For fields where the core uses 0 as its 'absent' sentinel (type elem/key, method ifn/tfn, entry)."""
    return _hex(value) if value else None


def _hex_if_found(value: Optional[int]) -> Optional[str]:
    """For locations where 0 is a real address (raw bytes are mapped at 0); only ``None`` means not found."""
    return _hex(value) if value is not None else None


def _number(value: Optional[int]) -> Optional[int]:
    """A size, offset or length read from the binary; ``None`` outside ``0 .. 2**53-1``.

    The core reads these as raw ``uintptr`` words, so a corrupt descriptor can
    hold any 64-bit value; JSON numbers above 2**53-1 are not exact and the
    envelope refuses them.  No real Go object comes near that size.
    """
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_JSON_INT else None


def _container(args: Dict[str, Any], ctx: CallContext, core: _Core) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Describe the container the core will parse; validate ``arch``.  Returns ``(container, arch to pass)``."""
    binary = ctx.binary
    data = binary.data
    arch = args.get("arch")
    try:
        slices = list(core.binfmt.fat_architectures(data))
    except (core.errors.ParseError, *_CORE_DEFECTS):
        slices = []  # the container parse below fails on the same header and says so
    if arch is not None:
        if not slices:
            ctx.warn(f"arch={arch} was ignored: {binary.name} is not a fat Mach-O file with a readable slice table")
            arch = None
        elif arch not in slices:
            listed = ", ".join(name or "unknown" for name in slices)
            raise InputError(f"{binary.name} has no {arch} slice; its slices are: {listed}",
                             details={"slices": [name or None for name in slices]})
    elif slices:
        ctx.warn(f"{binary.name} is a fat Mach-O file; its first slice ({slices[0] or 'unknown'}) was analysed "
                 "(pass arch to pick another)")
    try:
        container = core.binfmt.parse_container(data, arch=arch)
    except core.errors.ParseError as exc:
        if binary.format in _EXECUTABLE_FORMATS:
            reason = f"its {binary.format} headers could not be parsed ({exc})"
        else:
            reason = "it is not an ELF, PE or Mach-O executable"
        ctx.warn(f"{binary.name} was analysed as raw bytes mapped at address 0 because {reason}; addresses are "
                 "file offsets")
        return None, arch
    except _CORE_DEFECTS as exc:  # analyze_file would fail on the same header
        raise AnalysisError(_core_failure(binary.name, exc)) from None
    info = {
        "format": container.format,
        "arch": container.arch or None,
        "ptrsize": container.ptrsize,
        "big_endian": container.big_endian,
        "image_base": _hex(container.image_base),
        "entry": _hex_or_none(container.entry),
        "fat_slices": [name or "unknown" for name in slices],
    }
    return info, arch


#: Exceptions the core should never raise but a hostile file can provoke (arithmetic on corrupt 64-bit fields,
#: an index or value a parser did not bound).  They become ``analysis_failed`` instead of an internal error.
_CORE_DEFECTS = (ArithmeticError, LookupError, ValueError, RecursionError, struct.error)


def _core_failure(name: str, exc: BaseException) -> str:
    return (f"the Go metadata of {name} could not be decoded: the go-recover core failed on it "
            f"({type(exc).__name__}: {str(exc)[:200]}); its headers or Go tables are probably corrupt")


def _analyze(args: Dict[str, Any], ctx: CallContext, core: _Core, **options: Any) -> Tuple[Any, Dict[str, Any]]:
    """Run ``core.recover.analyze_file`` on the loaded file with ``RecoverOptions(**options)``."""
    binary = ctx.binary
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there is no Go metadata to recover")
    container, arch = _container(args, ctx, core)
    recover_options = core.recover.RecoverOptions(**options)
    try:
        meta = core.recover.analyze_file(binary.data, options=recover_options, should_cancel=ctx.should_stop,
                                         arch=arch)
    except core.errors.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except core.errors.ParseError as exc:  # documented never to escape analyze_file; translated if it ever does
        raise AnalysisError(f"the Go metadata of {binary.name} could not be decoded: {exc}") from None
    except _CORE_DEFECTS as exc:  # a hostile file can still trip the core (arithmetic on corrupt 64-bit fields)
        raise AnalysisError(_core_failure(binary.name, exc)) from None
    for warning in meta.warnings:
        ctx.warn(core.text(warning.replace("(setting go_recover.maxTypes)", "(argument max_types)"), 1000))
    file_info = {"name": binary.name, "size": binary.size, "format": binary.format, "container": container}
    return meta, file_info


def _pclntab(meta: Any) -> Optional[Dict[str, Any]]:
    if meta.pclntab_address is None or meta.pclntab_version is None:
        return None
    return {
        "address": _hex(meta.pclntab_address),
        "version": meta.pclntab_version.value,
        "go_releases": meta.pclntab_version.go_releases,
        "ptrsize": meta.ptrsize,
        "big_endian": bool(meta.big_endian),
        "quantum": meta.quantum,
        "nfunc": meta.pclntab_nfunc,
        "magic_ok": bool(meta.pclntab_magic_ok),
    }


def _module(core: _Core, mod: Any, depth: int = 0) -> Optional[Dict[str, Any]]:
    if mod is None:
        return None
    return {
        "path": core.text(mod.path) or "",
        "version": core.text(mod.version),
        "sum": core.text(mod.sum),
        "replace": _module(core, mod.replace, depth + 1) if depth < 1 else None,
    }


def _identity(meta: Any, file_info: Dict[str, Any], core: _Core) -> Dict[str, Any]:
    info = meta.buildinfo
    buildinfo = None
    if info is not None:
        buildinfo = {
            "address": _hex_if_found(meta.buildinfo_address),
            "main_package": core.text(info.path),
            "main_module": core.text(info.module_path),
            "main_version": core.text(info.main.version) if info.main is not None else None,
            "dependencies": len(info.deps),
            "settings": len(info.settings_list),
        }
    md = meta.moduledata
    return {
        "file": file_info,
        "is_go": bool(meta.is_go),
        "go_version": core.text(meta.go_version),
        "go_version_source": _label(meta.go_version_source, _VERSION_SOURCES),
        "pclntab": _pclntab(meta),
        "moduledata": {"address": _hex(md.address), "layout": md.layout} if md is not None else None,
        "text_start": _hex(meta.text_start) if meta.text_start is not None else None,
        "text_start_source": _label(meta.text_start_source, _TEXT_SOURCES),
        "buildinfo": buildinfo,
        "embedded_pclntabs": [_hex(addr) for addr in meta.embedded_pclntabs[:MAX_PCLNTAB_CANDIDATES]],
    }


def _not_go(meta: Any, name: str, ctx: CallContext) -> None:
    if not meta.is_go:
        ctx.warn(f"no Go metadata (pclntab or build info) was found in {name}: it does not look like a Go binary")


def _require_pclntab(meta: Any, name: str, what: str, *, table: bool = True) -> Any:
    """The parsed pclntab (``table``), or the error that explains why there is none."""
    if meta.pclntab_address is None:
        raise UnsupportedBinaryError(f"no Go pclntab was found in {name}, so it has no Go {what}: it does not look "
                                     "like a Go binary (or its function table was removed)")
    if table and meta.pclntab is None:
        reason = next((w for w in meta.warnings if "unreadable" in w), "it could not be parsed")
        raise AnalysisError(f"{name} has a Go pclntab at {_hex(meta.pclntab_address)}, but its function table "
                            f"cannot be decoded: {reason}")
    return meta.pclntab


def _modern(meta: Any) -> bool:
    version = meta.go_version_tuple
    return version is None or version[:2] >= (1, 20)


def _range(core: _Core, item: Any) -> Dict[str, Any]:
    return {
        "start": _hex(item.start),
        "end": _hex(item.end),
        "file": core.text(item.file),
        "line": item.line if item.line is not None and item.line >= 0 else None,
        "inlined": [core.text(name) or "" for name in item.inlined[:MAX_INLINE_DEPTH]],
        "comment": core.report.source_comment(item.file, item.line, item.inlined[:MAX_INLINE_DEPTH]),
    }


# ---------------------------------------------------------------------------
# raw_bytes tools
# ---------------------------------------------------------------------------


def _identify(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    meta, file_info = _analyze(args, ctx, core, functions=False, entry_positions=False, types=False, itabs=False,
                               scan_types=False)
    _not_go(meta, ctx.binary.name, ctx)
    return _identity(meta, file_info, core)


def _scan(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    want_types = args["types"]
    meta, file_info = _analyze(args, ctx, core, functions=True, entry_positions=False, types=want_types,
                               itabs=want_types, max_types=args["max_types"], scan_types=args["scan_types"],
                               skip_reasons=() if want_types else (("types", "not requested (types=false)"),
                                                                   ("itabs", "not requested (types=false)")))
    _not_go(meta, ctx.binary.name, ctx)
    if want_types and len(meta.types) >= args["max_types"]:
        ctx.mark_truncated(f"type recovery stopped at max_types={args['max_types']}; more descriptors may exist")
    modern = _modern(meta)
    counts: Dict[str, int] = {}
    noreturn = 0
    for func in meta.functions:
        package = core.names.package_name(func.name, modern=modern) or "(compiler generated)"
        counts[package] = counts.get(package, 0) + 1
        noreturn += bool(core.names.is_noreturn(func.name))
    packages = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:TOP_PACKAGES]
    by_kind: Dict[str, int] = {}
    for item in meta.types:
        key = _kind_name(item.kind)
        by_kind[key] = by_kind.get(key, 0) + 1
    functions_ok = meta.pclntab is not None
    types_ok = "types" in meta.decoded and meta.moduledata is not None
    itabs_ok = "itabs" in meta.decoded and meta.moduledata is not None
    not_decoded = {part: meta.skip_reason(part) for part in core.recover.PARTS if meta.skip_reason(part)}
    if meta.pclntab_address is None:
        missing = "no pclntab found"
    elif not functions_ok:
        missing = f"the pclntab at {_hex(meta.pclntab_address)} is unreadable"
    else:
        missing = "runtime.firstmoduledata not found"
    for part, ok in (("functions", functions_ok), ("types", types_ok), ("itabs", itabs_ok)):
        if not ok and part in meta.decoded:
            not_decoded[part] = missing
    if meta.buildinfo is None:
        not_decoded["buildinfo"] = "no build info found"
    text_map = meta.text_map
    sections = list(text_map.sections)[:MAX_TEXT_SECTIONS] if text_map is not None and text_map.split else []
    data = _identity(meta, file_info, core)
    data.update(
        functions={
            "decoded": functions_ok,
            "count": len(meta.functions) if functions_ok else None,
            "noreturn": noreturn if functions_ok else None,
        },
        packages=[{"package": core.text(name) or "", "functions": count} for name, count in packages],
        types={
            "decoded": types_ok,
            "count": len(meta.types) if types_ok else None,
            "named_structs": sum(1 for t in meta.types if t.kind.name == "Struct" and t.named) if types_ok else None,
            "named_interfaces": sum(1 for t in meta.types if t.kind.name == "Interface" and t.named)
            if types_ok else None,
            "with_methods": sum(1 for t in meta.types if t.methods) if types_ok else None,
            "from_scan": meta.types_from_scan if types_ok else None,
            "by_kind": dict(sorted(by_kind.items())),
        },
        itabs={"decoded": itabs_ok, "count": len(meta.itabs) if itabs_ok else None},
        text_sections=[{"offset": _hex(s.vaddr), "end_offset": _hex(s.end),
                        "address": _hex(s.baseaddr)} for s in sections],
        not_decoded=dict(sorted(not_decoded.items())),
    )
    return data


def _parse_buildinfo(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    # exactly the plugin's Show Build Info search: build info (and its fallbacks) only, no pclntab
    meta, file_info = _analyze(args, ctx, core, functions=False, entry_positions=False, types=False, itabs=False,
                               pclntab=False)
    info = meta.buildinfo
    if info is None:
        ctx.warn(f"no Go build info was found in {ctx.binary.name}: it is not a Go binary, or the build info was "
                 "removed")
        fmt = None
    elif meta.buildinfo_address is None:
        fmt = "without_header"
    else:
        fmt = "inline" if info.inline else "pointers"
    deps = [_module(core, dep) for dep in info.deps] if info is not None else []
    settings = list(info.settings_list[:MAX_SETTINGS]) if info is not None else []
    return {
        "file": file_info,
        "found": info is not None,
        "go_version": core.text(meta.go_version),
        "go_version_source": _label(meta.go_version_source, _VERSION_SOURCES),
        "address": _hex_if_found(meta.buildinfo_address),
        "format": fmt,
        "main_package": core.text(info.path) if info is not None else None,
        "main_module": _module(core, info.main) if info is not None else None,
        "settings": [{"key": core.text(key, 256) or "", "value": core.text(value) or ""} for key, value in settings],
        "dependencies": ctx.page(deps, args["offset"], args["limit"]),
    }


def _list_functions(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    meta, file_info = _analyze(args, ctx, core, functions=True, entry_positions=args["positions"], types=False,
                               itabs=False, scan_types=False)
    _require_pclntab(meta, ctx.binary.name, "functions")
    modern = _modern(meta)
    needle = args.get("name_contains")
    wanted_package = args.get("package")
    selected = []
    for func in meta.functions:
        if needle is not None and needle not in func.name:
            continue
        package = core.names.package_name(func.name, modern=modern)
        if wanted_package is not None and package != wanted_package:
            continue
        selected.append((func, package))
    page = ctx.page(selected, args["offset"], args["limit"])
    page["items"] = [
        {
            "address": _hex(func.address),
            "end": _hex(func.end),
            "size": _number(max(0, func.end - func.address)),
            "name": core.text(func.name) or "",
            "package": core.text(package),
            "file": core.text(func.file),
            "line": func.line if func.line is not None and func.line >= 0 else None,
            "noreturn": bool(core.names.is_noreturn(func.name)),
        }
        for func, package in page["items"]
    ]
    if not args["positions"]:
        ctx.warn("source positions were not decoded (positions=false); file and line are null")
    return {
        "file": file_info,
        "go_version": core.text(meta.go_version),
        "pclntab": _pclntab(meta),
        "text_start": _hex(meta.text_start) if meta.text_start is not None else None,
        "functions": page,
    }


def _types_meta(args: Dict[str, Any], ctx: CallContext, core: _Core) -> Tuple[Any, Dict[str, Any], bool]:
    meta, file_info = _analyze(args, ctx, core, functions=False, entry_positions=False, types=True, itabs=True,
                               max_types=args["max_types"], scan_types=args["scan_types"])
    _require_pclntab(meta, ctx.binary.name, "type descriptors", table=False)
    recovered = meta.moduledata is not None
    if not recovered:
        ctx.warn("runtime.firstmoduledata was not found, so no type descriptors or itabs could be located (the "
                 "result is empty, not proof that the program has none)")
    if len(meta.types) >= args["max_types"]:
        ctx.mark_truncated(f"type recovery stopped at max_types={args['max_types']}; more descriptors may exist")
    return meta, file_info, recovered


def _members(items: Any, convert: Any, ctx: CallContext, what: str) -> List[Any]:
    if len(items) > MAX_MEMBERS:
        ctx.mark_truncated(f"{what} lists are cut to their first {MAX_MEMBERS} entries (the *_total counts are "
                           "complete)")
    return [convert(item) for item in items[:MAX_MEMBERS]]


def _list_types(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    meta, file_info, recovered = _types_meta(args, ctx, core)
    types = meta.type_map()
    kind = args.get("kind")
    needle = args.get("name_contains")
    selected = [
        t for t in meta.types
        if (kind is None or _kind_name(t.kind) == kind)
        and (needle is None or needle in t.name)
        and (not args["named_only"] or t.named)
    ]
    qualified = core.names.qualified_type_name

    def type_name(addr: Optional[int]) -> Optional[str]:
        target = types.get(addr) if addr else None
        return core.text(qualified(target, types)) if target is not None else None

    def describe(t: Any) -> Dict[str, Any]:
        return {
            "address": _hex(t.address),
            "name": core.text(t.name) or "",
            "qualified_name": core.text(qualified(t, types)) or "",
            "kind": _kind_name(t.kind),
            "size": _number(t.size),
            "named": bool(t.named),
            "pkg_path": core.text(t.pkg_path),
            "hash": f"0x{t.hash:x}",
            "elem": _hex_or_none(t.elem),
            "elem_name": type_name(t.elem),
            "key": _hex_or_none(t.key),
            "length": _number(t.length),
            "fields_total": len(t.fields),
            "fields": _members(t.fields, lambda f: {
                "name": core.text(f.name) or "",
                "offset": _number(f.offset),
                "type": _hex_or_none(f.type_addr),
                "type_name": type_name(f.type_addr),
                "embedded": bool(f.embedded),
                "tag": core.text(f.tag),
            }, ctx, "field"),
            "methods_total": len(t.methods),
            "methods": _members(t.methods, lambda m: {
                "name": core.text(m.name) or "",
                "type": _hex_or_none(m.mtyp),
                "ifn": _hex_or_none(m.ifn),
                "tfn": _hex_or_none(m.tfn),
            }, ctx, "method"),
            "imethods_total": len(t.imethods),
            "imethods": _members(t.imethods, lambda m: core.text(m.name) or "", ctx, "interface method"),
        }

    page = ctx.page(selected, args["offset"], args["limit"])
    page["items"] = [describe(t) for t in page["items"]]
    return {
        "file": file_info,
        "go_version": core.text(meta.go_version),
        "moduledata": {"address": _hex(meta.moduledata.address), "layout": meta.moduledata.layout}
        if recovered else None,
        "recovered": recovered,
        "total_recovered": len(meta.types),
        "types": page,
    }


def _list_itabs(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    meta, file_info, recovered = _types_meta(args, ctx, core)
    types = meta.type_map()
    qualified = core.names.qualified_type_name

    def type_name(addr: int) -> Optional[str]:
        target = types.get(addr)
        return core.text(qualified(target, types)) if target is not None else None

    page = ctx.page(list(meta.itabs), args["offset"], args["limit"])
    page["items"] = [
        {
            "address": _hex(itab.address),
            "type": _hex(itab.type),
            "type_name": type_name(itab.type),
            "interface": _hex(itab.interface),
            "interface_name": type_name(itab.interface),
            "hash": f"0x{itab.hash:x}",
            "methods_total": len(itab.functions),
            "methods": _members(itab.functions, _hex_or_none, ctx, "itab method"),
        }
        for itab in page["items"]
    ]
    return {
        "file": file_info,
        "go_version": core.text(meta.go_version),
        "moduledata": {"address": _hex(meta.moduledata.address), "layout": meta.moduledata.layout}
        if recovered else None,
        "recovered": recovered,
        "total_recovered": len(meta.itabs),
        "itabs": page,
    }


def _resolve_lines(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    address = parse_address(args["address"], "address")
    meta, file_info = _analyze(args, ctx, core, functions=True, entry_positions=False, types=False, itabs=False,
                               scan_types=False)
    table = _require_pclntab(meta, ctx.binary.name, "line table")
    pc = address
    entry = table.find(pc)
    if entry is None:
        # A corrupt image base near 2**64 puts the core's addresses past 2**64; they are shown modulo 2**64
        # (see _hex), so an address in that shown form is looked up where the core keeps it.
        entry = table.find(address + MAX_ADDRESS + 1)
        if entry is not None:
            pc = address + MAX_ADDRESS + 1
    if entry is None:
        raise InputError(f"{_hex(address)} is not inside any function of the Go pclntab of {ctx.binary.name}",
                         details={"address": _hex(address)})
    try:
        ranges = table.source_ranges(entry)
    except core.errors.ParseError as exc:
        raise AnalysisError(f"the line table of {entry.name} in {ctx.binary.name} is unreadable: {exc}") from None
    except _CORE_DEFECTS as exc:
        raise AnalysisError(_core_failure(ctx.binary.name, exc)) from None
    if not ranges:
        ctx.warn(f"the pclntab has no source lines for {core.text(entry.name)}")
    at = next((item for item in ranges if item.start <= pc < item.end), None)
    page = ctx.page(ranges, args["offset"], args["limit"])
    page["items"] = [_range(core, item) for item in page["items"]]
    return {
        "file": file_info,
        "address": _hex(address),
        "function": {"address": _hex(entry.pc), "end": _hex(entry.end),
                     "name": core.text(entry.name) or ""},
        "at_address": _range(core, at) if at is not None else None,
        "ranges": page,
    }


# ---------------------------------------------------------------------------
# bn_analysis tool
# ---------------------------------------------------------------------------


def _resolve_functions(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    supplied: Dict[int, Tuple[str, Optional[bool]]] = {}
    for index, item in enumerate(args["analysis"]["functions"]):
        address = parse_address(item["address"], f"analysis.functions[{index}].address")
        if address in supplied:
            raise InputError(f"$.analysis.functions[{index}]: the address {_hex(address)} appears twice in the "
                             "supplied functions", details={"path": f"$.analysis.functions[{index}]"})
        supplied[address] = (item["name"], item.get("auto"))
    meta, file_info = _analyze(args, ctx, core, functions=True, entry_positions=True, types=False, itabs=False,
                               scan_types=False)
    _require_pclntab(meta, ctx.binary.name, "functions")
    names = core.names
    wanted = set(args["actions"])
    counts = {action: 0 for action in ACTIONS}
    noreturn = 0
    plan = []
    entries = set()
    for func in meta.functions:
        shown = _wrapped(func.address)  # Binary Ninja addresses are matched in the form the plan shows them
        entries.add(shown)
        symbol = names.sanitize_symbol(func.name)
        current = supplied.get(shown)
        # bn_adapter._apply_functions / _name_function: create missing functions, replace only analysis names
        if current is None:
            action = "create"
        elif current[0] == symbol:
            action = "unchanged"
        elif names.is_default_function_name(current[0]) and current[1] is not False:
            action = "rename"
        else:
            action = "keep"
        counts[action] += 1
        is_noreturn = bool(names.is_noreturn(func.name))
        noreturn += is_noreturn
        if action in wanted:
            plan.append((func, symbol, current, action, is_noreturn))
    extra = sum(1 for address in supplied if address not in entries)
    matched = len(meta.functions) - counts["create"]
    if not supplied:
        ctx.warn("no Binary Ninja functions were supplied: every Go function is planned as 'create'")
    elif meta.functions and matched * 10 < len(meta.functions):
        ctx.warn(f"only {matched} of {len(meta.functions)} Go function entries start at a function in the supplied "
                 "data: either it is a subset of Binary Ninja's functions (the others are planned as 'create'), or "
                 "Binary Ninja loaded the image at another base than the file's preferred one, which the pclntab "
                 "addresses use")
    page = ctx.page(plan, args["offset"], args["limit"])
    page["items"] = [
        {
            "address": _hex(func.address),
            "go_name": core.text(func.name) or "",
            "symbol": symbol,
            "current_name": core.text(current[0]) if current is not None else None,
            "action": action,
            "comment": core.report.source_comment(func.file, func.line),
            "noreturn": is_noreturn,
        }
        for func, symbol, current, action, is_noreturn in page["items"]
    ]
    return {
        "file": file_info,
        "go_version": core.text(meta.go_version),
        "pclntab": _pclntab(meta),
        "summary": dict(counts, go_functions=len(meta.functions), supplied_functions=len(supplied),
                        noreturn=noreturn, supplied_not_in_pclntab=extra),
        "plan": page,
    }


ANALYSIS_SCHEMA = object_schema(
    {
        "functions": {
            "type": "array",
            "maxItems": MAX_BN_FUNCTIONS,
            "description": "Every function Binary Ninja currently knows, as {address, name}: the output of "
            "bn_functions (all pages), or function_at / search_functions_by_name for a subset. Give each function's "
            "start address and current name; optionally auto=false for a name the user set.",
            "items": object_schema(
                {
                    "address": address_schema("Start address of the function in Binary Ninja."),
                    "name": {"type": "string", "maxLength": MAX_TEXT,
                             "description": "The function's current name in Binary Ninja (e.g. sub_401000)."},
                    "auto": {"type": "boolean",
                             "description": "False when the name was set by the user (never replaced); default: "
                             "names like sub_401000 are treated as analysis-generated."},
                },
                ["address", "name"],
            ),
        },
    },
    ["functions"],
    description="Binary Ninja's current function list for the binary at path.",
)


# ---------------------------------------------------------------------------
# tool definitions
# ---------------------------------------------------------------------------

def _raw_input(extra: Dict[str, Any], required: Tuple[str, ...] = ()) -> Dict[str, Any]:
    properties = {"path": dict(PATH_SCHEMA), "arch": dict(ARCH_SCHEMA)}
    properties.update(extra)
    return object_schema(properties, ["path", *required])


TOOLS = [
    define_tool(
        name="go-recover.identify",
        title="Identify a Go binary",
        description=(
            "Tell whether an ELF, PE or Mach-O file (or a raw memory dump) is a Go program, without decoding its "
            "functions or types: Go version and where it came from, the pclntab (address, layout generation, "
            "pointer size, function count, whether its magic was altered), runtime.firstmoduledata, the text base, "
            "a build info headline and any embedded pclntabs that belong to another program. is_go is false (with "
            "a warning) for files without Go metadata."
        ),
        requirement=RAW_BYTES,
        input_schema=_raw_input({}),
        impl=_identify,
        data_schema=IDENTIFY_DATA,
    ),
    define_tool(
        name="go-recover.scan",
        title="Recover Go metadata",
        description=(
            "Recover the Go runtime metadata of a file as the plugin's Recover All does and summarize it: "
            "everything go-recover.identify reports, plus the decoded function count with the top packages by "
            "function count and the number of no-return runtime functions, type descriptor counts by kind (named "
            "structs, interfaces, types with methods, descriptors found outside typelinks), the itab count, split "
            "text sections and the parts that were not decoded. Use the list_* tools for the items themselves."
        ),
        requirement=RAW_BYTES,
        input_schema=_raw_input({
            "types": {"type": "boolean", "default": True,
                      "description": "Decode type descriptors and itabs (default true); false is faster."},
            "max_types": dict(MAX_TYPES_SCHEMA),
            "scan_types": dict(SCAN_TYPES_SCHEMA),
        }),
        impl=_scan,
        data_schema=SCAN_DATA,
    ),
    define_tool(
        name="go-recover.parse_buildinfo",
        title="Parse Go build info",
        description=(
            "Read the Go build info of a file as the plugin's Show Build Info does: Go version, main package, main "
            "module (version, checksum, replacement), the build settings (-ldflags, GOOS/GOARCH, CGO_ENABLED, VCS "
            "revision, ...) and the dependency modules (paged). Falls back to the runtime.buildVersion string and "
            "framed module info when the header is missing. found is false for files without build info."
        ),
        requirement=RAW_BYTES,
        input_schema=_raw_input({
            "offset": offset_schema("Index of the first dependency to return."),
            "limit": limit_schema(200, 2000, "Most dependencies to return (default 200)."),
        }),
        impl=_parse_buildinfo,
        data_schema=BUILDINFO_DATA,
    ),
    define_tool(
        name="go-recover.list_functions",
        title="List Go functions from the pclntab",
        description=(
            "List the functions of a Go binary from its pclntab, in table order: entry and end address, size, "
            "full Go name, package, the source file and line of the entry, and whether the runtime function never "
            "returns. Filter by name substring or exact package path; paged."
        ),
        requirement=RAW_BYTES,
        input_schema=_raw_input({
            "name_contains": dict(NAME_FILTER_SCHEMA),
            "package": {"type": "string", "minLength": 1, "maxLength": 1024,
                        "description": "Keep only functions of this package path (for example main or net/http)."},
            "positions": {"type": "boolean", "default": True,
                          "description": "Decode each entry's source file and line (default true); false is faster."},
            "offset": offset_schema("Index of the first function to return (after filtering)."),
            "limit": limit_schema(100, 2000, "Most functions to return (default 100)."),
        }),
        impl=_list_functions,
        data_schema=FUNCTIONS_DATA,
    ),
    define_tool(
        name="go-recover.list_types",
        title="List Go type descriptors",
        description=(
            "List the type descriptors of a Go binary (reached from typelinks, itabs and, by default, a sweep of the "
            "type region): address, name and import-path-qualified name, kind, size, element/key types, struct "
            "fields with offsets, types and tags, methods with their code addresses, and interface methods "
            f"(member lists are cut at {MAX_MEMBERS}; counts are complete). Filter by kind, name or named types; "
            "paged."
        ),
        requirement=RAW_BYTES,
        input_schema=_raw_input({
            "kind": {"enum": list(KIND_NAMES), "description": "Keep only types of this kind (struct, interface, ...)."},
            "name_contains": dict(NAME_FILTER_SCHEMA),
            "named_only": {"type": "boolean", "default": False,
                           "description": "Keep only named (declared) types (default false)."},
            "max_types": dict(MAX_TYPES_SCHEMA),
            "scan_types": dict(SCAN_TYPES_SCHEMA),
            "offset": offset_schema("Index of the first type to return (after filtering)."),
            "limit": limit_schema(50, 1000, "Most types to return (default 50)."),
        }),
        impl=_list_types,
        data_schema=TYPES_DATA,
    ),
    define_tool(
        name="go-recover.list_itabs",
        title="List Go interface tables",
        description=(
            "List the itabs of a Go binary: which concrete type implements which interface, with both type names "
            f"and the method code addresses of the table (cut at {MAX_MEMBERS}; counts are complete); paged."
        ),
        requirement=RAW_BYTES,
        input_schema=_raw_input({
            "max_types": dict(MAX_TYPES_SCHEMA),
            "scan_types": dict(SCAN_TYPES_SCHEMA),
            "offset": offset_schema("Index of the first itab to return."),
            "limit": limit_schema(100, 2000, "Most itabs to return (default 100)."),
        }),
        impl=_list_itabs,
        data_schema=ITABS_DATA,
    ),
    define_tool(
        name="go-recover.resolve_lines",
        title="Resolve source lines of a Go function",
        description=(
            "Map the code of the Go function containing an address to source positions, as the plugin's Annotate "
            "Source Lines does: every [start, end) range with its file, line and the chain of inlined functions "
            "(innermost first), plus the ready-made [go-recover] comment text and the range holding the address "
            "itself; paged."
        ),
        requirement=RAW_BYTES,
        input_schema=_raw_input({
            "address": address_schema("Any address inside the Go function (its entry or an instruction in it)."),
            "offset": offset_schema("Index of the first source range to return."),
            "limit": limit_schema(200, 4096, "Most source ranges to return (default 200)."),
        }, ("address",)),
        impl=_resolve_lines,
        data_schema=LINES_DATA,
    ),
    define_tool(
        name="go-recover.resolve_functions",
        title="Plan Go names for Binary Ninja functions",
        description=(
            "Compare the Go functions of the file's pclntab with the functions Binary Ninja currently has and plan "
            "what the plugin's Recover Functions would do at each Go entry: create (no function there yet), rename "
            "(the current name is analysis-generated, like sub_401000), unchanged (already the Go name) or keep "
            "(a user, import or debug-info name is never replaced); with the sanitized symbol to set, the "
            "[go-recover] file:line comment and the no-return flag. Paged; summary counts are complete. Apply the "
            "plan with the Binary Ninja MCP tools (rename_function, set_comment, make_function_at)."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "function_at", "search_functions_by_name"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "path": dict(PATH_SCHEMA, description=PATH_SCHEMA["description"] + " The Go executable that is "
                             "open in Binary Ninja; its pclntab supplies the Go names."),
                "arch": dict(ARCH_SCHEMA),
                "actions": {
                    "type": "array",
                    "items": {"enum": list(ACTIONS)},
                    "minItems": 1,
                    "maxItems": len(ACTIONS),
                    "uniqueItems": True,
                    "default": list(ACTIONS),
                    "description": "Plan entries to return (default all: create, rename, unchanged, keep).",
                },
                "offset": offset_schema("Index of the first plan entry to return (after filtering by action)."),
                "limit": limit_schema(200, 2000, "Most plan entries to return (default 200)."),
            },
            ["analysis", "path"],
        ),
        impl=_resolve_functions,
        data_schema=PLAN_DATA,
    ),
]
