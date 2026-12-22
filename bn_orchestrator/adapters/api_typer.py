"""Adapter for the api-typer plugin (API Typer): one bn_analysis tool and five argument-only tools.

API Typer names the APIs a program resolves at run time (``GetProcAddress``, ``LdrGetProcedureAddress``,
``dlsym``, hash resolvers, ...).  Its core never reads a file: the plugin feeds it the call sites of the
binary as Binary Ninja's MLIL shows them (:class:`ResolutionCall`), per-function facts (control flow,
returned values, pointer copies) and read access to the view's memory.  The orchestrator has no Binary
Ninja, so ``api-typer.resolve_calls`` takes exactly that data from the caller (``bn_analysis``) and never
derives calls or IL from bytes.  The core's helpers that need no binary at all -- API-name hashing, ordinal
tables, name canonicalisation and the table of known resolution APIs -- are ``none`` tools.

Core API used (``api_typer/core``): ``models`` (``Value``, ``Dest``, ``StackArg``, ``ResolutionCall``,
``PointerCopy``, ``FunctionFacts``), ``reader.MemoryImage``, ``resolver.ResolutionEngine`` /
``EngineLimits``, ``struct_builder.detect_pointer_table``, ``report.format_comment`` /
``wrapper_comment``, ``specs.parse_extra_resolvers`` / ``lookup_spec`` / ``BUILTIN_SPECS``,
``ordinals.parse_ordinal_file`` / ``lookup_ordinal`` / ``ordinal_placeholder`` (the plugin bundles no ordinal
tables since 1.0.1: names come only from tables the caller supplies),
``hashes.parse_hash_spec`` / ``compute_hash`` / ``module_hash`` / ``HashIndex`` / ``ALGORITHMS`` and
``normalizer`` (``undecorate``, ``canonical_api_name``, ``normalize_api_name``, ``split_qualified_name``,
``canonical_module``, ``is_plausible_api_name``, ``is_plausible_module_name``).  Core errors derive from
``errors.ApiTyperError``; model constructors raise ``ValueError`` for inconsistent fields.
"""

from __future__ import annotations

import inspect
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ..errors import InputError, LimitExceededError
from .base import (
    BN_ANALYSIS,
    NONE,
    SAFE_INTEGER,
    CallContext,
    ToolResult,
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

PLUGIN_ID = "api-typer"
PACKAGE = "api_typer"

# -- bounds of the supplied analysis (what a model can relay; far below the core's own limits) -------------
MAX_CALLS = 5_000  # core EngineLimits.max_calls is 250 000
MAX_FUNCTIONS = 2_000
MAX_BLOCKS = 2_000  # per function (core: 100 000)
MAX_SUCCESSORS = 64  # per block (core: 4096)
MAX_RETURNS = 64  # core models.MAX_RETURNS
MAX_COPIES = 500  # per function
MAX_ARGS = 32  # core models.MAX_ARGS
MAX_PARAMS = 64  # core models.MAX_PARAMS
MAX_VALUE_LEVELS = 4  # core models.MAX_VALUE_DEPTH: field values nest at most four levels
MAX_STACK_OBJECT = 4096  # core models.MAX_STACK_OBJECT
MAX_SEGMENTS = 1024  # core models.MAX_SEGMENTS
MAX_STRINGS = 20_000
MAX_STRING_CHARS = 4096
MAX_STRING_BYTES = 8 * 1024 * 1024  # all supplied strings, encoded
MAX_REGIONS = 1024
MAX_REGION_BYTES = 65_536
MAX_MEMORY_BYTES = 16 * 1024 * 1024  # all supplied memory regions
MAX_EXPORT_MODULES = 64
MAX_EXPORT_NAMES = 200_000
MAX_OWN_EXPORTS = 20_000
MAX_ORDINAL_MODULES = 64
MAX_ORDINAL_ENTRIES = 4_096
MAX_DEFINITIONS = 256  # core specs.MAX_EXTRA_RESOLVERS
MAX_DEFINITION_CHARS = 512  # core specs.MAX_DEFINITION
MAX_NAME_CHARS = 1024
MAX_WRAPPER_DEPTH = 16  # core EngineLimits bound
#: Calls that pass a name table read in a loop (an argument of kind 'table'): the core expands each one into
#: up to resolver.MAX_TABLE_ELEMENTS (1024) resolutions per pass, so they bound the work and memory of a call.
MAX_TABLE_LOOPS = 64
_TABLE_ELEMENTS = 1024  # core resolver.MAX_TABLE_ELEMENTS (read from the core when it has it)
# -- bounds of the output ----------------------------------------------------------------------------------
MAX_LISTED = 500  # unresolved calls, wrappers, module loads, call targets, stubs, pointer slots
MAX_TABLES = 64
MAX_TABLE_ENTRIES = 4096  # core struct_builder.MAX_TABLE_ENTRIES: larger tables are split
#: Entries (and conflicts) listed over all tables of one response, and characters of their C declarations:
#: the tables are not paged, so these keep the response well inside the server's size limit.
MAX_LISTED_TABLE_ENTRIES = 2048
MAX_DECLARATION_CHARS = 262_144
MAX_NOTES = 32  # core models.MAX_NOTES
MAX_VIA = 16  # core models.MAX_VIA
# -- argument-only tools -----------------------------------------------------------------------------------
MAX_HASH_NAMES = 1_000
MAX_HASH_VALUES = 1_000
MAX_CANDIDATE_MODULES = 64
MAX_CANDIDATE_NAMES = 100_000
MAX_HASH_WORK = 600_000  # candidate names x algorithms hashed in one call
MAX_HASH_CHARS = 64_000_000  # characters of the candidate names x algorithms hashed in one call
MAX_HASH_MATCH_ROWS = 4096  # (algorithm, module, name) and (algorithm, module) matches listed over all hashes
MAX_HASH_MATCHES = 16  # core hashes.MAX_MATCHES (per algorithm and value)
MAX_ALGORITHMS = 16
MAX_ORDINAL_QUERIES = 2_000
MAX_CLASSIFY = 2_000
MAX_SPECS = 256

VALUE_KINDS = ("const", "string", "param", "call", "load", "field", "table", "local", "addr_of", "unknown")
DEST_KINDS = ("global", "local", "field", "table", "return", "none")
ROLES = ("resolve", "load", "string_init", "forward")
PLATFORMS = ("windows", "linux", "darwin", "freebsd", "android")  # core resolver.PLATFORMS
CASES = ("none", "upper", "lower")
#: Accepted spellings -> (encoding, byte order); a byte order of None follows the view's (big_endian).
_ENCODING_ALIASES: Dict[str, Tuple[str, Optional[str]]] = {
    "ascii": ("ascii", None), "asciistring": ("ascii", None), "latin1": ("ascii", None), "cstring": ("ascii", None),
    "utf8": ("utf8", None), "utf8string": ("utf8", None),
    "utf16": ("utf16", None), "utf16string": ("utf16", None), "wide": ("utf16", None), "unicode": ("utf16", None),
    "widestring": ("utf16", None), "utf16le": ("utf16", "le"), "utf16be": ("utf16", "be"),
    "utf32": ("utf32", None), "utf32string": ("utf32", None), "utf32le": ("utf32", "le"), "utf32be": ("utf32", "be"),
}
_MIN_CONSTANT = -(1 << 63)

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
TEXT = {"type": "string"}
TEXT_OR_NULL = {"type": ["string", "null"]}
INT_OR_NULL = {"type": ["integer", "null"]}
BOOL = {"type": "boolean"}
#: A 0..1 confidence score.
CONFIDENCE = {"type": "number", "minimum": 0, "maximum": 1}
#: The argument-layout encodings a resolver spec may declare (core specs.ENCODINGS).
_SPEC_ENCODINGS = ["ascii", "utf16", "ansi_string", "unicode_string", "cfstring"]
PAGE = {"type": "object", "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]}


def _bounded(schema: Dict[str, Any], max_items: int) -> Dict[str, Any]:
    return {"type": "array", "maxItems": max_items, "items": schema}


def _page_schema(item: Dict[str, Any]) -> Dict[str, Any]:
    """The envelope page shape with its ``items`` element schema documented."""
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {"items": {"type": "array", "items": item}, "total": {"type": "integer", "minimum": 0}},
    }


# =========================================================================================================
# input schemas
# =========================================================================================================

def _value_schema(levels: int, description: str) -> Dict[str, Any]:
    properties: Dict[str, Any] = {
        "kind": {"enum": list(VALUE_KINDS), "description": "Value kind (see analysis.calls[].args)."},
        "value": {
            "type": ["integer", "string"],
            "maxLength": MAX_STRING_CHARS,
            "description": "Payload: a number (or 0x hex text), text or a name.",
        },
        "offset": {
            "type": "integer",
            "minimum": -(1 << 31),
            "maximum": (1 << 31) - 1,
            "description": "Byte offset (table: stride).",
        },
    }
    if levels > 1:
        properties["base"] = _value_schema(levels - 1, "field: the base pointer.")
    return object_schema(properties, ["kind"], description=description)


def _dest_schema(description: str) -> Dict[str, Any]:
    return object_schema(
        {
            "kind": {"enum": list(DEST_KINDS), "description": "Destination kind (see analysis.calls[].dest)."},
            "address": address_schema("global/table: the slot (or table) address."),
            "variable": {"type": "string", "minLength": 1, "maxLength": 256,
                         "description": "local: the variable name."},
            "base": _value_schema(MAX_VALUE_LEVELS - 1, "field: the pointer the field is written through."),
            "offset": {
                "type": "integer",
                "minimum": -(1 << 31),
                "maximum": (1 << 31) - 1,
                "description": "field: byte offset; table: stride in bytes.",
            },
            "shared": {"type": "boolean", "description": "local: the variable is also assigned elsewhere."},
            "indirect": {"type": "boolean", "description": "table: the slot holds a pointer to the real slot."},
        },
        ["kind"],
        description=description,
    )


def _position_schema(description: str) -> Dict[str, Any]:
    return {"type": "integer", "minimum": 0, "maximum": (1 << 32) - 1, "description": description}


_STACK_ARG_SCHEMA = object_schema(
    {
        "index": {"type": "integer", "minimum": 0, "maximum": MAX_ARGS - 1,
                  "description": "0-based index of the argument whose address is a stack object."},
        "segments": {
            "type": "array",
            "maxItems": MAX_SEGMENTS,
            "description": "Constant bytes stored into the object before the call (stack strings, "
                           "ANSI_STRING/UNICODE_STRING headers filled field by field).",
            "items": object_schema(
                {
                    "offset": {"type": "integer", "minimum": 0, "maximum": MAX_STACK_OBJECT - 1,
                               "description": "Byte offset from the address that is passed."},
                    "data_hex": hex_bytes_schema("The constant bytes.", MAX_STACK_OBJECT),
                },
                ["offset", "data_hex"],
            ),
        },
        "forward": _dest_schema("Where a value the callee writes into the object is copied after the call."),
    },
    ["index"],
)

_CALL_SCHEMA = object_schema(
    {
        "address": address_schema("Address of the call instruction."),
        "function": address_schema("Start address of the function containing the call."),
        "callee": {"type": "string", "maxLength": MAX_NAME_CHARS,
                   "description": "Symbol name of the callee as Binary Ninja shows it (GetProcAddress, "
                                  "__imp_LoadLibraryA, KERNEL32!GetModuleHandleW, sub_401000)."},
        "target": address_schema("Start address of the callee for a direct call to a function of the binary; "
                                 "omit it for calls through the import table or a pointer."),
        "target_value": _value_schema(MAX_VALUE_LEVELS, "What an indirect call goes through (an import slot is "
                                                        "{kind: load, value: <slot address>})."),
        "args": {
            "type": "array",
            "maxItems": MAX_ARGS,
            "items": _value_schema(MAX_VALUE_LEVELS, "One argument."),
            "description": (
                "The call's arguments in order (MLIL call params), each {kind, value, offset, base} saying what "
                "the operand evaluates to. const: `value` is the constant (for example the address of a string; "
                "MLIL_CONST/MLIL_CONST_PTR); string: `value` is literal text (MLIL_CONST_DATA); param: `value` is "
                "the 0-based index of the enclosing function's parameter; call: `value` is the address of the "
                "call whose result this is; load: `value` is the address of the global the pointer is read from "
                "([0x...], MLIL_LOAD of a constant or MLIL_IMPORT); field: the pointer read from `base` + "
                "`offset` (bases nest at most 4 levels); table: element i of a pointer table read in a loop "
                "(`value` = table address, `offset` = stride; at most 64 such calls per request, each read up "
                "to 1024 names); local: `value` is the variable name; addr_of: "
                "`value` is the name of a stack variable whose address is passed (`offset` = bytes into it); "
                "unknown: anything else. The same form is used for target_value, returns and copies."
            ),
        },
        "dest": _dest_schema(
            "Where the result goes (default none). global: the pointer slot at `address`; local: the variable "
            "`variable` of the calling function (`shared`: also assigned elsewhere); field: the pointer-sized "
            "field at `base` + `offset`; table: slot i of a table loop at `address` + i * `offset` (`indirect`: "
            "a pointer to the slot is stored there); return: the function returns it; none: unknown or discarded."
        ),
        "block": _position_schema("Identifier of the call's basic block (a block of the function's `blocks`)."),
        "order": _position_schema("MLIL instruction index of the call inside its function."),
        "stack_args": {"type": "array", "maxItems": MAX_ARGS, "items": _STACK_ARG_SCHEMA,
                       "description": "Facts about stack objects whose address is passed."},
    },
    ["address"],
)

_FUNCTION_SCHEMA = object_schema(
    {
        "address": address_schema("Function start address."),
        "name": {"type": "string", "maxLength": MAX_NAME_CHARS, "description": "Function name."},
        "blocks": {
            "type": "array",
            "maxItems": MAX_BLOCKS,
            "description": "The MLIL control-flow graph, entry block first: {block, successors}.",
            "items": object_schema(
                {
                    "block": _position_schema("Block identifier (as used by the calls' `block`)."),
                    "successors": {"type": "array", "maxItems": MAX_SUCCESSORS,
                                   "items": _position_schema("A successor block identifier."),
                                   "description": "Identifiers of the successor blocks."},
                },
                ["block"],
            ),
        },
        "returns": {"type": "array", "maxItems": MAX_RETURNS,
                    "items": _value_schema(MAX_VALUE_LEVELS, "A value the function returns (MLIL_RET)."),
                    "description": "Values the function returns."},
        "copies": {
            "type": "array",
            "maxItems": MAX_COPIES,
            "description": "Pointer copies into globals or fields (g_gpa = __imp_GetProcAddress; api->x = g_x).",
            "items": object_schema(
                {
                    "address": address_schema("Address of the copying instruction."),
                    "dest": _dest_schema("Where the pointer is copied to (global or field)."),
                    "source": _value_schema(MAX_VALUE_LEVELS, "The copied value."),
                    "source_name": {"type": "string", "maxLength": MAX_NAME_CHARS,
                                    "description": "Symbol name at the source slot (an import), if any."},
                    "block": _position_schema("Basic block identifier of the copy."),
                    "order": _position_schema("MLIL instruction index of the copy."),
                },
                ["address", "dest", "source"],
            ),
        },
    },
    ["address"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "calls": {
            "type": "array",
            "maxItems": MAX_CALLS,
            "items": _CALL_SCHEMA,
            "description": (
                "Call sites from the MLIL (get_il) of the functions that call a resolution API: find them with "
                "list_imports and bn_xrefs (GetProcAddress, LoadLibraryA, dlsym, ...; "
                "api-typer.list_resolvers lists them), then add one entry per MLIL call instruction of those "
                "functions -- including calls of the loaders and of wrapper functions, and the calls in the "
                "callers of wrappers. Only data Binary Ninja shows; never guess arguments."
            ),
        },
        "functions": {
            "type": "array",
            "maxItems": MAX_FUNCTIONS,
            "items": _FUNCTION_SCHEMA,
            "description": "Optional per-function facts: name (bn_functions), MLIL basic blocks and edges "
                           "(bn_cfg), returned values and pointer copies (get_il).",
        },
        "strings": {
            "type": "array",
            "maxItems": MAX_STRINGS,
            "description": "Strings of the view (bn_strings / list_strings): {address, value, encoding}. They "
                           "are placed in memory, NUL-terminated, so that names passed by address can be read.",
            "items": object_schema(
                {
                    "address": address_schema("Address of the string's first byte."),
                    "value": {"type": "string", "maxLength": MAX_STRING_CHARS, "description": "The text."},
                    "encoding": {"type": "string", "maxLength": 32,
                                 "description": "ascii (default), utf8, utf16 or utf32 (Binary Ninja's "
                                                "AsciiString, Utf16String, ... are accepted)."},
                },
                ["address", "value"],
            ),
        },
        "memory": {
            "type": "array",
            "maxItems": MAX_REGIONS,
            "description": "Raw bytes of the view (bn_bytes_at / hexdump_address) the names are read through: "
                           "name tables, pointer slots, ANSI_STRING/UNICODE_STRING structures, string data.",
            "items": object_schema(
                {
                    "address": address_schema("Address of the first byte."),
                    "data_hex": hex_bytes_schema("The bytes.", MAX_REGION_BYTES),
                },
                ["address", "data_hex"],
            ),
        },
        "pointer_size": {"enum": [4, 8], "description": "Address size of the view in bytes (bn_binary_info; "
                                                         "default 8)."},
        "big_endian": {"type": "boolean", "description": "Byte order of the view (bn_binary_info; default "
                                                         "little-endian)."},
        "platform": {"enum": list(PLATFORMS), "description": "Platform family of the view (bn_binary_info): "
                                                             "selects the meaning of dlsym pseudo-handles (freebsd and android "
                                                             "have their own RTLD_* values)."},
        "own_exports": {
            "type": "array",
            "maxItems": MAX_OWN_EXPORTS,
            "description": "The binary's own exports by ordinal (list_exports), for ordinals resolved in the "
                           "main module.",
            "items": object_schema(
                {
                    "ordinal": {"type": "integer", "minimum": 1, "maximum": 0xFFFF, "description": "Ordinal."},
                    "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS,
                             "description": "Export name."},
                },
                ["ordinal", "name"],
            ),
        },
        "export_names": {
            "type": "array",
            "maxItems": MAX_EXPORT_MODULES,
            "description": "Export names per module (list_exports of each DLL, or the names of its type "
                           "library), matched against the constants passed to user-declared hash resolvers.",
            "items": object_schema(
                {
                    "module": {"type": "string", "minLength": 1, "maxLength": 255,
                               "description": "Module file name (kernel32.dll)."},
                    "names": {"type": "array", "maxItems": MAX_EXPORT_NAMES,
                              "items": {"type": "string", "maxLength": 512},
                              "description": "Its export names."},
                },
                ["module", "names"],
            ),
        },
    },
    ["calls"],
    description="Call sites and memory obtained from Binary Ninja (see each field).",
)

_DEFINITIONS_SCHEMA = {
    "type": "array",
    "maxItems": MAX_DEFINITIONS,
    "items": {"type": "string", "maxLength": MAX_DEFINITION_CHARS},
    "description": (
        "User-defined resolvers in the plugin's api_typer.extraResolvers syntax, for example "
        "'my_resolve:1:-', 'name=get_module, role=load, arg=1, enc=utf16' or 'name=resolve_hash, role=hash, "
        "hash=1, algo=ror13, module=-' (argument numbers start at 1)."
    ),
}

_ORDINAL_TABLES_SCHEMA = {
    "type": "array",
    "maxItems": MAX_ORDINAL_MODULES,
    "description": "Ordinal -> name tables (from type-library metadata or a user file). The plugin bundles no "
                   "ordinal tables, so these are the only source of ordinal names.",
    "items": object_schema(
        {
            "module": {"type": "string", "minLength": 1, "maxLength": 255, "description": "Module name (mfc42.dll)."},
            "entries": {
                "type": "array",
                "maxItems": MAX_ORDINAL_ENTRIES,
                "description": "Its {ordinal, name} pairs.",
                "items": object_schema(
                    {
                        "ordinal": {"type": "integer", "minimum": 1, "maximum": 0xFFFF, "description": "Ordinal."},
                        "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS,
                                 "description": "Export name."},
                    },
                    ["ordinal", "name"],
                ),
            },
        },
        ["module", "entries"],
    ),
}

_NUMBER_TEXT_SCHEMA = {
    "type": ["integer", "string"],
    "minimum": 0,
    "maximum": SAFE_INTEGER,  # larger values as decimal or 0x text
    "pattern": r"^(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$",
}


def _hash_options() -> Dict[str, Any]:
    return {
        "case": {"enum": list(CASES), "default": "none",
                 "description": "Fold the name to upper or lower case before hashing (default none)."},
        "wide": {"type": "boolean", "default": False,
                 "description": "Hash the UTF-16LE encoding of the name instead of its 8-bit bytes."},
        "seed": dict(_NUMBER_TEXT_SCHEMA, description="Initial value replacing the algorithm's (decimal or 0x hex)."),
        "xor": dict(_NUMBER_TEXT_SCHEMA, description="Key XORed into the result (decimal or 0x hex)."),
    }


# =========================================================================================================
# helpers
# =========================================================================================================

def _core(ctx: CallContext, module: str) -> Any:
    return ctx.import_core(PLUGIN_ID, PACKAGE, module)


def _hex(value: Optional[int]) -> Optional[str]:
    return None if value is None else hex_address(value)


def _number(value: Any, path: str) -> int:
    """An integer argument given as a JSON integer (possibly negative for constants) or decimal/0x text."""
    if isinstance(value, int) and not isinstance(value, bool) and value < 0:
        if value < _MIN_CONSTANT:
            raise InputError(f"{path} is below -2**63")
        return value
    return parse_address(value, path)


def _cap(ctx: CallContext, items: Sequence[Any], what: str) -> List[Any]:
    if len(items) > MAX_LISTED:
        ctx.mark_truncated(f"only the first {MAX_LISTED} of {len(items)} {what} are listed")
        return list(items[:MAX_LISTED])
    return list(items)


def _spec_summary(spec: Any) -> Dict[str, Any]:
    return {
        "name": spec.name,
        "role": spec.role,
        "name_index": spec.name_index,
        "module_index": spec.module_index,
        "ordinal_index": spec.ordinal_index,
        "out_index": spec.out_index,
        "flags_index": spec.flags_index,
        "dest_index": spec.dest_index,
        "hash_index": spec.hash_index,
        "module_hash_index": spec.module_hash_index,
        "encoding": spec.encoding,
        "module_encoding": spec.module_encoding,
        "fixed_module": spec.fixed_module,
        "allows_ordinal": spec.allows_ordinal,
        "result": spec.result,
        "pseudo_handles": spec.pseudo_handles or None,
        "hashing": spec.hashing.describe() if spec.hashing is not None else None,
        "address": _hex(spec.address),
    }


def _parse_definitions(ctx: CallContext, lines: Sequence[str]) -> Tuple[Dict[str, Any], List[str]]:
    specs, problems = _core(ctx, "specs").parse_extra_resolvers(list(lines))
    return specs, list(problems)


def _strict_definitions(ctx: CallContext, lines: Sequence[str]) -> Dict[str, Any]:
    specs, problems = _parse_definitions(ctx, lines)
    if problems:
        raise InputError(
            f"{len(problems)} resolver definition(s) are invalid: {'; '.join(problems[:5])}",
            details={"errors": problems[:20]},
        )
    return specs


_ARG_INDEX = dict(INT_OR_NULL, description="0-based index of this argument in the API's prototype, or null when "
                                           "the API has no such argument.")
_SPEC_SCHEMA = {
    "type": "object",
    "required": ["name", "role", "name_index", "module_index", "ordinal_index", "out_index", "flags_index",
                 "dest_index", "hash_index", "module_hash_index", "encoding", "module_encoding", "fixed_module",
                 "allows_ordinal", "result", "pseudo_handles", "hashing", "address"],
    "properties": {
        "name": dict(TEXT, description="Canonical API name of the resolver."),
        "role": {"enum": list(ROLES),
                 "description": "resolve (returns an export address), load (returns a module handle), string_init "
                                "(fills a counted-string structure) or forward (turns a symbol handle into an "
                                "address)."},
        "name_index": _ARG_INDEX,
        "module_index": _ARG_INDEX,
        "ordinal_index": _ARG_INDEX,
        "out_index": _ARG_INDEX,
        "flags_index": _ARG_INDEX,
        "dest_index": _ARG_INDEX,
        "hash_index": _ARG_INDEX,
        "module_hash_index": _ARG_INDEX,
        "encoding": {"enum": _SPEC_ENCODINGS, "description": "How the name argument is encoded."},
        "module_encoding": {"enum": _SPEC_ENCODINGS + [None],
                            "description": "Encoding of the module NAME argument (set when the module is a name, "
                                           "not a handle), or null."},
        "fixed_module": dict(TEXT_OR_NULL, description="Module this API always resolves against, or null."),
        "allows_ordinal": dict(BOOL, description="Whether a small name argument is treated as an ordinal."),
        "result": {"enum": ["pointer", "symbol"],
                   "description": "pointer (the API's address) or symbol (a handle a forward API resolves)."},
        "pseudo_handles": {"enum": ["dl", None],
                           "description": "dl when the module argument may be a dlfcn.h pseudo-handle "
                                          "(RTLD_DEFAULT, RTLD_NEXT, ...), else null."},
        "hashing": dict(TEXT_OR_NULL,
                        description="Hash-algorithm label for a hash resolver (e.g. 'ror13, lower'), or null."),
        "address": dict(HEX_OR_NULL, description="Function address a user resolver is bound to, or null."),
    },
}


# =========================================================================================================
# api-typer.resolve_calls (bn_analysis)
# =========================================================================================================

class _Converter:
    """Turns the supplied JSON into core model objects, reporting problems with their JSON path."""

    def __init__(self, models: Any) -> None:
        self.models = models

    def _build(self, path: str, factory: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            return factory(*args, **kwargs)
        except (TypeError, ValueError) as exc:  # the models validate every field
            raise InputError(f"{path}: {exc}", details={"path": path}) from None

    def value(self, obj: Mapping[str, Any], path: str) -> Any:
        Value = self.models.Value
        kind = obj["kind"]
        raw = obj.get("value")
        offset = obj.get("offset", 0)
        base = obj.get("base")
        if base is not None and kind != "field":
            raise InputError(f"{path}.base is only used by values of kind 'field'", details={"path": path})
        if kind in ("field", "unknown"):
            if raw is not None:
                raise InputError(f"{path}.value is not used by values of kind {kind!r}", details={"path": path})
            if kind == "unknown":
                return self._build(path, Value, "unknown", None, None, offset)
            if base is None:
                raise InputError(f"{path}: a value of kind 'field' needs a base", details={"path": path})
            return self._build(path, Value.field, self.value(base, f"{path}.base"), offset)
        if raw is None:
            raise InputError(f"{path}.value is required for values of kind {kind!r}", details={"path": path})
        if kind in ("string", "local", "addr_of"):
            if not isinstance(raw, str):
                raise InputError(f"{path}.value must be a string for kind {kind!r}", details={"path": path})
            data: Any = raw
        elif kind == "param":
            if not isinstance(raw, int) or isinstance(raw, bool):
                raise InputError(f"{path}.value must be a parameter index (an integer)", details={"path": path})
            data = raw
        elif kind == "const":
            data = _number(raw, f"{path}.value")
        else:  # call, load, table: addresses
            data = parse_address(raw, f"{path}.value")
        return self._build(path, Value, kind, data, None, offset)

    def dest(self, obj: Optional[Mapping[str, Any]], path: str) -> Any:
        Dest = self.models.Dest
        if obj is None:
            return Dest.none()
        kind = obj["kind"]
        allowed = {"global": {"address"}, "local": {"variable", "shared"}, "field": {"base", "offset"},
                   "table": {"address", "offset", "indirect"}, "return": set(), "none": set()}[kind]
        extra = sorted(set(obj) - {"kind"} - allowed)
        if extra:
            raise InputError(f"{path}: {', '.join(extra)} not used by destinations of kind {kind!r}",
                             details={"path": path})
        missing = sorted({"global": {"address"}, "local": {"variable"}, "field": {"base"},
                          "table": {"address", "offset"}}.get(kind, set()) - set(obj))
        if missing:
            raise InputError(f"{path}: a destination of kind {kind!r} needs {', '.join(missing)}",
                             details={"path": path})
        if kind == "global":
            return self._build(path, Dest.global_, parse_address(obj["address"], f"{path}.address"))
        if kind == "local":
            return self._build(path, Dest.local, obj["variable"], shared=obj.get("shared", False))
        if kind == "field":
            return self._build(path, Dest.field, self.value(obj["base"], f"{path}.base"), obj.get("offset", 0))
        if kind == "table":
            return self._build(path, Dest.table, parse_address(obj["address"], f"{path}.address"), obj["offset"],
                               indirect=obj.get("indirect", False))
        return Dest.returned() if kind == "return" else Dest.none()

    def stack_arg(self, obj: Mapping[str, Any], path: str) -> Tuple[int, Any]:
        segments = tuple(
            (item["offset"], parse_hex_bytes(item["data_hex"], f"{path}.segments[{index}].data_hex"))
            for index, item in enumerate(obj.get("segments", []))
        )
        forward = self.dest(obj["forward"], f"{path}.forward") if "forward" in obj else None
        return obj["index"], self._build(path, self.models.StackArg, segments, forward)

    def call(self, obj: Mapping[str, Any], path: str) -> Any:
        args = tuple(self.value(item, f"{path}.args[{index}]") for index, item in enumerate(obj.get("args", [])))
        stack: Dict[int, Any] = {}
        for index, item in enumerate(obj.get("stack_args", [])):
            position, info = self.stack_arg(item, f"{path}.stack_args[{index}]")
            if position in stack:
                raise InputError(f"{path}.stack_args[{index}]: argument {position} is described twice",
                                 details={"path": path})
            stack[position] = info
        return self._build(
            path,
            self.models.ResolutionCall,
            addr=parse_address(obj["address"], f"{path}.address"),
            func_name=obj.get("callee", ""),
            dest_var=self.dest(obj.get("dest"), f"{path}.dest"),
            args=args,
            function=parse_address(obj["function"], f"{path}.function") if "function" in obj else None,
            target=parse_address(obj["target"], f"{path}.target") if "target" in obj else None,
            target_value=self.value(obj["target_value"], f"{path}.target_value") if "target_value" in obj else None,
            block=obj.get("block"),
            order=obj.get("order"),
            stack_args=tuple(sorted(stack.items())),
        )

    def facts(self, obj: Mapping[str, Any], path: str) -> Any:
        start = parse_address(obj["address"], f"{path}.address")
        blocks = tuple((item["block"], tuple(item.get("successors", []))) for item in obj.get("blocks", []))
        returns = tuple(self.value(item, f"{path}.returns[{index}]")
                        for index, item in enumerate(obj.get("returns", [])))
        copies = []
        for index, item in enumerate(obj.get("copies", [])):
            where = f"{path}.copies[{index}]"
            copies.append(self._build(
                where,
                self.models.PointerCopy,
                self.dest(item["dest"], f"{where}.dest"),
                self.value(item["source"], f"{where}.source"),
                item.get("source_name", ""),
                parse_address(item["address"], f"{where}.address"),
                item.get("block"),
                item.get("order"),
            ))
        return self._build(path, self.models.FunctionFacts, start, blocks, returns, tuple(copies))


def _encoding(text: str, path: str) -> Tuple[str, Optional[str]]:
    key = "".join(ch for ch in text.lower() if ch.isascii() and ch.isalnum())
    found = _ENCODING_ALIASES.get(key)
    if found is None:
        raise InputError(f"{path}: unknown string encoding {text!r} (use ascii, utf8, utf16 or utf32)",
                         details={"path": path})
    return found


def _string_bytes(item: Mapping[str, Any], big_endian: bool, path: str) -> bytes:
    text = item["value"]
    encoding, explicit = _encoding(item.get("encoding", "ascii"), f"{path}.encoding")
    order = explicit or ("be" if big_endian else "le")
    if encoding == "utf16":
        return text.encode(f"utf-16-{order}", errors="replace") + b"\0\0"
    if encoding == "utf32":
        return text.encode(f"utf-32-{order}", errors="replace") + b"\0\0\0\0"
    if encoding == "ascii":
        try:
            return text.encode("latin-1") + b"\0"
        except UnicodeEncodeError:
            pass
    return text.encode("utf-8", errors="replace") + b"\0"


_MAX_ADDRESS = (1 << 64) - 1


def _merge_regions(ctx: CallContext, pieces: Sequence[Tuple[int, bytes, bool, str]]) -> List[Tuple[int, bytes]]:
    """Disjoint regions from memory dumps (authoritative) and NUL-terminated strings (filled in around them).

    Two memory regions that disagree are an input error; a string that disagrees with memory (or with an
    earlier string) is overridden and reported.
    """
    regions: List[Tuple[int, bytearray, bytearray]] = []  # (start, bytes, 1 where the byte came from memory)
    conflicts = 0
    for start, data, from_memory, path in sorted(pieces, key=lambda piece: (piece[0], not piece[2])):
        if start + len(data) - 1 > _MAX_ADDRESS:
            raise InputError(f"{path} extends past the 64-bit address space", details={"path": path})
        flag = 1 if from_memory else 0
        if regions and start < regions[-1][0] + len(regions[-1][1]):
            base, buffer, origin = regions[-1]
            at = start - base
            count = min(len(buffer) - at, len(data))
            if buffer[at:at + count] != data[:count]:
                for position in range(count):
                    if buffer[at + position] == data[position]:
                        continue
                    if origin[at + position] and from_memory:
                        raise InputError(
                            f"{path} contradicts another memory region at {hex_address(start + position)}",
                            details={"path": path, "address": hex_address(start + position)},
                        )
                    conflicts += 1
                    if from_memory:
                        buffer[at + position] = data[position]
            if from_memory:
                origin[at:at + count] = b"\1" * count
            buffer += data[count:]
            origin += bytes([flag]) * (len(data) - count)
        else:
            regions.append((start, bytearray(data), bytearray([flag]) * len(data)))
    if conflicts:
        ctx.warn(f"{conflicts} byte(s) of the supplied strings disagree with the supplied memory or with another "
                 "string; the memory bytes (or the first string) were kept")
    return [(start, bytes(buffer)) for start, buffer, _origin in regions]


def _memory_image(ctx: CallContext, reader: Any, analysis: Mapping[str, Any], big_endian: bool) -> Tuple[Any, int]:
    pieces: List[Tuple[int, bytes, bool, str]] = []
    total = 0
    for index, item in enumerate(analysis.get("memory", [])):
        path = f"$.analysis.memory[{index}]"
        data = parse_hex_bytes(item["data_hex"], f"{path}.data_hex")
        total += len(data)
        if total > MAX_MEMORY_BYTES:
            raise LimitExceededError(f"the supplied memory regions hold more than {MAX_MEMORY_BYTES} bytes; send "
                                     "only the regions the resolver calls read",
                                     details={"max_bytes": MAX_MEMORY_BYTES})
        if data:
            pieces.append((parse_address(item["address"], f"{path}.address"), data, True, path))
    total = 0
    for index, item in enumerate(analysis.get("strings", [])):
        path = f"$.analysis.strings[{index}]"
        data = _string_bytes(item, big_endian, path)
        total += len(data)
        if total > MAX_STRING_BYTES:
            raise LimitExceededError(f"the supplied strings hold more than {MAX_STRING_BYTES} bytes; send only the "
                                     "strings the resolver calls use", details={"max_bytes": MAX_STRING_BYTES})
        pieces.append((parse_address(item["address"], f"{path}.address"), data, False, path))
    regions = _merge_regions(ctx, pieces)
    return reader.MemoryImage(regions), sum(len(data) for _start, data in regions)


def _ordinal_tables(ctx: CallContext, tables: Sequence[Mapping[str, Any]]) -> Dict[str, Dict[int, str]]:
    ordinals = _core(ctx, "ordinals")
    raw: Dict[str, Dict[int, str]] = {}
    supplied = 0
    for item in tables:
        entries = raw.setdefault(item["module"], {})
        for entry in item["entries"]:
            entries[entry["ordinal"]] = entry["name"]
            supplied += 1
    try:
        parsed = ordinals.parse_ordinal_file(raw)
    except _core(ctx, "errors").ApiTyperError as exc:
        raise InputError(f"$.ordinal_tables: {exc}") from None
    kept = sum(len(table) for table in parsed.values())
    if kept < supplied:
        ctx.warn(f"{supplied - kept} ordinal table entr{'y was' if supplied - kept == 1 else 'ies were'} ignored "
                 "(implausible export names, or the same ordinal given twice)")
    return parsed


def _value_text(value: Any) -> Optional[str]:
    return None if value is None else value.describe()


def _dest_out(dest: Any) -> Dict[str, Any]:
    return {
        "kind": dest.kind,
        "text": dest.describe(),
        "address": _hex(dest.address),
        "variable": dest.var,
    }


DEST_OUT = {
    "type": "object",
    "required": ["kind", "text", "address", "variable"],
    "properties": {
        "kind": {"enum": list(DEST_KINDS),
                 "description": "global (a pointer slot at `address`), local (the variable `variable`), field, "
                                "table, return (the function returns it) or none (unknown or discarded)."},
        "text": dict(TEXT, description="Human-readable form of the destination (for example [0x401000] or a "
                                       "variable name)."),
        "address": dict(HEX_OR_NULL, description="Slot address for a global destination, else null."),
        "variable": dict(TEXT_OR_NULL, description="Variable name for a local destination, else null."),
    },
}

RESOLVED_OUT = {
    "type": "object",
    "required": ["call_site", "name", "module", "qualified_name", "confidence", "ordinal", "resolver", "function",
                 "function_name", "dest", "via", "notes", "index", "comment"],
    "properties": {
        "call_site": dict(HEX, description="Address of the resolver call instruction."),
        "name": dict(TEXT, description="Resolved API name."),
        "module": dict(TEXT_OR_NULL, description="Canonical module the API belongs to, or null when unknown."),
        "qualified_name": dict(TEXT, description="`module!name` when the module is known, else `name`."),
        "confidence": dict(CONFIDENCE, description="Confidence 0..1 that the resolution is correct."),
        "ordinal": dict(INT_OR_NULL, description="Export ordinal when resolved by ordinal, else null."),
        "resolver": dict(TEXT_OR_NULL, description="Innermost resolver API (GetProcAddress, dlsym, ...), or null."),
        "function": dict(HEX_OR_NULL, description="Start address of the function holding the call, or null."),
        "function_name": dict(TEXT_OR_NULL, description="Name of that function, or null when unknown."),
        "dest": DEST_OUT,
        "via": {"type": "array", "maxItems": MAX_VIA, "items": HEX,
                "description": "Wrapper function addresses the resolution went through, outermost first."},
        "notes": {"type": "array", "maxItems": MAX_NOTES, "items": {"type": "string"},
                  "description": "Short notes explaining deductions that lowered the confidence."},
        "index": dict(INT_OR_NULL, description="Element number within a name-table loop, or null for a single "
                                               "resolution."),
        "comment": dict(TEXT, description="The plugin's one-line comment for this resolution."),
    },
}

_SUMMARY_COUNT = {"type": "integer", "minimum": 0}
_TABLE_ENTRY_OUT = {
    "type": "object",
    "required": ["offset", "name", "module", "call_site", "confidence", "address"],
    "properties": {
        "offset": {"type": "integer", "minimum": 0, "description": "Byte offset of the slot from the table base."},
        "name": dict(TEXT, description="Resolved API name stored in the slot."),
        "module": dict(TEXT_OR_NULL, description="Module the API belongs to, or null."),
        "call_site": dict(HEX, description="Resolver call that filled the slot."),
        "confidence": dict(CONFIDENCE, description="Confidence 0..1 of the slot's resolution."),
        "address": dict(HEX_OR_NULL, description="Absolute slot address for a global table, else null."),
    },
}
_UNRESOLVED_OUT = {
    "type": "object",
    "required": ["call_site", "resolver", "reason", "function", "function_name"],
    "properties": {
        "call_site": dict(HEX, description="Address of the resolver call that could not be resolved."),
        "resolver": dict(TEXT_OR_NULL, description="Resolver API that was called, or null."),
        "reason": dict(TEXT, description="Why the API could not be determined."),
        "function": dict(HEX_OR_NULL, description="Start address of the containing function, or null."),
        "function_name": dict(TEXT_OR_NULL, description="Name of that function, or null."),
    },
}
_WRAPPER_OUT = {
    "type": "object",
    "required": ["address", "name", "role", "inner_function", "depth", "parameters", "module", "module_status",
                 "api", "returns", "name_encoding", "module_encoding", "call_site", "inner_wrapper", "comment"],
    "properties": {
        "address": dict(HEX, description="Start address of the wrapper function."),
        "name": dict(TEXT_OR_NULL, description="Wrapper function name, or null when unknown."),
        "role": {"enum": ["resolve", "load"],
                 "description": "Whether the wrapper wraps a resolver (resolve) or a module loader (load)."},
        "inner_function": dict(TEXT, description="Name of the resolver/loader (or inner wrapper) it calls."),
        "depth": {"type": "integer", "minimum": 1,
                  "description": "Wrapper level: 1 calls the API directly, 2 wraps such a wrapper, and so on."},
        "parameters": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0},
                       "description": "Maps the roles name/module/out/ordinal/hash/module_hash to the 0-based "
                                      "wrapper-parameter index that feeds them."},
        "module": dict(TEXT_OR_NULL, description="Module the wrapper fixes for the inner call, or null."),
        "module_status": {"enum": ["ambiguous", "main", None],
                          "description": "ambiguous (falls back between modules), main (the main module), or null "
                                         "(module comes from `module`)."},
        "api": dict(TEXT_OR_NULL, description="Fixed API the wrapper always resolves (a getter), or null."),
        "returns": dict(BOOL, description="Whether the wrapper returns the result to its caller."),
        "name_encoding": {"enum": _SPEC_ENCODINGS, "description": "Encoding of the wrapped name argument."},
        "module_encoding": {"enum": _SPEC_ENCODINGS + [None],
                            "description": "Encoding of the wrapped module-name argument, or null."},
        "call_site": dict(HEX_OR_NULL, description="Address of the inner call inside the wrapper, or null."),
        "inner_wrapper": dict(HEX_OR_NULL, description="Address of the wrapper this one wraps, or null."),
        "comment": dict(TEXT, description="The plugin's one-line comment for this wrapper."),
    },
}
_MODULE_LOAD_OUT = {
    "type": "object",
    "required": ["call_site", "module"],
    "properties": {
        "call_site": dict(HEX, description="Address of the module-loader call."),
        "module": dict(TEXT_OR_NULL, description="Canonical module name loaded, or null when unknown."),
    },
}
_CALL_TARGET_OUT = {
    "type": "object",
    "required": ["call_site", "name", "module", "confidence", "target", "function"],
    "properties": {
        "call_site": dict(HEX, description="Address of the indirect call."),
        "name": dict(TEXT, description="API the call goes to (a resolved pointer)."),
        "module": dict(TEXT_OR_NULL, description="Module of that API, or null."),
        "confidence": dict(CONFIDENCE, description="Confidence 0..1 of the target."),
        "target": dict(TEXT, description="Human-readable form of what the call goes through (e.g. [0x40a0])."),
        "function": dict(HEX_OR_NULL, description="Start address of the containing function, or null."),
    },
}
_STUB_OUT = {
    "type": "object",
    "required": ["address", "name", "api", "module", "confidence", "call_site"],
    "properties": {
        "address": dict(HEX, description="Start address of the lazy-binding stub function."),
        "name": dict(TEXT_OR_NULL, description="Stub function name, or null."),
        "api": dict(TEXT, description="API the stub resolves once and forwards to."),
        "module": dict(TEXT_OR_NULL, description="Module of that API, or null."),
        "confidence": dict(CONFIDENCE, description="Confidence 0..1 of the stub's resolution."),
        "call_site": dict(HEX, description="Resolver call inside the stub."),
    },
}
_POINTER_SLOT_OUT = {
    "type": "object",
    "required": ["address", "api"],
    "properties": {
        "address": dict(HEX, description="Global slot that holds a resolution or module-loading API."),
        "api": dict(TEXT, description="API name stored at the slot."),
    },
}
_TABLE_OUT = {
    "type": "object",
    "required": ["kind", "base", "base_value", "function", "pointer_size", "size", "entry_count",
                 "conflict_count", "entries", "conflicts", "declaration", "truncated"],
    "properties": {
        "kind": {"enum": ["global", "field"],
                 "description": "global (a run of absolute slots at `base`) or field (fields of one object)."},
        "base": dict(HEX_OR_NULL, description="Absolute address of the first slot (global tables), else null."),
        "base_value": dict(TEXT_OR_NULL, description="Human-readable base pointer of a field table, else null."),
        "function": dict(HEX_OR_NULL, description="Function a field table's base belongs to, or null."),
        "pointer_size": {"enum": [4, 8], "description": "Pointer size of the table in bytes."},
        "size": {"type": "integer", "minimum": 0, "description": "Bytes from the base to the end of the last slot."},
        "entry_count": {"type": "integer", "minimum": 1, "description": "Total entries in the table."},
        "conflict_count": {"type": "integer", "minimum": 0,
                           "description": "Total slots that received more than one API."},
        "entries": {"type": "array", "maxItems": MAX_TABLE_ENTRIES, "items": _TABLE_ENTRY_OUT,
                    "description": "The listed table slots (fewer than entry_count when truncated)."},
        "conflicts": {"type": "array", "maxItems": MAX_TABLE_ENTRIES, "items": _TABLE_ENTRY_OUT,
                      "description": "Other APIs written to the same slots (the most confident is in entries)."},
        "declaration": dict(TEXT_OR_NULL, description="The table as a C structure declaration, or null when "
                                                      "it did not fit the response budget."),
        "truncated": dict(BOOL, description="True when entries, conflicts or the declaration were cut to fit."),
    },
}
RESOLVE_DATA_SCHEMA = {
    "type": "object",
    "required": ["summary", "resolved", "unresolved", "wrappers", "module_loads", "call_targets", "stubs",
                 "pointer_slots", "tables"],
    "properties": {
        "summary": {
            "type": "object",
            "required": ["calls", "functions", "memory_bytes", "pointer_size", "iterations", "resolved",
                         "unresolved", "wrappers", "module_loads", "call_targets", "stubs", "pointer_slots",
                         "tables"],
            "description": "Counts over the whole run.",
            "properties": {
                "calls": dict(_SUMMARY_COUNT, description="Call sites analysed."),
                "functions": dict(_SUMMARY_COUNT, description="Functions with supplied facts."),
                "memory_bytes": dict(_SUMMARY_COUNT, description="Bytes of memory and strings made readable."),
                "pointer_size": {"enum": [4, 8], "description": "Pointer size used, in bytes."},
                "iterations": dict(_SUMMARY_COUNT, description="Analysis passes until the result settled."),
                "resolved": dict(_SUMMARY_COUNT, description="Resolutions produced (table loops expanded)."),
                "unresolved": dict(_SUMMARY_COUNT, description="Resolver calls left unresolved."),
                "wrappers": dict(_SUMMARY_COUNT, description="Wrapper functions detected."),
                "module_loads": dict(_SUMMARY_COUNT, description="Module-loader calls."),
                "call_targets": dict(_SUMMARY_COUNT, description="Indirect calls through resolved pointers."),
                "stubs": dict(_SUMMARY_COUNT, description="Lazy-binding stub functions."),
                "pointer_slots": dict(_SUMMARY_COUNT, description="Global slots holding a resolver/loader API."),
                "tables": dict(_SUMMARY_COUNT, description="Pointer tables detected."),
            },
        },
        "resolved": _page_schema(RESOLVED_OUT),
        "unresolved": _bounded(_UNRESOLVED_OUT, MAX_LISTED),
        "wrappers": _bounded(_WRAPPER_OUT, MAX_LISTED),
        "module_loads": _bounded(_MODULE_LOAD_OUT, MAX_LISTED),
        "call_targets": _bounded(_CALL_TARGET_OUT, MAX_LISTED),
        "stubs": _bounded(_STUB_OUT, MAX_LISTED),
        "pointer_slots": _bounded(_POINTER_SLOT_OUT, MAX_LISTED),
        "tables": _bounded(_TABLE_OUT, MAX_TABLES),
    },
}


def _resolved_out(item: Any, names: Mapping[int, str], report: Any) -> Dict[str, Any]:
    return {
        "call_site": hex_address(item.call_site),
        "name": item.name,
        "module": item.module,
        "qualified_name": item.qualified_name,
        "confidence": item.confidence,
        "ordinal": item.ordinal,
        "resolver": item.resolver or None,
        "function": _hex(item.function),
        "function_name": names.get(item.function) if item.function is not None else None,
        "dest": _dest_out(item.dest),
        "via": [hex_address(address) for address in item.via],
        "notes": list(item.notes),
        "index": item.index,
        "comment": report.format_comment(item),
    }


def _wrapper_out(wrapper: Any, names: Mapping[int, str], report: Any) -> Dict[str, Any]:
    return {
        "address": hex_address(wrapper.addr),
        "name": wrapper.name or names.get(wrapper.addr),
        "role": wrapper.role,
        "inner_function": wrapper.inner_func,
        "depth": wrapper.depth,
        "parameters": dict(wrapper.param_mapping),
        "module": wrapper.module,
        "module_status": wrapper.module_status or None,
        "api": wrapper.api,
        "returns": wrapper.returns,
        "name_encoding": wrapper.name_encoding,
        "module_encoding": wrapper.module_encoding,
        "call_site": _hex(wrapper.call_site),
        "inner_wrapper": _hex(wrapper.inner_addr),
        "comment": report.wrapper_comment(wrapper),
    }


def _entry_out(entry: Any) -> Dict[str, Any]:
    return {
        "offset": entry.offset,
        "name": entry.name,
        "module": entry.module,
        "call_site": hex_address(entry.call_site),
        "confidence": entry.confidence,
        "address": _hex(entry.address),
    }


class _TableBudget:
    """What is left of the entries and declaration characters listed over all tables of one response."""

    def __init__(self) -> None:
        self.entries = MAX_LISTED_TABLE_ENTRIES
        self.chars = MAX_DECLARATION_CHARS
        self.cut = False

    def take(self, items: Sequence[Any]) -> List[Any]:
        kept = list(items[:max(self.entries, 0)])
        self.entries -= len(kept)
        if len(kept) < len(items):
            self.cut = True
        return kept

    def declaration(self, table: Any) -> Optional[str]:
        text = table.to_c()
        if len(text) > self.chars:
            self.cut = True
            return None
        self.chars -= len(text)
        return text


def _table_out(table: Any, budget: _TableBudget) -> Dict[str, Any]:
    entries = budget.take(table.entries)
    conflicts = budget.take(table.conflicts)
    declaration = budget.declaration(table)
    return {
        "kind": table.kind,
        "base": _hex(table.base),
        "base_value": _value_text(table.base_value),
        "function": _hex(table.function),
        "pointer_size": table.pointer_size,
        "size": table.size,
        "entry_count": len(table.entries),
        "conflict_count": len(table.conflicts),
        "entries": [_entry_out(entry) for entry in entries],
        "conflicts": [_entry_out(entry) for entry in conflicts],
        "declaration": declaration,
        "truncated": len(entries) < len(table.entries) or len(conflicts) < len(table.conflicts) or declaration is None,
    }


def _accepts_keyword(factory: Any, name: str) -> bool:
    """True when ``factory`` takes the keyword argument ``name`` (older pinned cores lack some)."""
    try:
        parameters = inspect.signature(factory).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(parameter.name == name and parameter.kind in (parameter.POSITIONAL_OR_KEYWORD, parameter.KEYWORD_ONLY)
               or parameter.kind == parameter.VAR_KEYWORD for parameter in parameters)


def _check_hash_work(extra_specs: Mapping[str, Any], export_names: Mapping[str, Sequence[str]],
                     total_names: int) -> None:
    """Bound the hashing the engine does for the declared hash resolvers.

    The engine hashes every export name once per distinct hashing spec (one index each), in a phase that
    cannot be interrupted, so the same budgets as ``api-typer.resolve_hashes`` apply.
    """
    distinct = len({spec.hashing for spec in extra_specs.values() if getattr(spec, "hashing", None) is not None})
    if not distinct:
        return
    if total_names * distinct > MAX_HASH_WORK:
        raise LimitExceededError(
            f"{total_names} export names x {distinct} distinct hash resolver algorithms is more than "
            f"{MAX_HASH_WORK} hashes per call; declare fewer hash resolvers or send fewer export names",
            details={"max_hashes": MAX_HASH_WORK},
        )
    chars = sum(len(name) for names in export_names.values() for name in names)
    if chars * distinct > MAX_HASH_CHARS:
        raise LimitExceededError(
            f"{chars} characters of export names x {distinct} distinct hash resolver algorithms is more than "
            f"{MAX_HASH_CHARS} characters hashed per call; declare fewer hash resolvers or send fewer export names",
            details={"max_hashed_chars": MAX_HASH_CHARS},
        )


def _resolve_calls(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    models = _core(ctx, "models")
    reader = _core(ctx, "reader")
    resolver = _core(ctx, "resolver")
    struct_builder = _core(ctx, "struct_builder")
    report = _core(ctx, "report")
    errors = _core(ctx, "errors")
    analysis = args["analysis"]
    converter = _Converter(models)

    pointer_size = analysis.get("pointer_size")
    if pointer_size is None:
        pointer_size = 8
        ctx.warn("analysis.pointer_size was not supplied; 8-byte pointers were assumed")
    big_endian = analysis.get("big_endian", False)

    loops = sum(1 for item in analysis["calls"] if any(arg.get("kind") == "table" for arg in item.get("args", [])))
    if loops > MAX_TABLE_LOOPS:
        raise LimitExceededError(
            f"{loops} calls pass a name table read in a loop (arguments of kind 'table'), more than "
            f"{MAX_TABLE_LOOPS}; each one can stand for up to {_TABLE_ELEMENTS} resolutions, so send the loops in "
            "several requests",
            details={"max_table_loops": MAX_TABLE_LOOPS, "table_loops": loops},
        )
    calls = [converter.call(item, f"$.analysis.calls[{index}]") for index, item in enumerate(analysis["calls"])]
    facts = []
    names: Dict[int, str] = {}
    for index, item in enumerate(analysis.get("functions", [])):
        path = f"$.analysis.functions[{index}]"
        fact = converter.facts(item, path)
        if fact.start in names:
            raise InputError(f"{path}: the function {hex_address(fact.start)} is listed twice", details={"path": path})
        names[fact.start] = item.get("name") or None  # type: ignore[assignment]
        facts.append(fact)
    for call in calls:
        if call.target is not None and call.func_name:
            names.setdefault(call.target, call.func_name)
    names = {address: name for address, name in names.items() if name}
    ctx.check()

    image, memory_bytes = _memory_image(ctx, reader, analysis, big_endian)
    own_exports = {item["ordinal"]: item["name"] for item in analysis.get("own_exports", [])}
    export_names: Dict[str, List[str]] = {}
    total_names = 0
    for item in analysis.get("export_names", []):
        export_names.setdefault(item["module"], []).extend(item["names"])
        total_names += len(item["names"])
    if total_names > MAX_EXPORT_NAMES:
        raise LimitExceededError(f"analysis.export_names holds more than {MAX_EXPORT_NAMES} names",
                                 details={"max_names": MAX_EXPORT_NAMES})
    extra_specs = _strict_definitions(ctx, args.get("resolvers", []))
    if export_names:
        _check_hash_work(extra_specs, export_names, total_names)
    ordinal_tables = _ordinal_tables(ctx, args.get("ordinal_tables", []))
    ctx.check()

    engine_options: Dict[str, Any] = {}
    if _accepts_keyword(resolver.ResolutionEngine, "cancelled"):  # cores newer than the pinned release poll it
        engine_options["cancelled"] = ctx.should_stop
    try:
        engine = resolver.ResolutionEngine(
            image,
            pointer_size=pointer_size,
            big_endian=big_endian,
            ordinal_tables=ordinal_tables,
            extra_specs=extra_specs,
            limits=resolver.EngineLimits(max_wrapper_depth=args["max_wrapper_depth"]),
            platform=analysis.get("platform"),
            export_names=export_names or None,
            own_exports=own_exports,
            **engine_options,
        )
        result = engine.resolve(calls, facts)
        ctx.check()
        tables = struct_builder.detect_pointer_table(result.resolved, pointer_size=pointer_size, min_entries=2,
                                                     max_gap=2, min_field_entries=1, calls=calls)
    except errors.ApiTyperError as exc:  # the supplied data exceeds a core limit or is inconsistent
        ctx.check()  # a stop the core noticed through ``cancelled`` is a cancel or a timeout, not bad input
        raise InputError(f"the supplied analysis was rejected by the resolver: {exc}") from None

    if not calls:
        ctx.warn("analysis.calls is empty: nothing was resolved; supply the MLIL call sites of the functions "
                 "that call a resolution API")
    elif not result.resolved and not result.unresolved and not result.module_loads:
        ctx.warn("none of the supplied calls calls a known resolution API (or a declared resolver): check the "
                 "callee names, or declare custom resolvers with the resolvers argument")
    if result.unresolved and not memory_bytes:
        ctx.warn("no strings or memory were supplied, so names passed by address could not be read; add "
                 "analysis.strings (bn_strings) or analysis.memory (bn_bytes_at)")
    if len(tables) > MAX_TABLES:
        ctx.mark_truncated(f"only the first {MAX_TABLES} of {len(tables)} pointer tables are listed")
    element_cap = getattr(resolver, "MAX_TABLE_ELEMENTS", _TABLE_ELEMENTS)
    per_loop: Dict[int, int] = {}
    for item in result.resolved:
        if item.index is not None:
            per_loop[item.call_site] = per_loop.get(item.call_site, 0) + 1
    capped = sorted(site for site, count in per_loop.items() if count >= element_cap)
    if capped:
        shown = ", ".join(hex_address(site) for site in capped[:8]) + (", ..." if len(capped) > 8 else "")
        ctx.warn(f"{len(capped)} name table loop(s) (at {shown}) reached the plugin's limit of {element_cap} names "
                 "per loop; later names of those tables were not read")

    budget = _TableBudget()
    listed_tables = [_table_out(table, budget) for table in tables[:MAX_TABLES]]
    if budget.cut:
        ctx.mark_truncated(f"the pointer tables list at most {MAX_LISTED_TABLE_ENTRIES} entries and "
                           f"{MAX_DECLARATION_CHARS} declaration characters in all; tables marked truncated are "
                           "incomplete (entry_count and conflict_count give their full size)")

    resolved_page = ctx.page(result.resolved, args["offset"], args["limit"])
    resolved_page["items"] = [_resolved_out(item, names, report) for item in resolved_page["items"]]
    data = {
        "summary": {
            "calls": len(calls),
            "functions": len(facts),
            "memory_bytes": memory_bytes,
            "pointer_size": pointer_size,
            "iterations": result.iterations,
            "resolved": len(result.resolved),
            "unresolved": len(result.unresolved),
            "wrappers": len(result.wrappers),
            "module_loads": len(result.module_loads),
            "call_targets": len(result.call_targets),
            "stubs": len(result.stubs),
            "pointer_slots": len(result.pointer_slots),
            "tables": len(tables),
        },
        "resolved": resolved_page,
        "unresolved": [
            {"call_site": hex_address(item.call_site), "resolver": item.resolver or None, "reason": item.reason,
             "function": _hex(item.function),
             "function_name": names.get(item.function) if item.function is not None else None}
            for item in _cap(ctx, result.unresolved, "unresolved calls")
        ],
        "wrappers": [_wrapper_out(item, names, report) for item in _cap(ctx, result.wrappers, "wrappers")],
        "module_loads": [{"call_site": hex_address(site), "module": module}
                         for site, module in _cap(ctx, result.module_loads, "module loads")],
        "call_targets": [
            {"call_site": hex_address(item.call_site), "name": item.name, "module": item.module,
             "confidence": item.confidence, "target": item.target.describe(), "function": _hex(item.function)}
            for item in _cap(ctx, result.call_targets, "indirect call targets")
        ],
        "stubs": [
            {"address": hex_address(item.addr), "name": item.name or names.get(item.addr), "api": item.api,
             "module": item.module, "confidence": item.confidence, "call_site": hex_address(item.call_site)}
            for item in _cap(ctx, result.stubs, "lazy-binding stubs")
        ],
        "pointer_slots": [{"address": hex_address(address), "api": api}
                          for address, api in _cap(ctx, result.pointer_slots, "resolver pointer slots")],
        "tables": listed_tables,
    }
    return ToolResult(data, warnings=list(result.warnings))


# =========================================================================================================
# api-typer.compute_hash and api-typer.resolve_hashes (none)
# =========================================================================================================

def _text_number(value: Any) -> Optional[str]:
    return None if value is None else str(value)


def _hash_spec(ctx: CallContext, algorithm: str, args: Mapping[str, Any]) -> Any:
    hashes = _core(ctx, "hashes")
    try:
        return hashes.parse_hash_spec(algorithm, case=args["case"], wide=args["wide"],
                                      seed=_text_number(args.get("seed")), xor=_text_number(args.get("xor")))
    except _core(ctx, "errors").ApiTyperError as exc:
        raise InputError(str(exc)) from None


def _hex_value(value: int) -> str:
    return f"0x{value:x}"


COMPUTE_DATA_SCHEMA = {
    "type": "object",
    "required": ["algorithm", "bits", "uses_module", "module", "module_hash", "hashes"],
    "properties": {
        "algorithm": dict(TEXT, description="Canonical label of the hash algorithm and options used."),
        "bits": {"enum": [32, 64], "description": "Width of the hash output in bits."},
        "uses_module": dict(BOOL, description="True when the algorithm combines the module name with the API name."),
        "module": dict(TEXT_OR_NULL, description="Module name used, or null when none was given."),
        "module_hash": dict(HEX_OR_NULL, description="Hash of the module name as a hex string, or null."),
        "hashes": _bounded({"type": "object", "required": ["name", "hash"],
                            "properties": {"name": dict(TEXT, description="The API name that was hashed."),
                                           "hash": dict(HEX, description="Its hash constant as a hex string.")}},
                           MAX_HASH_NAMES),
    },
}


def _compute_hash(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    hashes = _core(ctx, "hashes")
    spec = _hash_spec(ctx, args["algorithm"], args)
    module = args.get("module")
    if spec.uses_module and not module:
        raise InputError(f"the algorithm {spec.algorithm} combines the module name with the API name: pass module")
    rows = []
    try:
        for name in args["names"]:
            rows.append({"name": name, "hash": _hex_value(hashes.compute_hash(spec, name, module))})
        module_value = hashes.module_hash(spec, module) if module else None
    except ValueError as exc:  # the core's argument checks (empty or over-long names)
        raise InputError(str(exc)) from None
    return {
        "algorithm": spec.describe(),
        "bits": spec.bits,
        "uses_module": spec.uses_module,
        "module": module,
        "module_hash": None if module_value is None else _hex_value(module_value),
        "hashes": rows,
    }


RESOLVE_HASHES_DATA_SCHEMA = {
    "type": "object",
    "required": ["algorithms", "modules", "names", "results"],
    "properties": {
        "algorithms": _bounded(dict(TEXT, description="A hash-algorithm label that was tried."), MAX_ALGORITHMS),
        "modules": {"type": "integer", "minimum": 0, "description": "Number of candidate modules supplied."},
        "names": {"type": "integer", "minimum": 0, "description": "Total candidate names supplied."},
        "results": _bounded({
            "type": "object",
            "required": ["hash", "matches", "module_matches"],
            "properties": {
                "hash": dict(HEX, description="The queried hash constant as a hex string."),
                "matches": _bounded(
                    {"type": "object", "required": ["algorithm", "module", "name"],
                     "properties": {"algorithm": dict(TEXT, description="Algorithm label that produced the match."),
                                    "module": dict(TEXT, description="Module file name the API is exported by."),
                                    "name": dict(TEXT, description="Matching export (API) name.")}},
                    MAX_ALGORITHMS * MAX_HASH_MATCHES),
                "module_matches": _bounded(
                    {"type": "object", "required": ["algorithm", "module"],
                     "properties": {"algorithm": dict(TEXT, description="Algorithm label that produced the match."),
                                    "module": dict(TEXT, description="Module whose name hashes to the value.")}},
                    MAX_ALGORITHMS * MAX_CANDIDATE_MODULES * 3),
            },
        }, MAX_HASH_VALUES),
    },
}


def _resolve_hashes(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    hashes = _core(ctx, "hashes")
    specs = []
    seen = set()
    for name in args.get("algorithms") or sorted(hashes.ALGORITHMS):
        spec = _hash_spec(ctx, name, args)
        if spec.describe() not in seen:  # "ROR13" and "ror13" are one algorithm
            seen.add(spec.describe())
            specs.append(spec)
    values = [parse_address(value, f"$.hashes[{index}]") for index, value in enumerate(args["hashes"])]
    names: Dict[str, List[str]] = {}
    for item in args["candidates"]:
        names.setdefault(item["module"], []).extend(item["names"])
    total = sum(len(items) for items in names.values())
    if total > MAX_CANDIDATE_NAMES:
        raise LimitExceededError(f"the candidates hold {total} names, more than {MAX_CANDIDATE_NAMES}",
                                 details={"max_names": MAX_CANDIDATE_NAMES})
    if total * len(specs) > MAX_HASH_WORK:
        raise LimitExceededError(
            f"{total} candidate names x {len(specs)} algorithms is more than {MAX_HASH_WORK} hashes per call; "
            "name the algorithms or send fewer candidates",
            details={"max_hashes": MAX_HASH_WORK},
        )
    chars = sum(len(name) for items in names.values() for name in items)
    if chars * len(specs) > MAX_HASH_CHARS:
        raise LimitExceededError(
            f"{chars} characters of candidate names x {len(specs)} algorithms is more than {MAX_HASH_CHARS} "
            "characters hashed per call; name the algorithms or send fewer candidates",
            details={"max_hashed_chars": MAX_HASH_CHARS},
        )
    results = [{"hash": _hex_value(value), "matches": [], "module_matches": []} for value in values]
    room = MAX_HASH_MATCH_ROWS
    for spec in specs:
        ctx.check()
        index = hashes.HashIndex(spec, names)
        label = spec.describe()
        for row, value in zip(results, values):
            if value > spec.mask:
                continue  # a 64-bit constant cannot be a 32-bit hash
            found = [{"algorithm": label, "module": module, "name": name} for module, name in index.lookup(value)]
            modules = [{"algorithm": label, "module": module} for module in index.lookup_module(value)]
            if len(found) + len(modules) > room:
                ctx.mark_truncated(f"only the first {MAX_HASH_MATCH_ROWS} matches are listed; send fewer hashes "
                                   "or candidates")
            row["matches"] += found[:max(room, 0)]
            room -= len(found)
            row["module_matches"] += modules[:max(room, 0)]
            room -= len(modules)
    if not any(row["matches"] or row["module_matches"] for row in results):
        ctx.warn("no hash matched a candidate name with the tried algorithms and options; the hash may use another "
                 "algorithm, case folding, seed or XOR key, or the API is not among the candidates")
    return ToolResult({"algorithms": [spec.describe() for spec in specs], "modules": len(names), "names": total,
                       "results": results})


# =========================================================================================================
# api-typer.resolve_ordinals (none)
# =========================================================================================================

ORDINALS_DATA_SCHEMA = {
    "type": "object",
    "required": ["results"],
    "properties": {
        "results": _bounded({
            "type": "object",
            "required": ["module", "canonical_module", "ordinal", "name", "source", "placeholder"],
            "properties": {
                "module": dict(TEXT, description="Module name as supplied in the query."),
                "canonical_module": dict(TEXT_OR_NULL, description="Canonical (base, lower-case) module name, "
                                                                  "or null when it does not look like a module."),
                "ordinal": {"type": "integer", "minimum": 1, "maximum": 0xFFFF, "description": "The queried ordinal."},
                "name": dict(TEXT_OR_NULL, description="Resolved export name, or null when no table supplied one."),
                "source": {"enum": ["supplied", None],
                           "description": "'supplied' when a caller table gave the name, else null."},
                "placeholder": dict(TEXT, description="Synthetic identifier the plugin uses when no name is known."),
            },
        }, MAX_ORDINAL_QUERIES),
    },
}


def _resolve_ordinals(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    ordinals = _core(ctx, "ordinals")
    normalizer = _core(ctx, "normalizer")
    tables = _ordinal_tables(ctx, args.get("ordinal_tables", []))
    results = []
    for item in args["items"]:
        module, number = item["module"], item["ordinal"]
        canonical = normalizer.canonical_module(module)
        name = ordinals.lookup_ordinal(module, number, tables)
        results.append({
            "module": module,
            "canonical_module": canonical or None,
            "ordinal": number,
            "name": name,
            "source": "supplied" if name else None,
            "placeholder": ordinals.ordinal_placeholder(module, number),
        })
    if any(row["name"] is None for row in results):
        ctx.warn("some ordinals have no known name (the plugin bundles no ordinal tables; pass ordinal_tables); "
                 "their placeholder is the identifier the plugin would use")
    return {"results": results}


# =========================================================================================================
# api-typer.classify_names and api-typer.list_resolvers (none)
# =========================================================================================================

CLASSIFY_DATA_SCHEMA = {
    "type": "object",
    "required": ["names", "modules"],
    "properties": {
        "names": _bounded({
            "type": "object",
            "required": ["name", "undecorated", "canonical", "family", "module", "plausible", "resolver"],
            "properties": {
                "name": dict(TEXT, description="The input name."),
                "undecorated": dict(TEXT, description="The name with linker decoration removed."),
                "canonical": dict(TEXT, description="Undecorated name with exact aliases resolved (Zw->Nt, ...)."),
                "family": dict(TEXT, description="Family key (A/W and Ex suffixes folded)."),
                "module": dict(TEXT_OR_NULL, description="Module from a MODULE! qualifier, or null."),
                "plausible": dict(BOOL, description="Whether the name looks like a real export name."),
                "resolver": {"anyOf": [{"type": "null"}, _SPEC_SCHEMA],
                             "description": "The resolver spec when the name is a known resolution API, else null."},
            },
        }, MAX_CLASSIFY),
        "modules": _bounded({
            "type": "object",
            "required": ["name", "canonical", "plausible"],
            "properties": {
                "name": dict(TEXT, description="The input module name or path."),
                "canonical": dict(TEXT_OR_NULL, description="Canonical (base, lower-case) module name, or null."),
                "plausible": dict(BOOL, description="Whether it could name a real module file."),
            },
        }, MAX_CLASSIFY),
    },
}


def _classify_names(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    normalizer = _core(ctx, "normalizer")
    specs = _core(ctx, "specs")
    extra = _strict_definitions(ctx, args.get("resolvers", []))
    rows = []
    for name in args["names"]:
        module, _rest = normalizer.split_qualified_name(name)
        undecorated = normalizer.undecorate(name)
        spec = specs.lookup_spec(name, extra)
        rows.append({
            "name": name,
            "undecorated": undecorated,
            "canonical": normalizer.canonical_api_name(name),
            "family": normalizer.normalize_api_name(name),
            "module": module,
            "plausible": normalizer.is_plausible_api_name(undecorated),
            "resolver": _spec_summary(spec) if spec is not None else None,
        })
    modules = []
    for name in args["modules"]:
        canonical = normalizer.canonical_module(name)
        modules.append({"name": name, "canonical": canonical or None,
                        "plausible": normalizer.is_plausible_module_name(canonical)})
    if not rows and not modules:
        ctx.warn("no names or modules were given")
    return {"names": rows, "modules": modules}


LIST_RESOLVERS_DATA_SCHEMA = {
    "type": "object",
    "required": ["builtin", "user", "errors"],
    "properties": {
        "builtin": _bounded(_SPEC_SCHEMA, MAX_SPECS),
        "user": _bounded(_SPEC_SCHEMA, MAX_DEFINITIONS),
        "errors": _bounded({"type": "string"}, MAX_DEFINITIONS + 1),
    },
}


def _list_resolvers(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    specs = _core(ctx, "specs")
    role = args.get("role")
    user, problems = _parse_definitions(ctx, args.get("resolvers", []))
    if problems:
        ctx.warn(f"{len(problems)} resolver definition(s) are invalid; see errors")
    builtin = [_spec_summary(spec) for spec in specs.BUILTIN_SPECS if role is None or spec.role == role]
    return {
        "builtin": builtin[:MAX_SPECS],
        "user": [_spec_summary(spec) for _key, spec in sorted(user.items()) if role is None or spec.role == role],
        "errors": problems,
    }


# =========================================================================================================
# tool specifications
# =========================================================================================================

_NAME_LIST = {"type": "string", "minLength": 1, "maxLength": 512}

TOOLS = [
    define_tool(
        name="api-typer.resolve_calls",
        title="Resolve run-time API resolution calls",
        description=(
            "Resolve the APIs behind GetProcAddress-style calls (GetProcAddress, LdrGetProcedureAddress, dlsym, "
            "MmGetSystemRoutineAddress, user-declared and hash resolvers) from MLIL call sites supplied by the "
            "caller: module handles are tracked from loader calls, wrapper functions are detected level by "
            "level, and names are read from strings, stack strings, counted strings, name tables, ordinals or "
            "hashes. Returns the resolutions (paged) with confidence, destination and the plugin's comment, "
            "unresolved calls with the reason, wrappers, module loads, indirect call targets, lazy-binding stubs "
            "and pointer tables as C structures."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["get_il", "list_imports", "bn_xrefs", "bn_functions", "bn_cfg", "bn_strings", "bn_bytes_at",
                    "bn_binary_info", "list_exports"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "resolvers": _DEFINITIONS_SCHEMA,
                "ordinal_tables": _ORDINAL_TABLES_SCHEMA,
                "max_wrapper_depth": {"type": "integer", "minimum": 0, "maximum": MAX_WRAPPER_DEPTH, "default": 4,
                                      "description": "Wrapper levels detected (default 4, as the plugin)."},
                "offset": offset_schema("Index of the first resolution to return."),
                "limit": limit_schema(100, 1000, "Most resolutions to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_resolve_calls,
        data_schema=RESOLVE_DATA_SCHEMA,
    ),
    define_tool(
        name="api-typer.compute_hash",
        title="Compute API-name hashes under one algorithm, seed and XOR key",
        description=(
            "Compute the hash constants that hash-based import resolution would compare with, for API names "
            "under one algorithm (ror13, ror13_nul, ror7, ror13_module, crc32, djb2, djb2_xor, sdbm, fnv1_32, "
            "fnv1a_32, fnv1a_64, jenkins) with optional case folding, UTF-16 input, seed and XOR key. Returns "
            "one hex hash per name, plus the module-name hash when a module is given."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "names": {"type": "array", "minItems": 1, "maxItems": MAX_HASH_NAMES, "items": _NAME_LIST,
                          "description": "API names to hash (LoadLibraryA)."},
                "algorithm": {"type": "string", "minLength": 1, "maxLength": 32,
                              "description": "Hash algorithm (ror13, crc32, djb2, fnv1a_32, ...)."},
                "module": {"type": "string", "minLength": 1, "maxLength": 512,
                           "description": "Module file name (kernel32.dll): required by ror13_module, which "
                                          "combines it with the name; otherwise its own hash is reported."},
                **_hash_options(),
            },
            ["names", "algorithm"],
        ),
        impl=_compute_hash,
        data_schema=COMPUTE_DATA_SCHEMA,
    ),
    define_tool(
        name="api-typer.resolve_hashes",
        title="Resolve API hashes to export names",
        description=(
            "Match hash constants found in a sample against the export names the caller supplies, trying every "
            "known hash algorithm (or the ones named) with the given case folding, UTF-16 input, seed and XOR "
            "key. Returns, per hash, the matching (algorithm, module, API name) triples and the modules whose "
            "name hashes to it."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "hashes": {"type": "array", "minItems": 1, "maxItems": MAX_HASH_VALUES,
                           "items": address_schema("A hash constant (0x hex string or integer)."),
                           "description": "Hash constants to identify."},
                "candidates": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_CANDIDATE_MODULES,
                    "description": "Export names to match, per module (the exports of kernel32.dll, ntdll.dll, ...).",
                    "items": object_schema(
                        {
                            "module": {"type": "string", "minLength": 1, "maxLength": 512,
                                       "description": "Module file name (kernel32.dll)."},
                            "names": {"type": "array", "maxItems": MAX_CANDIDATE_NAMES, "items": _NAME_LIST,
                                      "description": "Its export names."},
                        },
                        ["module", "names"],
                    ),
                },
                "algorithms": {"type": "array", "maxItems": MAX_ALGORITHMS,
                               "items": {"type": "string", "minLength": 1, "maxLength": 32},
                               "description": "Algorithms to try (default: all of them)."},
                **_hash_options(),
            },
            ["hashes", "candidates"],
        ),
        impl=_resolve_hashes,
        data_schema=RESOLVE_HASHES_DATA_SCHEMA,
    ),
    define_tool(
        name="api-typer.resolve_ordinals",
        title="Resolve export ordinals to names",
        description=(
            "Map (module, ordinal) pairs to export names with ordinal tables supplied by the caller "
            "(ordinal_tables, for example from type-library metadata or a user ordinal file); the plugin bundles "
            "no ordinal tables. Returns the name and its source per pair, and the placeholder identifier the "
            "plugin uses when no name is known."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "items": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_ORDINAL_QUERIES,
                    "description": "The (module, ordinal) pairs to resolve.",
                    "items": object_schema(
                        {
                            "module": {"type": "string", "minLength": 1, "maxLength": 255,
                                       "description": "Module name (ws2_32.dll)."},
                            "ordinal": {"type": "integer", "minimum": 1, "maximum": 0xFFFF,
                                        "description": "The ordinal."},
                        },
                        ["module", "ordinal"],
                    ),
                },
                "ordinal_tables": _ORDINAL_TABLES_SCHEMA,
            },
            ["items"],
        ),
        impl=_resolve_ordinals,
        data_schema=ORDINALS_DATA_SCHEMA,
    ),
    define_tool(
        name="api-typer.classify_names",
        title="Classify API and module names",
        description=(
            "Canonicalise API names (linker decoration, MODULE! qualifiers, Zw/Nt and kernel32-forwarder "
            "aliases, A/W and Ex family keys) and module names, and say which names are run-time resolution "
            "APIs the plugin understands (resolvers, module loaders, string initialisers) with their argument "
            "layout. Returns one row per name and per module."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "names": {"type": "array", "maxItems": MAX_CLASSIFY, "default": [],
                          "items": {"type": "string", "maxLength": MAX_NAME_CHARS},
                          "description": "API or symbol names (__imp__GetProcAddress@8, KERNEL32!LoadLibraryW)."},
                "modules": {"type": "array", "maxItems": MAX_CLASSIFY, "default": [],
                            "items": {"type": "string", "maxLength": MAX_NAME_CHARS},
                            "description": "Module names or paths (C:\\Windows\\System32\\KERNEL32.DLL)."},
                "resolvers": _DEFINITIONS_SCHEMA,
            },
            [],
        ),
        impl=_classify_names,
        data_schema=CLASSIFY_DATA_SCHEMA,
    ),
    define_tool(
        name="api-typer.list_resolvers",
        title="List the known resolution APIs",
        description=(
            "List the run-time resolution APIs the plugin recognises -- resolvers, module loaders, counted-string "
            "initialisers and symbol forwarders -- with the 0-based argument positions of the name, module, "
            "ordinal, out-pointer and hash, and validate user-defined resolver definitions. Use it to decide "
            "which call sites to fetch from Binary Ninja for api-typer.resolve_calls."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "role": {"enum": list(ROLES), "description": "Only list APIs of this role."},
                "resolvers": _DEFINITIONS_SCHEMA,
            },
            [],
        ),
        impl=_list_resolvers,
        data_schema=LIST_RESOLVERS_DATA_SCHEMA,
    ),
]
