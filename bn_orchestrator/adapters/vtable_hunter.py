"""Adapter for the vtable-hunter plugin (VTable Hunter): one bn_analysis tool and one none tool.

The plugin finds, scores and types C++ virtual tables in binaries with no RTTI.
Its whole search is a single pure pipeline (``vtable_hunter.core.hunt.hunt``) over
facts the plugin's Binary Ninja glue gathers from the open view: the mapped bytes
of the read-only and RELRO data, the function/exec map, the symbols, the code and
data references to each run of code pointers, and, from the Medium Level IL of
constructors and destructors, the vptr stores and base-class calls that confirm a
table.  The core has no container parser, so ``vtable-hunter.find_tables`` is a
``bn_analysis`` tool: the caller supplies that data in the ``analysis`` argument
and the core splits the runs into candidate tables, scores them, infers the class
hierarchy and builds the Class::VTable and class-structure plan.  Nothing here
derives IL, references or functions from bytes, and nothing applies the plan or
mutates a view (that is live-Binary-Ninja only).

``vtable-hunter.parse_vtable_symbol`` is a ``none`` tool over the pure
``core.names.parse_vtable_symbol`` helper: it names the class a C++ vtable symbol
stands for.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..errors import InputError, InternalError
from .base import (
    BN_ANALYSIS,
    NONE,
    MAX_HEX_BYTES,
    SAFE_INTEGER,
    CallContext,
    address_schema,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
    parse_hex_bytes,
)

PLUGIN_ID = "vtable-hunter"
PACKAGE = "vtable_hunter"

# --------------------------------------------------------------------------- caps
#: vtable_hunter.core.model.MAX_VPTR_OFFSET: the largest vptr/base offset inside an object.
MAX_VPTR_OFFSET = 1 << 24
#: vtable_hunter.core.codemap.MAX_FUNCTIONS: the core keeps at most this many function facts.
MAX_FUNCTIONS = 4_000_000
#: vtable_hunter.core.hunt.MAX_SYMBOLS: the core examines at most this many symbols.
MAX_SYMBOLS = 4_000_000
#: A generous ceiling on the other caller-supplied fact arrays (far above what a model relays).
MAX_FACTS = 1_000_000
#: Most mapped regions (and extents) accepted in one call.
MAX_REGIONS = 1 << 16
#: Largest list this adapter returns unpaged (mirrors the envelope's own default list bound); longer
#: results are cut here and the data is marked truncated, so no returned array exceeds this.
MAX_LIST = 10_000
#: Largest JSON integer the envelope keeps exactly; a larger stat is clamped (see _stat).
MAX_JSON_INT = SAFE_INTEGER

# --------------------------------------------------------------------------- taxonomies (verified against the core)
#: vtable_hunter.core.model.STATUSES (TablePlan.status).
STATUSES = ["apply", "fill", "below-threshold", "too-short", "kept-typed", "kept-user", "kept-ours", "shared"]
#: vtable_hunter.core.model.SLOT_KINDS (Slot.kind); a table slot is only ever func/extern/pure/code.
SLOT_KINDS = ["func", "extern", "pure", "code", "null", "other"]
#: vtable_hunter.core.model.RANGE_KINDS (ScanRange.kind and the kind carried onto each table).
RANGE_KINDS = ["const", "relro", "data", "raw"]
#: vtable_hunter.core.model.STATES (ExistingType.state / TablePlan.existing).
STATES = ["none", "pointer", "empty", "struct", "user", "ours"]
#: vtable_hunter.core.model.SYMBOL_KINDS (Symbol.kind).
SYMBOL_KINDS = ["function", "import", "extern", "data"]
#: The named-type states the planner understands (vtable_hunter.core.model.TYPE_* ).
TYPE_STATES = ["absent", "empty", "struct", "other", "ours"]
#: vtable_hunter.core.model.BASE_KINDS (VptrStore.base_kind; "" when unknown).
BASE_KINDS = ["", "param", "local", "new", "global"]
#: vtable_hunter.core.model.ABIS (HuntOptions.abi / HuntResult.abi).
ABIS = ["msvc", "itanium"]
#: vtable_hunter.core.names.VTableName.scheme values.
SCHEMES = ["msvc", "itanium", "bn"]

# --------------------------------------------------------------------------- shared schema fragments

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}


def _hexf(description: str) -> Dict[str, Any]:
    return dict(HEX, description=description)


def _bounded_int(description: str, minimum: int, maximum: int = MAX_JSON_INT, default: Optional[int] = None) -> Dict[str, Any]:
    schema: Dict[str, Any] = {"type": "integer", "minimum": minimum, "maximum": maximum, "description": description}
    if default is not None:
        schema["default"] = default
    return schema


def _pair(description: str, item_description: str) -> Dict[str, Any]:
    return {
        "type": "array",
        "minItems": 2,
        "maxItems": 2,
        "items": address_schema(item_description),
        "description": description,
    }


def _addr_array(description: str, item_description: str, max_items: int = MAX_FACTS) -> Dict[str, Any]:
    return {"type": "array", "maxItems": max_items, "items": address_schema(item_description), "description": description}


def _str_array(description: str, max_items: int = MAX_LIST, max_length: int = 4096) -> Dict[str, Any]:
    return {"type": "array", "maxItems": max_items,
            "items": {"type": "string", "maxLength": max_length}, "description": description}


# --------------------------------------------------------------------------- analysis input schema

_MEMORY_ITEM = object_schema(
    {
        "vaddr": address_schema("Mapped virtual address where this region's bytes start (from a segment/section)."),
        "bytes": {"type": "string", "pattern": "^[0-9a-fA-F]*$", "maxLength": 2 * MAX_HEX_BYTES,
                  "description": "The region's bytes as hex, two digits per byte (bn_bytes_at). Read the whole "
                  "read-only/RELRO data and the executable sections so pointer values and code targets can be "
                  "classified."},
        "readable": {"type": "boolean", "description": "True when the region is readable (default true)."},
        "writable": {"type": "boolean", "description": "True when the segment is writable (default false)."},
        "executable": {"type": "boolean", "description": "True when the segment is executable (default false)."},
    },
    ["vaddr", "bytes"],
    description="One mapped region whose bytes are supplied.",
)

_EXTENT_ITEM = object_schema(
    {
        "start": address_schema("First mapped address of the extent."),
        "end": address_schema("Address just past the extent (exclusive)."),
        "readable": {"type": "boolean", "description": "True when readable (default true)."},
        "writable": {"type": "boolean", "description": "True when writable (default false)."},
        "executable": {"type": "boolean", "description": "True when executable (default false)."},
    },
    ["start", "end"],
    description="Mapped memory whose bytes are not supplied: permissions only, for the is-mapped/executable checks.",
)

_CODEMAP = object_schema(
    {
        "function_starts": _addr_array("Start address of every known function (bn_functions).",
                                       "Function start address.", MAX_FUNCTIONS),
        "function_spans": {"type": "array", "maxItems": MAX_FUNCTIONS,
                           "items": _pair("A function's [lowest, highest+1) address span.", "A span endpoint."),
                           "description": "The [lowest, highest+1) address span of each function (its address_ranges "
                           "merged), so the interior of a function is not taken for undiscovered code."},
        "exec_ranges": {"type": "array", "maxItems": MAX_FUNCTIONS,
                        "items": _pair("An executable [start, end) range.", "A range endpoint."),
                        "description": "Executable [start, end) address ranges (the code segments/sections)."},
        "externs": {"type": "array", "maxItems": MAX_FUNCTIONS,
                    "items": object_schema(
                        {"address": address_schema("Address of the import/extern (its pointer target)."),
                         "name": {"type": "string", "maxLength": 4096, "description": "The import or extern name."}},
                        ["address", "name"], description="One import or extern address and its name."),
                    "description": "Import and extern addresses with their names (a slot pointing at one is an "
                    "extern slot; a __cxa_pure_virtual/_purecall extern is a pure-virtual stub)."},
        "pure": _addr_array("Addresses of local pure-virtual (or deleted-virtual) stubs.",
                            "A pure-virtual stub address.", MAX_FUNCTIONS),
        "alignment": _bounded_int("Instruction alignment of the target (1 on x86, 2 for Thumb, 4 on most RISC); "
                                  "default 1.", 1, 64),
        "thumb": {"type": "boolean", "description": "True when odd pointer values point to Thumb code at value-1 "
                  "(ARM); default false."},
    },
    [],
    description="What Binary Ninja analysis knows about code: function starts, function spans, executable ranges, "
    "imports/externs, pure-virtual stubs, instruction alignment and whether the target is Thumb.",
)

_SCAN_RANGE_ITEM = object_schema(
    {
        "start": address_schema("First address of the data section to search."),
        "end": address_schema("Address just past the section (exclusive)."),
        "section": {"type": "string", "maxLength": 1024, "description": "Section name (informational)."},
        "kind": {"enum": RANGE_KINDS, "description": "const (read-only data), relro (read-only after relocation), "
                 "data (writable) or raw (a segment of headerless firmware); default const."},
    },
    ["start", "end"],
    description="One read-only or RELRO data section to search for runs of code pointers.",
)

_SYMBOL_ITEM = object_schema(
    {
        "address": address_schema("Address the symbol is at."),
        "name": {"type": "string", "maxLength": 4096, "description": "Demangled name (empty when none)."},
        "raw_name": {"type": "string", "maxLength": 4096, "description": "Mangled/raw name (empty when none)."},
        "kind": {"enum": SYMBOL_KINDS, "description": "function, import, extern or data; only data symbols are used, "
                 "as vtable anchors and object boundaries. Default data."},
    },
    ["address"],
    description="One symbol of the view. A ??_7.../`vftable'/_ZTV.../vtable for... data symbol names a vtable.",
)

_REF_ITEM = object_schema(
    {
        "address": address_schema("The referenced address (the start of a run, or a slot inside one)."),
        "code_sites": {"type": "array", "maxItems": MAX_FACTS,
                       "items": object_schema(
                           {"site": address_schema("Address of the referencing instruction."),
                            "function": address_schema("Start address of the function it is in.")},
                           ["site", "function"], description="One code reference: instruction site and its function."),
                       "description": "Code references to the address (get_code_refs), each as {site, function}. A "
                       "later slot that code references starts another table."},
        "data_sources": _addr_array("Data addresses that point at the address (get_data_refs).",
                                    "A data pointer's address."),
        "got_sources": _addr_array("The subset of data_sources that are GOT/import-pointer entries.",
                                   "A GOT entry address."),
    },
    ["address"],
    description="References to one address, gathered with one ranged query per run of code pointers.",
)

_VPTR_STORE_ITEM = object_schema(
    {
        "function": address_schema("Start address of the function doing the store (a constructor or destructor)."),
        "site": address_schema("Address of the storing instruction."),
        "order": _bounded_int("Index of the storing instruction in the function's IL (program order).", 0),
        "base": address_schema("Identifier of the pointer written through (0 for this/param 0; a distinct value "
                               "per object within the function)."),
        "base_param": _bounded_int("Index of the parameter the pointer derives from, or -1 when it is not a "
                                   "parameter.", -1, 65535),
        "offset": _bounded_int("Offset within the object the table is stored at: [base + offset] = &table.",
                               -MAX_VPTR_OFFSET, MAX_VPTR_OFFSET),
        "table": address_schema("Address of the table whose pointer is stored."),
        "base_kind": {"enum": BASE_KINDS, "description": "What the pointer is, when known: param (this), local (a "
                      "stack object), new (a heap allocation), global, or \"\" when unknown."},
    },
    ["function", "site", "order", "base", "base_param", "offset", "table"],
    description="A vptr store [base + offset] = &table found in a constructor or destructor's Medium Level IL.",
)

_CTOR_CALL_ITEM = object_schema(
    {
        "function": address_schema("Start address of the calling function."),
        "site": address_schema("Address of the call instruction."),
        "order": _bounded_int("Index of the call in the function's IL (program order).", 0),
        "callee": address_schema("Start address of the called function (a base constructor/destructor)."),
        "base": address_schema("Identifier of the pointer passed as the first argument (as in a vptr store's base)."),
        "offset": _bounded_int("Offset added to base for the first argument: callee is called with base + offset.",
                               -MAX_VPTR_OFFSET, MAX_VPTR_OFFSET),
        "base_param": _bounded_int("Index of the parameter base derives from, or -1.", -1, 65535),
    },
    ["function", "site", "order", "callee", "base", "offset"],
    description="A call that passes base + offset as the first argument (a base constructor/destructor call).",
)

_EXISTING_TYPE_ITEM = object_schema(
    {
        "address": address_schema("Address of the table."),
        "state": {"enum": STATES, "description": "What the view holds at the address: none, pointer (an "
                  "analysis-generated data var, replaced), empty (a referenced but empty/unresolved *::VTable, "
                  "filled), struct (a structure with members, kept), user (a user type, kept) or ours (typed by an "
                  "earlier run, kept)."},
        "type_name": _str_array("The referenced type-name components (e.g. [\"Foo\", \"VTable\"]); empty when none.",
                                max_items=128, max_length=1024),
        "members": _bounded_int("Number of members of the existing structure (0 when none).", 0),
        "recorded": _str_array("For an 'ours' state only: the class components an earlier run recorded for this "
                               "address; empty otherwise.", max_items=128, max_length=1024),
    },
    ["address", "state"],
    description="What Binary Ninja already holds at a table address (get_data_var_at / get_type_by_name).",
)

_FUNCTION_NAME_ITEM = object_schema(
    {
        "address": address_schema("A slot target's address (a function the tables point at)."),
        "name": {"type": "string", "maxLength": 4096, "description": "Its current name in Binary Ninja."},
    },
    ["address", "name"],
    description="The current name of a slot-target function, used to name members and decide renames.",
)

_TYPE_STATE_ITEM = object_schema(
    {
        "name": _str_array("The type-name components (e.g. [\"ns\", \"Foo\", \"VTable\"]).",
                           max_items=128, max_length=1024),
        "state": {"enum": TYPE_STATES, "description": "What that named type currently is: absent, empty (a structure "
                  "with no members), struct (with members), other (a non-structure type) or ours (defined by an "
                  "earlier run)."},
    },
    ["name", "state"],
    description="The state of one named type in the view (a type name the plan must not reuse or overwrite).",
)

ANALYSIS_SCHEMA = object_schema(
    {
        "memory": {"type": "array", "maxItems": MAX_REGIONS, "items": _MEMORY_ITEM,
                   "description": "The mapped regions whose bytes are supplied (bn_bytes_at over the data and code "
                   "sections). The core reads pointer values from these; a region with no bytes goes in extents."},
        "ptrsize": {"enum": [4, 8], "description": "Target pointer size in bytes, 4 or 8 (default 8)."},
        "big_endian": {"type": "boolean", "description": "True when the target is big-endian (default false)."},
        "extents": {"type": "array", "maxItems": MAX_REGIONS, "items": _EXTENT_ITEM,
                    "description": "Mapped memory whose bytes are not supplied: permissions only, so the core can "
                    "tell whether a typeinfo/locator pointer or a slot target is mapped and executable. Optional."},
        "codemap": _CODEMAP,
        "scan_ranges": {"type": "array", "maxItems": MAX_FACTS, "items": _SCAN_RANGE_ITEM,
                        "description": "The data sections to search (read-only and RELRO; writable only if you want "
                        "it). Ignored when explicit_start is given."},
        "symbols": {"type": "array", "maxItems": MAX_SYMBOLS, "items": _SYMBOL_ITEM,
                    "description": "The view's symbols (get_symbols); data symbols that name a vtable anchor class "
                    "names and table boundaries. May be empty."},
        "refs": {"type": "array", "maxItems": MAX_FACTS, "items": _REF_ITEM,
                 "description": "References to run and slot addresses (get_code_refs/get_data_refs), one entry per "
                 "referenced address; they split runs into tables and feed scoring. May be empty."},
        "vptr_stores": {"type": "array", "maxItems": MAX_FACTS, "items": _VPTR_STORE_ITEM,
                        "description": "Optional: vptr stores from constructor/destructor Medium Level IL (get_il). "
                        "They confirm tables, orient base classes and are the strongest evidence."},
        "ctor_calls": {"type": "array", "maxItems": MAX_FACTS, "items": _CTOR_CALL_ITEM,
                       "description": "Optional: base constructor/destructor calls from IL (get_il), used to recover "
                       "the class hierarchy."},
        "existing_types": {"type": "array", "maxItems": MAX_FACTS, "items": _EXISTING_TYPE_ITEM,
                           "description": "Optional: what the view already holds at each table address, so a typed "
                           "or user table is kept and an empty *::VTable is filled."},
        "function_names": {"type": "array", "maxItems": MAX_FACTS, "items": _FUNCTION_NAME_ITEM,
                           "description": "Optional: the current name of each slot-target function, to name members "
                           "and decide which default-named functions to rename."},
        "type_states": {"type": "array", "maxItems": MAX_FACTS, "items": _TYPE_STATE_ITEM,
                        "description": "Optional: the state of named types in the view (get_type_by_name), so the "
                        "plan never reuses a taken type name or overwrites one; any name not listed is treated as "
                        "absent."},
    },
    ["memory", "codemap", "scan_ranges", "symbols", "refs"],
    description="C++ vtable search facts gathered from Binary Ninja for one binary.",
)

# --------------------------------------------------------------------------- output schema

_SLOT = object_schema(
    {
        "address": _hexf("Address of the slot."),
        "value": _hexf("The pointer-sized value stored in the slot (hex)."),
        "kind": {"enum": SLOT_KINDS, "description": "func (known function), extern (import/extern), pure (a "
                 "pure-virtual stub) or code (undiscovered code). null and other never occur in a table slot."},
        "target": _hexf("The code address the slot reaches (value, or value-1 for an ARM Thumb pointer)."),
    },
    ["address", "value", "kind", "target"],
    description="One slot of a candidate table.",
)

_BASE = object_schema(
    {
        "base": _str_array("Class-name components of the base.", max_items=128, max_length=1024),
        "offset": _bounded_int("Offset of the base subobject within the derived object.", 0, MAX_VPTR_OFFSET),
        "evidence": {"type": "string", "maxLength": 4096, "description": "How the base relation was found (e.g. "
                     "'constructor/destructor call, 2 functions')."},
    },
    ["base", "offset", "evidence"],
    description="A base class the derived table derives from.",
)

_TABLE_PLAN = object_schema(
    {
        "address": _hexf("Start address of the candidate table."),
        "end": _hexf("Address just past the table (exclusive)."),
        "status": {"enum": STATUSES, "description": "apply (type it), fill (fill an empty *::VTable), "
                   "below-threshold (below min_confidence), too-short (fewer than min_slots and unconfirmed), "
                   "kept-typed (a structure is already there), kept-user (a user type), kept-ours (typed by an "
                   "earlier run) or shared (shares a type another table fills)."},
        "confidence": _bounded_int("Confidence that it is a virtual table, 0 to 100.", 0, 100),
        "evidence": _str_array("Human-readable evidence lines with their score weights."),
        "class_name": _str_array("Class-name components (e.g. [\"ns\", \"Foo\"]; an auto class_<addr> when "
                                 "unnamed).", max_items=128, max_length=1024),
        "type_name": _str_array("The Class::VTable type-name components the table would get; empty when it is kept.",
                                max_items=128, max_length=1024),
        "this_class": _str_array("The class whose vtable this is (the base class for a secondary table).",
                                 max_items=128, max_length=1024),
        "member_names": _str_array("One function-pointer member name per slot (only for apply/fill tables; empty "
                                   "otherwise)."),
        "primary": _hexf("Address of the primary table of the object this table belongs to (itself when primary)."),
        "vptr_offset": _bounded_int("Offset of this table's vptr within the object (0 for a primary table).",
                                    0, MAX_VPTR_OFFSET),
        "bases": {"type": "array", "maxItems": MAX_LIST, "items": _BASE,
                  "description": "The base classes recovered for this table."},
        "comment": _str_array("The [vtable-hunter] comment lines for the table (only for apply/fill tables)."),
        "section": {"type": "string", "maxLength": 1024, "description": "Section the table is in."},
        "kind": {"enum": RANGE_KINDS, "description": "The range kind the table sits in (const, relro, data or raw)."},
        "anchor": {"type": "string", "maxLength": 4096, "description": "The vtable symbol that named it (empty when "
                   "none)."},
        "existing": {"enum": STATES, "description": "What the view already held at the address."},
        "slots": {"type": "array", "maxItems": MAX_LIST, "items": _SLOT, "description": "The table's slots."},
    },
    ["address", "end", "status", "confidence", "evidence", "class_name", "type_name", "this_class", "member_names",
     "primary", "vptr_offset", "bases", "comment", "section", "kind", "anchor", "existing", "slots"],
    description="What Find and Apply would do with one candidate table, and why.",
)

_TABLES_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {
        "items": {"type": "array", "items": _TABLE_PLAN},
        "total": {"type": "integer", "minimum": 0},
        "offset": {"type": "integer", "minimum": 0},
        "limit": {"type": "integer", "minimum": 1},
        "returned": {"type": "integer", "minimum": 0},
        "truncated": {"type": "boolean"},
        "next_offset": {"type": ["integer", "null"], "minimum": 0},
    },
    "description": "A page of candidate tables (every candidate, not only the ones that would be typed).",
}

_CLASS = object_schema(
    {
        "name": _str_array("Class-name components.", max_items=128, max_length=1024),
        "primary": _hexf("Address of the class's primary table."),
        "vptrs": {"type": "array", "maxItems": MAX_LIST,
                  "items": object_schema(
                      {"offset": _bounded_int("Offset of the vptr within the object.", 0, MAX_VPTR_OFFSET),
                       "table": _hexf("Address of the table at that vptr."),
                       "type_name": _str_array("The vptr member's Class::VTable type-name components (empty when "
                                               "unknown).", max_items=128, max_length=1024)},
                      ["offset", "table", "type_name"], description="One typed vptr of the class structure."),
                  "description": "The typed vptrs of the class structure, one per vptr offset."},
        "size": _bounded_int("Size of the class structure in bytes (the last vptr offset plus one pointer).", 0),
        "define": {"type": "boolean", "description": "True when the plan would define the class structure (false "
                   "when a type of that name already exists and is kept)."},
    },
    ["name", "primary", "vptrs", "size", "define"],
    description="A class structure with its typed vptrs.",
)

_EDGE = object_schema(
    {
        "derived": _hexf("Address of the derived class's table."),
        "base": _hexf("Address of the base class's table."),
        "offset": _bounded_int("Offset of the base subobject within the derived object.", 0, MAX_VPTR_OFFSET),
        "evidence": {"type": "string", "maxLength": 4096, "description": "How the relation was recovered: a "
                     "constructor/destructor call, a pure-virtual slot, or shared slots with a longer table."},
        "strength": _bounded_int("Relative strength of the evidence (higher is stronger).", 0),
        "support": _bounded_int("Number of functions that support the relation.", 0),
    },
    ["derived", "base", "offset", "evidence", "strength", "support"],
    description="One inferred base/derived relation between two tables' classes.",
)

_FUNCTION_NAME_OUT = object_schema(
    {
        "address": _hexf("Address of the function to name."),
        "name": {"type": "string", "maxLength": 4096, "description": "The name the plan would set (Class::vfunc_N)."},
        "table": _hexf("Address of the table that owns the name (the base-most that holds the slot)."),
        "index": _bounded_int("Slot index within that table.", 0),
    },
    ["address", "name", "table", "index"],
    description="A default-named virtual function the plan would name after the class that owns it.",
)

DATA_SCHEMA = {
    "type": "object",
    "required": ["tables", "classes", "edges", "function_names", "functions_to_create", "thumb_targets", "stats",
                 "notes", "ptrsize", "abi"],
    "properties": {
        "tables": _TABLES_PAGE,
        "classes": {"type": "array", "maxItems": MAX_LIST, "items": _CLASS,
                    "description": "The class structures the plan would define or extend."},
        "edges": {"type": "array", "maxItems": MAX_LIST, "items": _EDGE,
                  "description": "The recovered class hierarchy (base/derived relations)."},
        "function_names": {"type": "array", "maxItems": MAX_LIST, "items": _FUNCTION_NAME_OUT,
                           "description": "Default-named virtual functions the plan would rename."},
        "functions_to_create": {"type": "array", "maxItems": MAX_LIST, "items": HEX,
                                "description": "Addresses of undiscovered-code slot targets the plan would turn into "
                                "functions."},
        "thumb_targets": {"type": "array", "maxItems": MAX_LIST, "items": HEX,
                          "description": "The subset of functions_to_create reached through an ARM Thumb pointer "
                          "(odd value); the function there is Thumb code."},
        "stats": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0},
                  "description": "Counts of the search: ranges, scanned_bytes, runs, functions, stores, calls, "
                  "anchors, tables, classes, edges, empty_vtable_before/after, functions_to_create/to_name and one "
                  "status_<name> per table status."},
        "notes": _str_array("Notes about caps, clipped runs and anything the search could not do."),
        "ptrsize": {"enum": [4, 8], "description": "Pointer size the search used, 4 or 8."},
        "abi": {"enum": ABIS, "description": "The C++ ABI used: msvc or itanium."},
    },
}

# --------------------------------------------------------------------------- helpers


def _hex(value: int) -> str:
    """The output form of an address or pointer value (lower-case ``0x`` hex; accepts the whole 64-bit range)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise InternalError(f"not an address: {value!r}")
    return f"0x{value:x}"


def _stat(value: Any) -> int:
    """A statistics count as a JSON-safe non-negative integer (a hostile range span is clamped to the JSON max)."""
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(0, min(value, MAX_JSON_INT))


def _components(value: Any) -> Tuple[str, ...]:
    return tuple(str(part) for part in value) if isinstance(value, (list, tuple)) else ()


class _Core:
    """The core modules a call uses, imported lazily through the contract."""

    def __init__(self, ctx: CallContext) -> None:
        self.hunt = ctx.import_core(PLUGIN_ID, PACKAGE, "hunt")
        self.memory = ctx.import_core(PLUGIN_ID, PACKAGE, "memory")
        self.codemap = ctx.import_core(PLUGIN_ID, PACKAGE, "codemap")
        self.model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")
        self.errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")


def _addr(value: Any, name: str) -> int:
    return parse_address(value, name)


def _build_image(analysis: Dict[str, Any], core: _Core):
    ptrsize = analysis.get("ptrsize", 8)
    big_endian = bool(analysis.get("big_endian", False))
    regions = []
    for index, item in enumerate(analysis["memory"]):
        regions.append(core.memory.Region(
            _addr(item["vaddr"], f"analysis.memory[{index}].vaddr"),
            parse_hex_bytes(item["bytes"], f"analysis.memory[{index}].bytes"),
            "", bool(item.get("readable", True)), bool(item.get("writable", False)),
            bool(item.get("executable", False))))
    extents = []
    for index, item in enumerate(analysis.get("extents", []) or []):
        extents.append(core.memory.Extent(
            _addr(item["start"], f"analysis.extents[{index}].start"),
            _addr(item["end"], f"analysis.extents[{index}].end"),
            bool(item.get("readable", True)), bool(item.get("writable", False)),
            bool(item.get("executable", False))))
    return core.memory.MemoryImage(regions, ptrsize=ptrsize, big_endian=big_endian, extents=extents)


def _build_codemap(analysis: Dict[str, Any], core: _Core):
    cm = analysis.get("codemap") or {}
    starts = [_addr(a, "analysis.codemap.function_starts") for a in cm.get("function_starts", [])]
    spans = [(_addr(lo, "analysis.codemap.function_spans"), _addr(hi, "analysis.codemap.function_spans"))
             for lo, hi in cm.get("function_spans", [])]
    exec_ranges = [(_addr(lo, "analysis.codemap.exec_ranges"), _addr(hi, "analysis.codemap.exec_ranges"))
                   for lo, hi in cm.get("exec_ranges", [])]
    externs = {_addr(item["address"], "analysis.codemap.externs"): str(item["name"])
               for item in cm.get("externs", [])}
    pure = [_addr(a, "analysis.codemap.pure") for a in cm.get("pure", [])]
    return core.codemap.CodeMap(starts, spans, exec_ranges, externs, pure=pure,
                                alignment=cm.get("alignment", 1), thumb=bool(cm.get("thumb", False)))


def _build_ranges(analysis: Dict[str, Any], core: _Core):
    ranges = []
    for index, item in enumerate(analysis["scan_ranges"]):
        start = _addr(item["start"], f"analysis.scan_ranges[{index}].start")
        end = _addr(item["end"], f"analysis.scan_ranges[{index}].end")
        if end < start:
            raise InputError(f"analysis.scan_ranges[{index}] ends ({_hex(end)}) before it starts ({_hex(start)})")
        ranges.append(core.model.ScanRange(start, end, str(item.get("section", "")), item.get("kind", "const")))
    return ranges


def _build_symbols(analysis: Dict[str, Any], core: _Core):
    out = []
    for index, item in enumerate(analysis["symbols"]):
        out.append(core.model.Symbol(_addr(item["address"], f"analysis.symbols[{index}].address"),
                                     str(item.get("name", "")), str(item.get("raw_name", "")),
                                     item.get("kind", "data")))
    return out


def _build_refs(analysis: Dict[str, Any], core: _Core):
    refs: Dict[int, Any] = {}
    for index, item in enumerate(analysis["refs"]):
        address = _addr(item["address"], f"analysis.refs[{index}].address")
        code_sites = tuple(sorted((_addr(s["site"], "analysis.refs.code_sites.site"),
                                   _addr(s["function"], "analysis.refs.code_sites.function"))
                                  for s in item.get("code_sites", [])))
        data_sources = tuple(sorted(_addr(a, "analysis.refs.data_sources") for a in item.get("data_sources", [])))
        got_sources = tuple(sorted(_addr(a, "analysis.refs.got_sources") for a in item.get("got_sources", [])))
        refs[address] = core.model.RefInfo(code_sites, data_sources, got_sources)
    return refs


def _build_stores(analysis: Dict[str, Any], core: _Core):
    out = []
    for item in analysis.get("vptr_stores", []) or []:
        out.append(core.model.VptrStore(
            _addr(item["function"], "analysis.vptr_stores.function"), _addr(item["site"], "analysis.vptr_stores.site"),
            item["order"], _addr(item["base"], "analysis.vptr_stores.base"), item["base_param"], item["offset"],
            _addr(item["table"], "analysis.vptr_stores.table"), item.get("base_kind", "")))
    return out


def _build_calls(analysis: Dict[str, Any], core: _Core):
    out = []
    for item in analysis.get("ctor_calls", []) or []:
        out.append(core.model.CtorCall(
            _addr(item["function"], "analysis.ctor_calls.function"), _addr(item["site"], "analysis.ctor_calls.site"),
            item["order"], _addr(item["callee"], "analysis.ctor_calls.callee"),
            _addr(item["base"], "analysis.ctor_calls.base"), item["offset"], item.get("base_param", -1)))
    return out


def _build_existing(analysis: Dict[str, Any], core: _Core):
    out: Dict[int, Any] = {}
    for item in analysis.get("existing_types", []) or []:
        address = _addr(item["address"], "analysis.existing_types.address")
        out[address] = core.model.ExistingType(address, item["state"], _components(item.get("type_name")),
                                                int(item.get("members", 0)), _components(item.get("recorded")))
    return out


def _build_function_names(analysis: Dict[str, Any]) -> Dict[int, str]:
    out: Dict[int, str] = {}
    for item in analysis.get("function_names", []) or []:
        out[_addr(item["address"], "analysis.function_names.address")] = str(item["name"])
    return out


def _build_type_state(analysis: Dict[str, Any], core: _Core):
    entries = analysis.get("type_states", []) or []
    if not entries:
        return None
    states = {tuple(_components(item["name"])): item["state"] for item in entries}
    absent = core.model.TYPE_ABSENT

    def type_state(name: Tuple[str, ...]) -> str:
        return states.get(tuple(name), absent)

    return type_state


def _capped(ctx: CallContext, items: Any, what: str) -> List[Any]:
    data = list(items)
    if len(data) > MAX_LIST:
        ctx.mark_truncated(f"the {what} list was cut to its first {MAX_LIST} entries")
        return data[:MAX_LIST]
    return data


# --------------------------------------------------------------------------- output mapping


def _slot_out(slot: Any) -> Dict[str, Any]:
    return {"address": _hex(slot.address), "value": _hex(slot.value), "kind": slot.kind, "target": _hex(slot.target)}


def _table_out(plan: Any) -> Dict[str, Any]:
    return {
        "address": _hex(plan.address),
        "end": _hex(plan.end),
        "status": plan.status,
        "confidence": plan.confidence,
        "evidence": [str(item) for item in plan.evidence],
        "class_name": list(plan.class_name),
        "type_name": list(plan.type_name),
        "this_class": list(plan.this_class),
        "member_names": list(plan.member_names),
        "primary": _hex(plan.primary),
        "vptr_offset": plan.vptr_offset,
        "bases": [{"base": list(base), "offset": offset, "evidence": str(evidence)}
                  for base, offset, evidence in plan.bases],
        "comment": [str(line) for line in plan.comment],
        "section": str(plan.section),
        "kind": plan.kind,
        "anchor": str(plan.anchor),
        "existing": plan.existing,
        "slots": [_slot_out(slot) for slot in plan.slots],
    }


def _class_out(klass: Any) -> Dict[str, Any]:
    return {
        "name": list(klass.name),
        "primary": _hex(klass.primary),
        "vptrs": [{"offset": offset, "table": _hex(table), "type_name": list(type_name)}
                  for offset, table, type_name in klass.vptrs],
        "size": _stat(klass.size),
        "define": bool(klass.define),
    }


def _edge_out(edge: Any) -> Dict[str, Any]:
    return {"derived": _hex(edge.derived), "base": _hex(edge.base), "offset": edge.offset,
            "evidence": str(edge.evidence), "strength": edge.strength, "support": edge.support}


def _fname_out(fname: Any) -> Dict[str, Any]:
    return {"address": _hex(fname.address), "name": str(fname.name), "table": _hex(fname.table), "index": fname.index}


# --------------------------------------------------------------------------- implementations


def _find_tables(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    analysis = args["analysis"]
    explicit = args.get("explicit_start")
    try:
        image = _build_image(analysis, core)
        codemap = _build_codemap(analysis, core)
        ranges = _build_ranges(analysis, core)
        symbols = _build_symbols(analysis, core)
        refs = _build_refs(analysis, core)
        stores = _build_stores(analysis, core)
        calls = _build_calls(analysis, core)
        existing = _build_existing(analysis, core)
        function_names = _build_function_names(analysis)
        type_state = _build_type_state(analysis, core)
        options = core.model.HuntOptions(
            abi=args["abi"], min_confidence=args["min_confidence"], min_slots=args["min_slots"],
            max_tables=args["max_tables"],
            explicit_start=_addr(explicit, "explicit_start") if explicit is not None else None)
    except (ValueError, TypeError, core.errors.ParseError) as exc:
        raise InputError(f"the supplied analysis is inconsistent: {exc}") from None

    try:
        result = core.hunt.hunt(image, codemap, ranges, symbols, options, refs=refs, stores=stores, calls=calls,
                                existing=existing, function_names=function_names, type_state=type_state,
                                should_cancel=ctx.should_stop)
    except core.errors.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except core.errors.ParseError as exc:  # only explicit_start can reach here (no table at the address)
        raise InputError(f"no virtual table could be read at the given address: {exc}") from None

    if not result.stats.get("functions", 0):
        ctx.warn("the supplied codemap has no functions, so no pointer value can be recognized as code and no "
                 "table can be found; supply function_starts and exec_ranges from Binary Ninja")
    page = ctx.page(result.tables, args["offset"], args["limit"])
    page["items"] = [_table_out(plan) for plan in page["items"]]
    return {
        "tables": page,
        "classes": [_class_out(klass) for klass in _capped(ctx, result.classes, "classes")],
        "edges": [_edge_out(edge) for edge in _capped(ctx, result.edges, "hierarchy edges")],
        "function_names": [_fname_out(fname) for fname in _capped(ctx, result.function_names, "function names")],
        "functions_to_create": [_hex(addr) for addr in _capped(ctx, result.functions_to_create,
                                                               "functions to create")],
        "thumb_targets": [_hex(addr) for addr in _capped(ctx, result.thumb_targets, "Thumb targets")],
        "stats": {str(key): _stat(value) for key, value in result.stats.items()},
        "notes": [str(note) for note in _capped(ctx, result.notes, "notes")],
        "ptrsize": result.ptrsize,
        "abi": result.abi,
    }


def _parse_vtable_symbol(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    names = ctx.import_core(PLUGIN_ID, PACKAGE, "names")
    parsed = names.parse_vtable_symbol(args["name"])
    out: Optional[Dict[str, Any]] = None
    if parsed is not None:
        out = {
            "components": list(parsed.components),
            "scheme": parsed.scheme,
            "for_base": list(parsed.for_base),
            "delta_pointers": parsed.delta_pointers,
        }
    return {"name": args["name"], "parsed": out}


PARSED_SCHEMA = {
    "type": ["object", "null"],
    "required": ["components", "scheme", "for_base", "delta_pointers"],
    "properties": {
        "components": _str_array("The class-name components the symbol names (e.g. [\"ns\", \"Foo\"]).",
                                 max_items=128, max_length=1024),
        "scheme": {"enum": SCHEMES, "description": "msvc (a ??_7.../`vftable' name), itanium (a _ZTV.../vtable for "
                   "name) or bn (a Binary Ninja _vtable_for_ name)."},
        "for_base": _str_array("The base class the table is 'for' in a {for Base} secondary table (empty "
                               "otherwise).", max_items=128, max_length=1024),
        "delta_pointers": {"enum": [0, 2], "description": "Distance from the symbol to the table's first slot in "
                           "pointers: 2 for an Itanium _ZTV/'vtable for' group (offset-to-top and typeinfo come "
                           "first), 0 for MSVC and Binary Ninja symbols that name the first slot."},
    },
    "description": "The parsed vtable symbol, or null when the name is not a vtable symbol.",
}

DATA_SCHEMA_PARSE = {
    "type": "object",
    "required": ["name", "parsed"],
    "properties": {
        "name": {"type": "string", "description": "The symbol name that was parsed (echoed back)."},
        "parsed": PARSED_SCHEMA,
    },
}


TOOLS = [
    define_tool(
        name="vtable-hunter.find_tables",
        title="Find and plan C++ virtual tables from Binary Ninja facts",
        description=(
            "Find, score, relate and plan C++ virtual tables with no RTTI, from facts gathered in Binary Ninja. "
            "Supply the mapped bytes of the data and code sections, the function/exec map, the symbols, the "
            "references to each run of code pointers and, for the strongest result, the vptr stores and base-class "
            "calls from constructor/destructor IL. The core finds runs of code pointers in the scan ranges, splits "
            "them into candidate tables at references and vtable symbols, scores each 0 to 100, infers the class "
            "hierarchy and plans a Class::VTable structure per table and a class structure per object. Returns a "
            "page of every candidate table (with its status, confidence, class, slots, member names and bases), the "
            "class structures, the hierarchy edges, the functions to name or create, and search statistics. Nothing "
            "is applied to the view. Set explicit_start to decode only the table at one address (scan_ranges is then "
            "ignored). Results are only as complete as the supplied facts."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "list_segments", "list_sections", "get_symbols", "bn_xrefs", "bn_refs_from",
                    "get_il", "bn_bytes_at", "list_local_types", "get_type_info"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "abi": {"enum": ABIS, "default": "itanium",
                        "description": "The C++ ABI to assume: itanium (GCC/Clang, default) or msvc."},
                "min_confidence": _bounded_int("Least confidence (0 to 100) a table needs to be marked apply/fill; "
                                               "default 60.", 0, 100, 60),
                "min_slots": _bounded_int("Least slots a table needs unless a store or symbol confirms it; "
                                          "default 2.", 1, 65535, 2),
                "max_tables": _bounded_int("Most candidate tables to find; default 100000.", 1, 1_000_000, 100_000),
                "explicit_start": address_schema("Decode only the table that starts at this address (Type VTable "
                                                 "Here); scan_ranges is ignored. Omit to search every scan range."),
                "offset": offset_schema("Index of the first candidate table to return."),
                "limit": limit_schema(50, 2000, "Most candidate tables to return (default 50)."),
            },
            ["analysis"],
        ),
        impl=_find_tables,
        data_schema=DATA_SCHEMA,
    ),
    define_tool(
        name="vtable-hunter.parse_vtable_symbol",
        title="Parse a C++ virtual table symbol name",
        description=(
            "Parse a C++ virtual table symbol into the class it names. Understands MSVC ??_7...6B@ and the "
            "demangled [const ]X::`vftable'[{for `Y'}], Itanium _ZTV..., 'vtable for X', and Binary Ninja's "
            "_vtable_for_X[{for `Y'}] forms. Returns the class-name components, the scheme (msvc, itanium or bn), "
            "the base the table is 'for' (for a secondary table), and how many pointers the symbol sits in front of "
            "the first slot. parsed is null when the name is not a vtable symbol (construction tables and VTTs are "
            "not)."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "name": {"type": "string", "minLength": 1, "maxLength": 8192,
                         "description": "The symbol name to parse (e.g. ??_7Foo@@6B@, _ZTV3Foo, 'vtable for Foo')."},
            },
            ["name"],
        ),
        impl=_parse_vtable_symbol,
        data_schema=DATA_SCHEMA_PARSE,
    ),
]
