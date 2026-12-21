"""Adapter for the com-guid-resolver plugin (COM GUID Resolver).

Six tools over the plugin's pure-stdlib core (``com_guid.core``):

* ``find_guids`` (raw_bytes) -- the plugin's database scan: every known GUID and ``PROPERTYKEY`` in the
  file's bytes (``GUIDDatabase.find_known`` over overlapping chunks, then ``plan_guid_annotations``, exactly as
  ``bn_adapter.find_known_guids`` and ``bn_adapter.run`` do over the view's segments).  For PE files the file
  offsets are also mapped to virtual addresses through the section table.
* ``resolve_guids``, ``find_names``, ``list_methods`` (none) -- lookups in the bundled GUID database and the
  bundled interface vtable catalog.
* ``find_string_guids`` (bn_analysis) -- GUIDs written as text in the strings Binary Ninja lists
  (``guids_in_text`` as in ``bn_adapter.find_string_guids``).
* ``resolve_calls`` (bn_analysis) -- the plugin's COM call resolution (``resolve_call``): the caller supplies the
  call sites it read from Binary Ninja (the plugin derives them from MLIL); the GUID bytes the arguments point
  to come from caller-supplied memory or from the PE file itself.
"""

from __future__ import annotations

import bisect
import json
import struct
import threading
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from ..errors import AnalysisError, InputError, PluginUnavailableError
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
    hex_bytes_schema,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
    parse_hex_bytes,
)

PLUGIN_ID = "com-guid-resolver"
PACKAGE = "com_guid"

# Limits taken from the plugin (bn_adapter / core) so that the tools behave like a run inside Binary Ninja.
MAX_MATCHES = 200_000  # com_guid.bn_adapter.MAX_MATCHES: a run stops after this many database matches
MAX_STRING_GUIDS = 5_000  # com_guid.bn_adapter.MAX_STRING_GUIDS
MAX_GUIDS_PER_TEXT = 32  # com_guid.core.textguid.MAX_GUIDS_PER_TEXT
MAX_ARGS = 64  # com_guid.core.comcalls.MAX_ARGS
MAX_MULTI_QI = 16  # com_guid.core.comcalls.MAX_MULTI_QI
MAX_SEARCH_RESULTS = 1_000  # com_guid.core.database.MAX_SEARCH_RESULTS: GUIDDatabase.search never returns more
MAX_ALIGNMENT = 4096  # com_guid.core.guid.MAX_ALIGNMENT
PROPERTY_KEY_SIZE = 20  # com_guid.core.database.PROPERTY_KEY_SIZE: a match covers at most this many bytes
GUID_SIZE = 16
READ_TEXT_CHARS = 512  # com_guid.bn_adapter.read_text reads at most this many characters

# Adapter limits: what a model can relay in one call, and how much of each list a response carries.
SCAN_CHUNK = 1 << 20  # bytes per find_known call; the deadline is checked between chunks
MAX_PE_SECTIONS = 2048
MAX_CALL_SITES = 2_000
MAX_MEMORY_BLOCKS = 4_096
MAX_MEMORY_BLOCK_BYTES = 4_096
MAX_SUPPLIED_STRINGS = 20_000
MAX_STRING_CHARS = 4_096
MAX_QUERIES = 1_000
MAX_NAMES = 16  # names listed per GUID (a GUID rarely has more than three)
MAX_PROPERTY_KEYS = 100
MAX_ANNOTATIONS = 2_000
MAX_UNRESOLVED = 200
MAX_SHOWN_TEXT = 200
MAX_CHAIN = 65  # com_guid.core.vtable.MAX_BASE_DEPTH + 1

#: Shares of the server's response limit (BN_ORCH_MAX_RESPONSE_BYTES) that one page of items, the planned
#: annotations and the unresolved call sites of resolve_calls and the answers of resolve_guids may take as JSON.
#: Inputs the schemas allow (500 calls with 16 MULTI_QI elements and long texts each, 200 unresolved call sites
#: with long API names, 2000 GUID queries of a format ID with dozens of property keys) would otherwise exceed the
#: limit and fail the whole call with limit_exceeded; a list that does not fit is shortened (marked truncated,
#: with next_offset for pages) instead.  Caller-supplied texts in one item are clipped to MAX_SHOWN_TEXT
#: characters, so that even a single item stays below the smallest response limit.
PAGE_BUDGET_SHARE = 0.5
ANNOTATIONS_BUDGET_SHARE = 0.2
UNRESOLVED_BUDGET_SHARE = 0.1
ANSWERS_BUDGET_SHARE = 0.8

#: Serializes the calls that touch the core's lazily filled module-level state (the bundled database cache, the
#: API table and the interface catalog, which build their tables on first use without a lock of their own).
_CORE_LOCK = threading.Lock()

_ARG_KINDS = ("const", "address_of", "field", "param", "other")
_ROLE_KINDS = ("iid", "clsid", "libid", "sid", "guid", "pkey")

# ---------------------------------------------------------------------------
# data schemas
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
#: Container formats the secure loader reports (bn_orchestrator.loader.FORMATS); binary.format is always one.
FORMAT_VALUES = ["pe", "mz", "elf", "macho", "macho_fat", "raw", "empty"]
GUID_TEXT = {"type": "string", "pattern": "^\\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\\}$"}
GUID_OR_NULL = {"type": ["string", "null"], "pattern": GUID_TEXT["pattern"]}
STR_OR_NULL = {"type": ["string", "null"]}
INT_OR_NULL = {"type": ["integer", "null"]}
KIND = {"enum": list(_ROLE_KINDS)}
NAME = {
    "type": "object",
    "required": ["symbol", "kind"],
    "properties": {"symbol": {"type": "string"}, "kind": KIND},
}
NAMES = {"type": "array", "maxItems": MAX_NAMES, "items": NAME}
PROPERTY_KEY = {
    "type": ["object", "null"],
    "required": ["pid", "name"],
    "properties": {"pid": {"type": "integer", "minimum": 0}, "name": {"type": "string"}},
}
DATABASE = {
    "type": "object",
    "required": ["source", "guids", "names", "property_keys", "progids"],
    "properties": {
        "source": {"type": "string"},
        "guids": {"type": "integer", "minimum": 0},
        "names": {"type": "integer", "minimum": 0},
        "property_keys": {"type": "integer", "minimum": 0},
        "progids": {"type": "integer", "minimum": 0},
    },
}


def _page_schema(item: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {
            "items": {"type": "array", "items": dict(item)},
            "total": {"type": "integer", "minimum": 0},
            "next_offset": INT_OR_NULL,
        },
    }


MATCH = {
    "type": "object",
    "required": ["file_offset", "virtual_address", "section", "guid", "symbol", "kind", "type_name", "size",
                 "names", "property_key"],
    "properties": {
        "file_offset": {"type": "integer", "minimum": 0},
        "virtual_address": HEX_OR_NULL,
        "section": STR_OR_NULL,
        "guid": GUID_TEXT,
        "symbol": {"type": "string"},
        "kind": KIND,
        "type_name": {"enum": ["IID", "CLSID", "GUID", "PROPERTYKEY"]},
        "size": {"enum": [GUID_SIZE, PROPERTY_KEY_SIZE]},
        "names": NAMES,
        "property_key": PROPERTY_KEY,
    },
}

FIND_GUIDS_DATA = {
    "type": "object",
    "required": ["file", "pe", "alignment", "database", "counts", "matches"],
    "properties": {
        "file": {
            "type": "object",
            "required": ["name", "size", "format"],
            "properties": {"name": {"type": "string"}, "size": {"type": "integer", "minimum": 0},
                           "format": {"enum": FORMAT_VALUES,
                                      "description": "Container format the loader detected from the file header."}},
        },
        "pe": {
            "type": ["object", "null"],
            "required": ["image_base", "sections"],
            "properties": {"image_base": HEX, "sections": {"type": "integer", "minimum": 0}},
        },
        "alignment": {"type": "integer", "minimum": 1, "maximum": MAX_ALIGNMENT},
        "database": DATABASE,
        "counts": {
            "type": "object",
            "required": ["total", "by_kind"],
            "properties": {
                "total": {"type": "integer", "minimum": 0},
                "by_kind": {
                    "type": "object",
                    "required": ["iid", "clsid", "libid", "guid", "pkey"],
                    "additionalProperties": {"type": "integer", "minimum": 0},
                },
            },
        },
        "matches": _page_schema(MATCH),
    },
}

GUID_ENTRY = {
    "type": "object",
    "required": ["query", "valid", "error", "guid", "known", "names", "interface", "property_keys"],
    "properties": {
        "query": {"type": "string"},
        "valid": {"type": "boolean"},
        "error": STR_OR_NULL,
        "guid": GUID_OR_NULL,
        "known": {"type": "boolean"},
        "names": NAMES,
        "interface": {
            "type": ["object", "null"],
            "required": ["name", "base", "methods"],
            "properties": {"name": {"type": "string"}, "base": STR_OR_NULL, "methods": {"type": "integer"}},
        },
        "property_keys": {"type": "array", "maxItems": MAX_PROPERTY_KEYS, "items": {
            "type": "object",
            "required": ["pid", "name"],
            "properties": {"pid": {"type": "integer", "minimum": 0,
                                   "description": "Property identifier of this key within its format ID."},
                           "name": {"type": "string", "description": "The PKEY_ name of the property key."}},
        }},
    },
}
PROGID_ENTRY = {
    "type": "object",
    "required": ["progid", "clsid", "names"],
    "properties": {"progid": {"type": "string"}, "clsid": GUID_OR_NULL, "names": NAMES},
}
RESOLVE_GUIDS_DATA = {
    "type": "object",
    "required": ["guids", "progids", "database"],
    "properties": {
        "guids": {"type": "array", "maxItems": 2 * MAX_QUERIES, "items": GUID_ENTRY},
        "progids": {"type": "array", "maxItems": MAX_QUERIES, "items": PROGID_ENTRY},
        "database": DATABASE,
    },
}

HIT = {
    "type": "object",
    "required": ["guid", "symbol", "name", "kind"],
    "properties": {"guid": GUID_TEXT, "symbol": {"type": "string"}, "name": {"type": "string"}, "kind": KIND},
}
FIND_NAMES_DATA = {
    "type": "object",
    "required": ["query", "total_matches", "matches", "property_keys", "database"],
    "properties": {
        "query": {"type": "string"},
        "total_matches": {"type": "integer", "minimum": 0},
        "matches": _page_schema(HIT),
        "property_keys": {
            "type": "array",
            "maxItems": MAX_PROPERTY_KEYS,
            "items": {
                "type": "object",
                "required": ["format_id", "pid", "name"],
                "properties": {"format_id": GUID_TEXT, "pid": {"type": "integer"}, "name": {"type": "string"}},
            },
        },
        "database": DATABASE,
    },
}

ROLE_ARG = {
    "type": "object",
    "required": ["role", "position", "argument_name"],
    "properties": {"role": KIND, "position": {"type": "integer"}, "argument_name": {"type": "string"}},
}
METHOD = {
    "type": "object",
    "required": ["index", "name", "offset", "return_type", "parameters", "guid_arguments", "outputs"],
    "properties": {
        "index": {"type": "integer", "minimum": 0, "description": "Slot index of the method in the vtable."},
        "name": {"type": "string", "description": "Method name."},
        "offset": {"type": "integer", "minimum": 0, "description": "Byte offset of the slot in the vtable."},
        "return_type": {"type": "string", "description": "The method's return type as text."},
        "parameters": {"type": "array", "maxItems": MAX_ARGS, "items": {
            "type": "object",
            "required": ["position", "type", "name"],
            "properties": {"position": {"type": "integer", "minimum": 0,
                                        "description": "1-based position of the parameter."},
                           "type": {"type": "string", "description": "Parameter type as text."},
                           "name": {"type": "string", "description": "Parameter name."}},
        }},
        "guid_arguments": {"type": "array", "maxItems": MAX_ARGS, "items": ROLE_ARG},
        "outputs": {"type": "array", "maxItems": MAX_ARGS, "items": {
            "type": "object",
            "required": ["position", "argument_name", "interface", "iid_position"],
            "properties": {"position": {"type": "integer", "minimum": 0,
                                        "description": "Position of the interface out-parameter."},
                           "argument_name": {"type": "string", "description": "Name of the out-parameter."},
                           "interface": dict(STR_OR_NULL,
                                             description="Interface the out-pointer receives, or null when fixed "
                                             "only by an IID argument."),
                           "iid_position": dict(INT_OR_NULL,
                                                description="Position of the IID argument that names this "
                                                "out-pointer's interface, or null.")},
        }},
    },
}
LIST_METHODS_DATA = {
    "type": "object",
    "required": ["interface", "iid", "base", "inheritance", "pointer_size", "method_count", "methods"],
    "properties": {
        "interface": {"type": "string"},
        "iid": GUID_OR_NULL,
        "base": STR_OR_NULL,
        "inheritance": {"type": "array", "maxItems": MAX_CHAIN, "items": {"type": "string"}},
        "pointer_size": {"enum": [4, 8]},
        "method_count": {"type": "integer", "minimum": 0},
        "methods": _page_schema(METHOD),
    },
}

STRING_HIT = {
    "type": "object",
    "required": ["address", "char_offset", "guid", "known", "symbol", "names", "string"],
    "properties": {
        "address": HEX,
        "char_offset": {"type": "integer", "minimum": 0},
        "guid": GUID_TEXT,
        "known": {"type": "boolean"},
        "symbol": STR_OR_NULL,
        "names": NAMES,
        "string": {"type": "string", "maxLength": MAX_SHOWN_TEXT + 3},
    },
}
FIND_STRING_GUIDS_DATA = {
    "type": "object",
    "required": ["strings_examined", "strings_with_guids", "hits"],
    "properties": {
        "strings_examined": {"type": "integer", "minimum": 0},
        "strings_with_guids": {"type": "integer", "minimum": 0},
        "hits": _page_schema(STRING_HIT),
    },
}

GUID_ARG = {
    "type": "object",
    "required": ["role", "position", "argument_name", "address", "guid", "symbol", "known", "null_guid", "text",
                 "progid", "local", "element"],
    "properties": {
        "role": KIND,
        "position": {"type": "integer", "minimum": 0, "description": "Argument position of the GUID."},
        "argument_name": {"type": "string", "description": "Name of the argument at this position."},
        "address": HEX_OR_NULL,
        "guid": GUID_OR_NULL,
        "symbol": STR_OR_NULL,
        "known": {"type": "boolean"},
        "null_guid": {"type": "boolean"},
        "text": dict(STR_OR_NULL, description="The string the GUID was parsed from, or null."),
        "progid": dict(STR_OR_NULL, description="The ProgID whose CLSID this argument holds, or null."),
        "local": dict(STR_OR_NULL, description="Name of the local variable the GUID was built in, or null."),
        "element": INT_OR_NULL,
    },
}
CALL = {
    "type": "object",
    "required": ["address", "function", "api", "kind", "module", "guids", "interface", "outputs", "multi_qi",
                 "produced", "comment"],
    "properties": {
        "address": HEX,
        "function": STR_OR_NULL,
        "api": {"type": "string"},
        "kind": {"enum": ["call", "method"]},
        "module": STR_OR_NULL,
        "guids": {"type": "array", "maxItems": MAX_ARGS, "items": GUID_ARG},
        "interface": STR_OR_NULL,
        "outputs": {"type": "array", "maxItems": MAX_ARGS + 1, "items": {
            "type": "object",
            "required": ["position", "argument_name", "interface", "primary", "target", "suggested_variable"],
            "properties": {
                "position": dict(INT_OR_NULL,
                                 description="Argument position of the out-pointer, or null when it is the "
                                 "call's return value."),
                "argument_name": {"type": "string", "description": "Name of the out-pointer argument."},
                "interface": dict(STR_OR_NULL, description="Interface the out-pointer receives, or null."),
                "primary": {"type": "boolean",
                            "description": "Whether this out-pointer names the call's main interface."},
                "target": {
                    "type": "object",
                    "required": ["kind", "value", "var"],
                    "properties": {
                        "kind": {"type": "string",
                                 "description": "How the out-pointer is expressed in the caller's terms: const, "
                                 "address_of, field, param, result or other."},
                        "value": {"type": ["string", "integer", "null"],
                                  "description": "A 0x address string for const, null for a return value, else a "
                                  "byte offset or parameter number."},
                        "var": dict(STR_OR_NULL, description="Variable name involved, or null."),
                    },
                },
                "suggested_variable": dict(STR_OR_NULL,
                                           description="A variable name the plugin suggests for the received "
                                           "interface, or null."),
            },
        }},
        "multi_qi": {"type": "array", "maxItems": MAX_MULTI_QI, "items": GUID_ARG},
        "produced": {"anyOf": [{"type": "null"}, GUID_ARG]},
        "comment": {"type": "string"},
    },
}
RESOLVE_CALLS_DATA = {
    "type": "object",
    "required": ["calls", "annotations", "unresolved", "stats", "guid_source"],
    "properties": {
        "calls": _page_schema(CALL),
        "annotations": {
            "type": "array",
            "maxItems": MAX_ANNOTATIONS,
            "items": {
                "type": "object",
                "required": ["address", "guid", "kind", "symbol", "type_name", "known", "sources"],
                "properties": {
                    "address": HEX,
                    "guid": GUID_TEXT,
                    "kind": KIND,
                    "symbol": dict(STR_OR_NULL, description="The symbol the plugin would define, or null."),
                    "type_name": {"type": "string",
                                  "description": "The type the symbol would be defined as: typically IID, CLSID, "
                                  "GUID or PROPERTYKEY."},
                    "known": {"type": "boolean"},
                    "sources": {"type": "array", "items": {"type": "string"},
                                "description": "Canonical names of the steps that contributed this annotation."},
                },
            },
        },
        "unresolved": {
            "type": "array",
            "maxItems": MAX_UNRESOLVED,
            "items": {
                "type": "object",
                "required": ["address", "api", "reason"],
                "properties": {"address": HEX, "api": {"type": "string"}, "reason": {"type": "string"}},
            },
        },
        "stats": {
            "type": "object",
            "required": ["call_sites", "resolved", "unresolved", "guid_arguments_unread"],
            "additionalProperties": {"type": "integer", "minimum": 0},
        },
        "guid_source": {"enum": ["memory", "file", "memory_and_file", "none"]},
    },
}

# ---------------------------------------------------------------------------
# core access
# ---------------------------------------------------------------------------


def _core(ctx: CallContext) -> SimpleNamespace:
    """The core modules this adapter uses, imported lazily (a missing plugin answers plugin_unavailable)."""
    names = ("database", "guid", "naming", "textguid", "comcalls", "vtable")
    return SimpleNamespace(**{name: ctx.import_core(PLUGIN_ID, PACKAGE, name) for name in names})


def _database(core: SimpleNamespace) -> Any:
    """A private copy of the bundled database (parsed once per process); call with ``_CORE_LOCK`` held."""
    try:
        return core.database.load_bundled()
    except (OSError, ValueError) as exc:  # ValueError covers the core's ParseError: a damaged plugin install
        raise PluginUnavailableError(PLUGIN_ID, f"its bundled GUID database cannot be read: {exc}") from None


def _catalog_warnings(ctx: CallContext, core: SimpleNamespace) -> None:
    """The core keeps working with its hand-written tables when a bundled table is damaged; say so."""
    if core.comcalls.API_SPECS.error:
        ctx.warn(f"the plugin's API table could not be loaded ({core.comcalls.API_SPECS.error}); only the "
                 "hand-written API specifications are available")
    if core.vtable.KNOWN_VTABLES.error:
        ctx.warn(f"the plugin's interface catalog could not be loaded ({core.vtable.KNOWN_VTABLES.error}); only "
                 "the hand-written vtables are available")


def _database_summary(db: Any) -> Dict[str, Any]:
    return {"source": db.source, "guids": len(db), "names": db.entry_count, "property_keys": db.property_key_count,
            "progids": db.progid_count}


def _kind(role: str) -> str:
    return role.lower()


def _names(infos: Sequence[Any]) -> List[Dict[str, str]]:
    return [{"symbol": info.symbol, "kind": _kind(info.kind)} for info in list(infos)[:MAX_NAMES]]


def _clip(text: str, limit: int = MAX_SHOWN_TEXT) -> str:
    return text if len(text) <= limit else text[:limit] + "..."


def _json_size(item: Any) -> int:
    """Bytes of ``item`` in the envelope's JSON form (lone surrogates count as the 3 bytes they become)."""
    return len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "surrogatepass"))


def _budget(ctx: CallContext, share: float) -> int:
    return int(ctx.config.limits().max_response_bytes * share)


def _fitting(items: Sequence[Any], budget: int) -> int:
    """How many leading ``items`` fit in ``budget`` bytes of JSON (at least one when there are any)."""
    used = 0
    for count, item in enumerate(items):
        used += _json_size(item) + 1
        if used > budget and count:
            return count
    return len(items)


def _page(ctx: CallContext, items: Sequence[Any], offset: int, limit: int, noun: str) -> Dict[str, Any]:
    """``ctx.page``, shortened so that its items stay within a share of the server's response limit.

    A shortened page keeps its ``limit``, sets ``truncated`` and points ``next_offset`` at the first item left
    out; it always holds at least one item.
    """
    page = ctx.page(items, offset, limit)
    count = _fitting(page["items"], _budget(ctx, PAGE_BUDGET_SHARE))
    if count < page["returned"]:
        end = page["offset"] + count
        page.update(items=page["items"][:count], returned=count, truncated=True, next_offset=end)
        ctx.mark_truncated(f"the page was shortened to {count} {noun} to stay within the server's response size "
                           f"limit; call again with offset={end} for the rest")
    return page


def _where(*parts: Any) -> str:
    text = "$"
    for part in parts:
        text += f"[{part}]" if isinstance(part, int) else f".{part}"
    return text


# ---------------------------------------------------------------------------
# PE layout: file offsets <-> virtual addresses (bounds-checked; never trusts the headers)
# ---------------------------------------------------------------------------

_MAX_VA = (1 << 64) - 1
_IMAGE_SCN_CNT_CODE = 0x20
_IMAGE_SCN_MEM_EXECUTE = 0x20000000


@dataclass(frozen=True)
class _Section:
    name: str
    rva: int
    raw_offset: int
    size: int  # bytes of the file mapped at rva: min(SizeOfRawData, VirtualSize), clipped to the file
    executable: bool


@dataclass(frozen=True)
class _PeLayout:
    image_base: int
    header_size: int  # bytes of the file mapped at rva 0 (SizeOfHeaders, clipped to the file)
    sections: Tuple[_Section, ...]
    declared_sections: int

    def rebased(self, image_base: int) -> "_PeLayout":
        return _PeLayout(image_base, self.header_size, self.sections, self.declared_sections)

    def to_virtual(self, file_offset: int) -> Tuple[Optional[int], Optional[str]]:
        """``(virtual address, section name)`` of a file offset; ``(None, None)`` for unmapped bytes (overlay)."""
        for section in self.sections:
            if section.raw_offset <= file_offset < section.raw_offset + section.size:
                return self._va(section.rva + file_offset - section.raw_offset), section.name
        if file_offset < self.header_size:
            return self._va(file_offset), None
        return None, None

    def _va(self, rva: int) -> Optional[int]:
        address = self.image_base + rva
        return address if address <= _MAX_VA else None

    def read(self, data: bytes, address: int, size: int, *, partial: bool = False) -> Optional[bytes]:
        """The file bytes mapped at ``[address, address + size)``; with ``partial`` as many as are mapped there.

        Zero-filled memory (beyond the raw data of a section) has no bytes in the file: ``None``.
        """
        rva = address - self.image_base
        if rva < 0:
            return None
        ranges = [(section.rva, section.raw_offset, section.size) for section in self.sections]
        ranges.append((0, 0, self.header_size))
        for start, raw_offset, length in ranges:
            if start <= rva < start + length:
                available = start + length - rva
                if available < size and not partial:
                    continue
                offset = raw_offset + rva - start
                return data[offset:offset + min(size, available)]
        return None


def _u16(data: bytes, offset: int) -> Optional[int]:
    return struct.unpack_from("<H", data, offset)[0] if 0 <= offset and offset + 2 <= len(data) else None


def _u32(data: bytes, offset: int) -> Optional[int]:
    return struct.unpack_from("<I", data, offset)[0] if 0 <= offset and offset + 4 <= len(data) else None


def _u64(data: bytes, offset: int) -> Optional[int]:
    return struct.unpack_from("<Q", data, offset)[0] if 0 <= offset and offset + 8 <= len(data) else None


def _pe_layout(data: bytes) -> Optional[_PeLayout]:
    """The section layout of a PE image, or ``None`` when its headers cannot be read."""
    e_lfanew = _u32(data, 0x3C)
    if e_lfanew is None or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        return None
    count = _u16(data, e_lfanew + 6)
    optional_size = _u16(data, e_lfanew + 20)
    optional = e_lfanew + 24
    magic = _u16(data, optional)
    if count is None or optional_size is None or magic not in (0x10B, 0x20B):
        return None
    image_base = _u32(data, optional + 28) if magic == 0x10B else _u64(data, optional + 24)
    header_size = _u32(data, optional + 60)
    if image_base is None or header_size is None or optional_size < 64:
        return None
    table = optional + optional_size
    sections = []
    for index in range(min(count, MAX_PE_SECTIONS)):
        entry = table + 40 * index
        if entry + 40 > len(data):
            break
        name = data[entry:entry + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        virtual_size, rva, raw_size, raw_offset = struct.unpack_from("<IIII", data, entry + 8)
        characteristics = struct.unpack_from("<I", data, entry + 36)[0]
        mapped = min(raw_size, virtual_size) if virtual_size else raw_size
        mapped = max(0, min(mapped, len(data) - raw_offset))
        executable = bool(characteristics & (_IMAGE_SCN_CNT_CODE | _IMAGE_SCN_MEM_EXECUTE))
        sections.append(_Section(name, rva, raw_offset, mapped, executable))
    return _PeLayout(image_base, min(header_size, len(data)), tuple(sections), count)


def _layout_for(ctx: CallContext, args: Mapping[str, Any], *, required: bool) -> Optional[_PeLayout]:
    """The layout of ``ctx.binary`` when it is a PE image (``image_base`` overrides the header's ImageBase).

    A PE image whose optional header cannot be read is ``analysis_failed`` when the tool needs addresses
    (``required``), else a warning: its bytes can still be scanned by file offset.
    """
    binary = ctx.binary
    if binary.format != "pe":
        return None
    layout = _pe_layout(binary.data)
    if layout is None:
        message = f"{binary.name} has a PE signature but its optional header cannot be read"
        if required:
            raise AnalysisError(message)
        ctx.warn(message + "; matches are reported by file offset only")
        return None
    if layout.declared_sections > len(layout.sections):
        ctx.warn(f"{binary.name} declares {layout.declared_sections} sections but only {len(layout.sections)} "
                 "section headers could be read; bytes of the others are reported without virtual addresses")
    if args.get("image_base") is not None:
        layout = layout.rebased(parse_address(args["image_base"], "image_base"))
    return layout


# ---------------------------------------------------------------------------
# com-guid-resolver.find_guids (raw_bytes)
# ---------------------------------------------------------------------------


def _scan_known(ctx: CallContext, db: Any, data: bytes, alignment: int) -> Tuple[List[Any], bool]:
    """``GUIDDatabase.find_known`` over overlapping chunks, merged as ``bn_adapter.find_known_guids`` merges them.

    Chunks overlap by 19 bytes, so every 20-byte window (a GUID plus the property ID after it) lies inside one
    chunk; a match seen in two chunks keeps the later result, which sees more bytes after it.
    """
    found: Dict[int, Any] = {}
    overlap = PROPERTY_KEY_SIZE - 1
    position = 0
    capped = False
    while position < len(data):
        ctx.check()
        start = max(0, position - overlap)
        end = min(len(data), position + SCAN_CHUNK)
        for match in db.find_known(data[start:end], alignment=alignment, base=start,
                                   max_results=max(0, MAX_MATCHES - len(found)) + 8):
            found[match.address] = match
        position = end
        if len(found) >= MAX_MATCHES:
            capped = True
            break
    matches: List[Any] = []
    next_free = 0
    for address in sorted(found):
        if address < next_free:
            continue
        matches.append(found[address])
        next_free = address + found[address].size
        if len(matches) >= MAX_MATCHES:
            break
    return matches, capped


def _find_guids(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    if binary.format == "empty":
        raise InputError(f"{binary.name} is empty; there are no bytes to scan for GUIDs")
    core = _core(ctx)
    layout = _layout_for(ctx, args, required=False)
    if layout is None and args.get("image_base") is not None:
        raise InputError("image_base applies only to PE files whose section table maps file offsets to addresses")
    with ctx.hold(_CORE_LOCK):
        db = _database(core)
    matches, capped = _scan_known(ctx, db, binary.data, args["alignment"])
    if capped:
        ctx.mark_truncated(f"the scan stopped after {MAX_MATCHES} matches (the plugin's limit for one run)")
    annotations = core.naming.plan_guid_annotations(matches, [])  # one per address, as a run plans them
    by_kind = {kind: 0 for kind in ("iid", "clsid", "libid", "guid", "pkey")}
    items = []
    for item in annotations:
        kind = _kind(item.role)
        by_kind[kind] = by_kind.get(kind, 0) + 1
        virtual, section = layout.to_virtual(item.address) if layout is not None else (None, None)
        items.append({
            "file_offset": item.address,
            "virtual_address": hex_address(virtual) if virtual is not None else None,
            "section": section,
            "guid": str(item.guid),
            "symbol": item.symbol,
            "kind": kind,
            "type_name": item.type_name,
            "size": item.size,
            "names": _names(item.names),
            "property_key": ({"pid": item.property_key[0], "name": item.property_key[1]}
                             if item.property_key is not None else None),
        })
    if binary.format not in ("pe", "mz"):
        ctx.warn(f"{binary.name} is {binary.format!r} data, not a Windows PE image; positions are file offsets and "
                 "matches in non-Windows data are more likely to be coincidental")
    if not items:
        ctx.warn("no GUID of the plugin's database occurs in the file at the requested alignment; GUIDs that are "
                 "built at run time, compressed or encrypted cannot be found in the raw bytes")
    data = {
        "file": {"name": binary.name, "size": binary.size, "format": binary.format},
        "pe": ({"image_base": hex_address(layout.image_base), "sections": len(layout.sections)}
               if layout is not None else None),
        "alignment": args["alignment"],
        "database": _database_summary(db),
        "counts": {"total": len(items), "by_kind": by_kind},
        "matches": _page(ctx, items, args["offset"], args["limit"], "matches"),
    }
    return ToolResult(data)


# ---------------------------------------------------------------------------
# com-guid-resolver.resolve_guids (none)
# ---------------------------------------------------------------------------


def _guid_entry(core: SimpleNamespace, db: Any, query: str, guid: Any, error: Optional[str]) -> Dict[str, Any]:
    entry: Dict[str, Any] = {"query": query, "valid": guid is not None, "error": error, "guid": None, "known": False,
                             "names": [], "interface": None, "property_keys": []}
    if guid is None:
        return entry
    catalog = core.vtable.KNOWN_VTABLES
    names = db.lookup_all(guid)
    interface_name = catalog.name_for_iid(guid)
    vtable = catalog.get(interface_name) if interface_name is not None else None
    keys = db.search_property_keys(guid.to_string(), limit=MAX_PROPERTY_KEYS)
    entry.update({
        "guid": str(guid),
        "known": bool(names),
        "names": _names(names),
        "interface": ({"name": vtable.name, "base": vtable.base, "methods": len(vtable.methods)}
                      if vtable is not None else None),
        "property_keys": [{"pid": pid, "name": name} for _fmtid, pid, name in keys],
    })
    return entry


def _resolve_guids(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    texts = args.get("guids", [])
    raws = args.get("raw_hex", [])
    progids = args.get("progids", [])
    if not texts and not raws and not progids:
        raise InputError("give at least one of guids, raw_hex or progids")
    raw_guids = [parse_hex_bytes(text, _where("raw_hex", number)) for number, text in enumerate(raws)]
    core = _core(ctx)
    budget = _budget(ctx, ANSWERS_BUDGET_SHARE)
    used = 0
    entries: List[Dict[str, Any]] = []
    resolved: List[Dict[str, Any]] = []

    def room(answer: Dict[str, Any], answered: int) -> bool:
        """Count ``answer`` against the budget; False (answer dropped) once the budget is spent."""
        nonlocal used
        used += _json_size(answer) + 1
        return used <= budget or answered == 0

    with ctx.hold(_CORE_LOCK):
        db = _database(core)
        _catalog_warnings(ctx, core)
        queries: List[Tuple[str, Any, Optional[str]]] = []
        for text in texts:
            try:
                queries.append((text, core.guid.GUID.from_string(text), None))
            except ValueError as exc:  # the core's ParseError
                queries.append((text, None, str(exc)))
        queries.extend((text, core.guid.GUID.from_bytes(raw), None) for text, raw in zip(raws, raw_guids))
        for number, (text, guid, error) in enumerate(queries):
            if number % 256 == 0:
                ctx.check()
            entry = _guid_entry(core, db, text, guid, error)
            if not room(entry, len(entries)):
                break
            entries.append(entry)
        if len(entries) == len(queries):
            for progid in progids:
                clsid = db.clsid_for_progid(progid)
                answer = {"progid": progid, "clsid": str(clsid) if clsid is not None else None,
                          "names": _names(db.lookup_all(clsid)) if clsid is not None else []}
                if not room(answer, len(entries) + len(resolved)):
                    break
                resolved.append(answer)
    if len(entries) < len(queries) or len(resolved) < len(progids):
        ctx.mark_truncated(f"only {len(entries)} of the {len(queries)} GUIDs and {len(resolved)} of the "
                           f"{len(progids)} ProgIDs are answered to stay within the server's response size limit; "
                           "ask again for the rest")
    invalid = sum(1 for entry in entries if not entry["valid"])
    if invalid:
        ctx.warn(f"{invalid} of the guids are not GUID text ({{8-4-4-4-12}}, 8-4-4-4-12 or 32 hex digits); see "
                 "their error fields")
    return {"guids": entries, "progids": resolved, "database": _database_summary(db)}


# ---------------------------------------------------------------------------
# com-guid-resolver.find_names (none)
# ---------------------------------------------------------------------------


def _find_names(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    query = args["query"]
    if not query.strip():
        raise InputError("query must contain a part of a name (such as Locator or IID_IShell) or a GUID")
    core = _core(ctx)
    with ctx.hold(_CORE_LOCK):
        db = _database(core)
    hits = db.search(query, limit=MAX_SEARCH_RESULTS)
    total = db.search_count(query)
    keys = db.search_property_keys(query, limit=MAX_PROPERTY_KEYS + 1)
    if total > len(hits):
        ctx.mark_truncated(f"{total} names match but only the first {len(hits)} (shortest names first) can be "
                           "listed; refine the query to see the rest")
    if len(keys) > MAX_PROPERTY_KEYS:
        ctx.mark_truncated(f"more than {MAX_PROPERTY_KEYS} property keys match; only the first "
                           f"{MAX_PROPERTY_KEYS} are listed")
    if not hits and not keys:
        ctx.warn("nothing in the bundled database matches the query")
    items = [{"guid": str(guid), "symbol": info.symbol, "name": info.name, "kind": _kind(info.kind)}
             for guid, info in hits]
    return {
        "query": query,
        "total_matches": total,
        "matches": _page(ctx, items, args["offset"], args["limit"], "matches"),
        "property_keys": [{"format_id": str(fmtid), "pid": pid, "name": name}
                          for fmtid, pid, name in keys[:MAX_PROPERTY_KEYS]],
        "database": _database_summary(db),
    }


# ---------------------------------------------------------------------------
# com-guid-resolver.list_methods (none)
# ---------------------------------------------------------------------------


def _roles(core: SimpleNamespace, vtable: Any, method: Any) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    spec = core.comcalls.method_spec(vtable, method)
    if spec is None:
        return [], []
    guids = [{"role": _kind(role), "position": position, "argument_name": spec.argument_name(position)}
             for role, position in spec.guid_args()]
    outputs = [{"position": position, "argument_name": spec.argument_name(position),
                "interface": interface,
                "iid_position": spec.iid if position == spec.out else None}
               for position, interface in spec.outputs()]
    return guids, outputs


def _list_methods(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    wanted = args["interface"].strip()
    pointer_size = args["pointer_size"]
    core = _core(ctx)
    with ctx.hold(_CORE_LOCK):
        _catalog_warnings(ctx, core)
        catalog = core.vtable.KNOWN_VTABLES
        name = wanted
        try:
            iid = core.guid.GUID.from_string(wanted)
        except ValueError:  # not GUID text: an interface name
            iid = None
        if iid is not None:
            name = catalog.name_for_iid(iid)
            if name is None:
                db = _database(core)
                known = db.lookup_kind(iid, "IID")
                hint = f" (the database names it {known.symbol})" if known is not None else ""
                raise InputError(f"no interface of the bundled catalog of {len(catalog)} vtables has the IID "
                                 f"{iid}{hint}")
        vtable = catalog.get(name)
        if vtable is None:
            raise InputError(f"{wanted!r} is not an interface of the bundled catalog of {len(catalog)} vtables "
                             "(names are case-sensitive, such as IWbemLocator)")
        chain = [vtable.name]
        base = vtable.base
        while base is not None and len(chain) < MAX_CHAIN:
            chain.append(base)
            parent = catalog.get(base)
            base = parent.base if parent is not None else None
        methods = []
        for number, method in enumerate(vtable.methods):
            if number % 256 == 0:
                ctx.check()
            guids, outputs = _roles(core, vtable, method)
            methods.append({
                "index": method.index,
                "name": method.name,
                "offset": method.offset(pointer_size),
                "return_type": method.ret_type,
                "parameters": [{"position": position + 1, "type": type_text, "name": param}
                               for position, (type_text, param) in enumerate(method.params)],
                "guid_arguments": guids,
                "outputs": outputs,
            })
    return {
        "interface": vtable.name,
        "iid": str(vtable.iid) if vtable.iid is not None else None,
        "base": vtable.base,
        "inheritance": chain,
        "pointer_size": pointer_size,
        "method_count": len(methods),
        "methods": _page(ctx, methods, args["offset"], args["limit"], "methods"),
    }


# ---------------------------------------------------------------------------
# com-guid-resolver.find_string_guids (bn_analysis)
# ---------------------------------------------------------------------------


def _find_string_guids(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    strings = args["analysis"]["strings"]
    core = _core(ctx)
    with ctx.hold(_CORE_LOCK):
        db = _database(core)
    hits: List[Dict[str, Any]] = []
    with_guids = 0
    crowded: List[int] = []  # addresses of strings with MAX_GUIDS_PER_TEXT or more GUIDs (one warning for all)
    capped = False
    for number, item in enumerate(strings):
        if number % 1024 == 0:
            ctx.check()
        address = parse_address(item["address"], _where("analysis", "strings", number, "address"))
        text = item["value"]
        if len(text) < 32 or text.count("-") < 4:  # too short for 8-4-4-4-12 hex digits (bn_adapter's filter)
            continue
        found = core.textguid.guids_in_text(text, limit=MAX_GUIDS_PER_TEXT)
        if found:
            with_guids += 1
        if len(found) >= MAX_GUIDS_PER_TEXT:
            crowded.append(address)
        for char_offset, guid in found:
            names = db.lookup_all(guid)
            hits.append({
                "address": hex_address(address),
                "char_offset": char_offset,
                "guid": str(guid),
                "known": bool(names),
                "symbol": names[0].symbol if names else None,
                "names": _names(names),
                "string": _clip(text),
            })
            if len(hits) >= MAX_STRING_GUIDS:
                capped = True
                break
        if capped:
            ctx.mark_truncated(f"stopped after {MAX_STRING_GUIDS} GUIDs (the plugin's limit for one run)")
            break
    if crowded:
        where = (f"the string at {hex_address(crowded[0])} holds" if len(crowded) == 1 else
                 f"{len(crowded)} strings (the first at {hex_address(crowded[0])}) hold")
        ctx.mark_truncated(f"{where} {MAX_GUIDS_PER_TEXT} or more GUIDs; only the first {MAX_GUIDS_PER_TEXT} of each "
                           "are reported (the plugin's limit per string)")
    if not hits:
        ctx.warn("no GUID text was found in the supplied strings; only strings that Binary Ninja lists can be "
                 "searched, so pass every string (bn_strings) rather than a filtered subset")
    return {"strings_examined": len(strings), "strings_with_guids": with_guids,
            "hits": _page(ctx, hits, args["offset"], args["limit"], "hits")}


# ---------------------------------------------------------------------------
# com-guid-resolver.resolve_calls (bn_analysis)
# ---------------------------------------------------------------------------


class _Memory:
    """Caller-supplied bytes at virtual addresses; overlapping blocks are merged and must agree."""

    def __init__(self, blocks: Sequence[Mapping[str, Any]]) -> None:
        parsed = []
        for number, block in enumerate(blocks):
            where = _where("analysis", "memory", number)
            start = parse_address(block["address"], f"{where}.address")
            data = parse_hex_bytes(block["data_hex"], f"{where}.data_hex")
            if not data:
                raise InputError(f"{where}.data_hex is empty")
            if start + len(data) - 1 > _MAX_VA:
                raise InputError(f"{where} extends past the end of the 64-bit address space")
            parsed.append((start, data, where))
        parsed.sort(key=lambda item: item[0])
        merged: List[Tuple[int, bytearray]] = []
        for start, data, where in parsed:
            if merged and start <= merged[-1][0] + len(merged[-1][1]):
                base, buffer = merged[-1]
                shared = buffer[start - base:start - base + len(data)]
                if bytes(shared) != data[:len(shared)]:
                    raise InputError(f"{where} disagrees with another memory block about the bytes at "
                                     f"{hex_address(start)}")
                buffer.extend(data[len(shared):])
            else:
                merged.append((start, bytearray(data)))
        self._starts = [start for start, _data in merged]
        self._blocks = [bytes(data) for _start, data in merged]

    def __bool__(self) -> bool:
        return bool(self._blocks)

    def read(self, address: int, size: int, *, partial: bool = False) -> Optional[bytes]:
        index = bisect.bisect_right(self._starts, address) - 1
        if index < 0:
            return None
        block = self._blocks[index]
        offset = address - self._starts[index]
        if offset >= len(block) or (offset + size > len(block) and not partial):
            return None
        return block[offset:offset + size]


def _argument(core: SimpleNamespace, item: Mapping[str, Any], where: str) -> Any:
    """A supplied argument as the core's ``Arg`` (the forms ``bn_adapter._Analysis.to_arg`` produces)."""
    Arg = core.comcalls.Arg
    kind = item["kind"]
    if kind == "other":
        return Arg.other()
    if "value" not in item and kind in ("const", "param"):
        raise InputError(f"{where} (a {kind} argument) needs a value")
    value = parse_address(item.get("value", 0), f"{where}.value")
    var = item.get("var")
    if kind == "const":
        return Arg.const(value)
    if kind == "param":
        if value >= MAX_ARGS:
            raise InputError(f"{where}.value: a parameter number must be below {MAX_ARGS}")
        return Arg.param(value, var)
    if value > 0xFFFFFFFF:
        raise InputError(f"{where}.value: a byte offset into a variable must be below 2**32")
    if kind == "field":
        return Arg.field(var, value)
    guid = None
    if item.get("guid") is not None:
        try:
            guid = core.guid.GUID.from_string(item["guid"])
        except ValueError as exc:  # the core's ParseError
            raise InputError(f"{where}.guid: {exc}") from None
    return Arg.address_of(var, value, guid=guid, progid=item.get("progid"), text=item.get("text"))


def _spec_for(core: SimpleNamespace, site: Mapping[str, Any], pointer_size: int) -> Tuple[Any, Optional[str]]:
    """``(ApiSpec, None)`` for a modelled API or interface method, else ``(None, reason)``."""
    comcalls = core.comcalls
    catalog = core.vtable.KNOWN_VTABLES
    api = site["api"].strip()
    interface, method_name = (api.split("::", 1) + [""])[:2] if "::" in api else (api, "")
    if "vtable_offset" in site or method_name:
        vtable = catalog.get(interface)
        if vtable is None:
            return None, f"{_clip(interface)} is not an interface of the bundled catalog of {len(catalog)} vtables"
        if "vtable_offset" in site:
            offset = site["vtable_offset"]
            method = vtable.method_at_offset(offset, pointer_size)
            if method is None:
                return None, (f"0x{offset:x} is not a slot of the {len(vtable.methods)}-method {interface} vtable "
                              f"with {pointer_size}-byte pointers")
        else:
            method = vtable.method(method_name)
            if method is None:
                return None, f"{interface} has no method {_clip(method_name)}"
        spec = comcalls.method_spec(vtable, method)
        if spec is None:
            return None, f"{interface}::{method.name} has neither GUID parameters nor interface out-parameters"
        return spec, None
    name = comcalls.normalize_api_name(api, site.get("module"))
    if name is None:
        return None, f"{_clip(api)} is not one of the {len(comcalls.API_SPECS)} COM APIs the plugin models"
    return comcalls.API_SPECS[name], None


def _dropped_reason(core: SimpleNamespace, spec: Any) -> str:
    if spec.name == core.comcalls.QUERY_INTERFACE:
        return ("the core keeps QueryInterface calls only when their IID can be read and is known or looks like a "
                "real GUID")
    return "the call only reads plain GUIDs and none of them could be read"


def _guid_arg(arg: Any, spec: Any) -> Dict[str, Any]:
    return {
        "role": _kind(arg.role),
        "position": arg.index,
        "argument_name": spec.argument_name(arg.index),
        "address": hex_address(arg.address) if arg.address is not None else None,
        "guid": str(arg.guid) if arg.guid is not None else None,
        "symbol": arg.symbol,
        "known": arg.info is not None,
        "null_guid": arg.is_null,
        "text": _clip(arg.text) if arg.text is not None else None,
        "progid": _clip(arg.progid) if isinstance(arg.progid, str) else arg.progid,
        "local": _clip(arg.local) if isinstance(arg.local, str) else None,
        "element": arg.element,
    }


def _target(arg: Any) -> Dict[str, Any]:
    """Where an out-pointer goes, in the caller's own terms."""
    value: Any = arg.value
    if arg.kind == "const":
        value = hex_address(arg.value)
    elif arg.kind == "result":
        value = None
    return {"kind": arg.kind, "value": value, "var": arg.var if isinstance(arg.var, str) else None}


def _call_data(core: SimpleNamespace, call: Any) -> Dict[str, Any]:
    spec = call.spec
    returned = core.comcalls.RETURN_INDEX
    outputs = []
    for output in call.outputs:
        outputs.append({
            "position": output.index if output.index != returned else None,
            "argument_name": spec.argument_name(output.index),
            "interface": output.interface,
            "primary": output.primary,
            "target": _target(output.arg),
            "suggested_variable": core.naming.variable_name(output.interface) if output.interface else None,
        })
    return {
        "address": hex_address(call.site.address),
        "function": _clip(call.site.function) if isinstance(call.site.function, str) else call.site.function,
        "api": spec.name,
        "kind": spec.kind,
        "module": spec.module or None,
        "guids": [_guid_arg(arg, spec) for arg in call.guids],
        "interface": call.interface,
        "outputs": outputs,
        "multi_qi": [_guid_arg(arg, spec) for arg in call.multi_qi],
        "produced": _guid_arg(call.produced, spec) if call.produced is not None else None,
        "comment": core.naming.call_comment(call),
    }


def _readers(core: SimpleNamespace, memory: _Memory, strings: Mapping[int, str], layout: Optional[_PeLayout],
             data: bytes) -> Tuple[Callable[[int], Any], Callable[[int], Optional[str]]]:
    GUID = core.guid.GUID

    def read_guid(address: int) -> Any:
        raw = memory.read(address, GUID_SIZE)
        if raw is None and layout is not None:
            raw = layout.read(data, address, GUID_SIZE)
        return GUID.from_bytes(raw) if raw is not None else None

    def read_text(address: int) -> Optional[str]:
        if address in strings:
            return strings[address]
        raw = memory.read(address, 2 * READ_TEXT_CHARS, partial=True)
        if raw is None and layout is not None:
            raw = layout.read(data, address, 2 * READ_TEXT_CHARS, partial=True)
        return core.textguid.decode_c_string(raw, max_chars=READ_TEXT_CHARS) if raw is not None else None

    return read_guid, read_text


def _resolve_calls(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    analysis = args["analysis"]
    pointer_size = args["pointer_size"]
    layout = None
    data = b""
    if "path" in args:
        ctx.binary.require_format("pe")
        layout = _layout_for(ctx, args, required=True)
        data = ctx.binary.data
    elif args.get("image_base") is not None:
        raise InputError("image_base applies only together with path (it rebases the PE file's addresses)")
    memory = _Memory(analysis.get("memory", []))
    strings: Dict[int, str] = {}
    for number, item in enumerate(analysis.get("strings", [])):
        strings.setdefault(parse_address(item["address"], _where("analysis", "strings", number, "address")),
                           item["value"])
    core = _core(ctx)
    comcalls = core.comcalls
    read_guid, read_text = _readers(core, memory, strings, layout, data)
    sites = analysis["call_sites"]
    with ctx.hold(_CORE_LOCK):
        db = _database(core)
        _catalog_warnings(ctx, core)
        resolved = []
        unresolved = []
        for number, site in enumerate(sites):
            if number % 64 == 0:
                ctx.check()
            where = _where("analysis", "call_sites", number)
            address = parse_address(site["address"], f"{where}.address")
            spec, reason = _spec_for(core, site, pointer_size)
            if spec is None:
                unresolved.append({"address": hex_address(address), "api": _clip(site["api"]), "reason": reason})
                continue
            call_site = comcalls.CallSite(
                address,
                spec.name,
                tuple(_argument(core, item, f"{where}.args[{index}]") for index, item in enumerate(site["args"])),
                site.get("function"),
                tuple(_argument(core, item, f"{where}.multi_qi[{index}]")
                      for index, item in enumerate(site.get("multi_qi", []))),
                comcalls.Arg.result(site["result"]) if site.get("result") is not None else None,
            )
            call = comcalls.resolve_call(call_site, read_guid, db, spec=spec, read_text=read_text)
            if call is None:
                unresolved.append({"address": hex_address(address), "api": spec.name,
                                   "reason": _dropped_reason(core, spec)})
                continue
            resolved.append(call)
        calls = comcalls.unique_calls(resolved)
        planned = core.naming.plan_guid_annotations([], calls, name_unknown=True)
        items = [_call_data(core, call) for call in calls]
    unread = sum(1 for call in calls for arg in call.guids + call.multi_qi
                 if arg.address is not None and arg.guid is None)
    if unread:
        if not memory and layout is None:
            ctx.warn(f"{unread} GUID argument(s) point at global memory, but no bytes were supplied: add the 16 "
                     "bytes at each address to analysis.memory (bn_bytes_at) or pass the PE file as path")
        else:
            ctx.warn(f"{unread} GUID argument(s) point at addresses whose 16 bytes are neither in analysis.memory "
                     "nor mapped from the file")
    annotations = [{
        "address": hex_address(item.address),
        "guid": str(item.guid),
        "kind": _kind(item.role),
        "symbol": item.symbol,
        "type_name": item.type_name,
        "known": item.known,
        "sources": list(item.sources),
    } for item in planned[:MAX_ANNOTATIONS]]
    listed = min(len(annotations), _fitting(annotations, _budget(ctx, ANNOTATIONS_BUDGET_SHARE)))
    if len(planned) > listed:
        reason = "" if listed == MAX_ANNOTATIONS else " to stay within the server's response size limit"
        ctx.mark_truncated(f"{len(planned)} GUID annotations were planned; only the first {listed} (in address "
                           f"order) are listed{reason}")
    shown_unresolved = unresolved[:MAX_UNRESOLVED]
    unresolved_listed = _fitting(shown_unresolved, _budget(ctx, UNRESOLVED_BUDGET_SHARE))
    if len(unresolved) > unresolved_listed:
        reason = "" if unresolved_listed == MAX_UNRESOLVED else " to stay within the server's response size limit"
        ctx.mark_truncated(f"{len(unresolved)} call sites were not resolved; only the first {unresolved_listed} are "
                           f"listed{reason}")
    if not calls:
        ctx.warn("none of the supplied call sites was resolved; results only cover the supplied call sites")
    source = {(True, True): "memory_and_file", (True, False): "memory", (False, True): "file"}.get(
        (bool(memory), layout is not None), "none")
    return ToolResult({
        "calls": _page(ctx, items, args["offset"], args["limit"], "calls"),
        "annotations": annotations[:listed],
        "unresolved": shown_unresolved[:unresolved_listed],
        "stats": {"call_sites": len(sites), "resolved": len(calls), "unresolved": len(unresolved),
                  "guid_arguments_unread": unread},
        "guid_source": source,
    })


# ---------------------------------------------------------------------------
# input schemas
# ---------------------------------------------------------------------------

IMAGE_BASE = address_schema("Address the PE image is loaded at in Binary Ninja, when the view was rebased; "
                            "default: the ImageBase of the PE header.")

ARG_SCHEMA = object_schema(
    {
        "kind": {
            "enum": list(_ARG_KINDS),
            "description": "const: a constant, usually the address of a global GUID or string (&IID_X, "
            "&data_140003010); address_of: the address of a local variable plus value bytes (&var_28); field: a "
            "pointer variable plus value bytes (&this->field); param: the enclosing function's own parameter "
            "number value; other: anything else (a computed value, NULL, flags).",
        },
        "value": address_schema("const: the address; address_of/field: the byte offset (default 0); param: the "
                                "parameter number (0-based)."),
        "var": {"type": "string", "maxLength": 128,
                "description": "address_of/field/param: the variable's name as Binary Ninja shows it (var_28, rbx)."},
        "guid": {"type": "string", "maxLength": 128,
                 "description": "address_of only: the GUID the local variable holds when the decompiler shows it "
                 "built on the stack or copied there, as {8-4-4-4-12} text."},
        "progid": {"type": "string", "maxLength": 128,
                   "description": "address_of only: the ProgID whose CLSID the variable holds (filled by an earlier "
                   "CLSIDFromProgID call)."},
        "text": {"type": "string", "maxLength": 1024,
                 "description": "address_of only: the string the GUID in the variable was parsed from."},
    },
    ["kind"],
)

CALL_SITE_SCHEMA = object_schema(
    {
        "address": address_schema("Address of the call instruction."),
        "api": {"type": "string", "minLength": 1, "maxLength": 512,
                "description": "The called function as Binary Ninja names it: an import or thunk "
                "(CoCreateInstance, ole32.dll!CoCreateInstance, __imp_CoCreateInstance, j_CoGetObject, "
                "Ordinal_OLEAUT32_162) or an interface method (IWbemLocator::ConnectServer, "
                "IUnknown::QueryInterface). With vtable_offset, the interface name alone."},
        "module": {"type": "string", "maxLength": 128,
                   "description": "Optional DLL the import comes from (needed for oleaut32 imports by ordinal)."},
        "vtable_offset": {"type": "integer", "minimum": 0, "maximum": 1 << 20,
                          "description": "For an indirect call through an interface pointer "
                          "(call [rax+0x18]): the byte offset of the slot in the vtable of the interface named "
                          "by api (see pointer_size)."},
        "function": {"type": "string", "maxLength": 1024,
                     "description": "Name of the function that contains the call (shown in the result)."},
        "args": {"type": "array", "maxItems": MAX_ARGS,
                 "description": "Every argument in order; for interface methods args[0] is the interface "
                 "pointer (This).", "items": ARG_SCHEMA},
        "multi_qi": {"type": "array", "maxItems": MAX_MULTI_QI,
                     "description": "CoCreateInstanceEx and similar: the pIID member of each MULTI_QI element, as "
                     "arguments (usually const addresses of IIDs).", "items": ARG_SCHEMA},
        "result": {"type": "string", "maxLength": 128,
                   "description": "Variable that receives the return value, for APIs that return an interface "
                   "pointer (SHCreateMemStream)."},
    },
    ["address", "api", "args"],
)

RESOLVE_CALLS_ANALYSIS = object_schema(
    {
        "call_sites": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_CALL_SITES,
            "description": "Calls of COM APIs and interface methods. From Binary Ninja: find the importing "
            "functions with list_imports / get_xrefs_to (CoCreateInstance, CoGetObject, ...), read each call in "
            "decompile_function or get_il, and add {address, api, function, args}. Arguments that are &global "
            "become const with the global's address; &var_28 becomes address_of with var var_28.",
            "items": CALL_SITE_SCHEMA,
        },
        "memory": {
            "type": "array",
            "maxItems": MAX_MEMORY_BLOCKS,
            "description": "Bytes at addresses, from bn_bytes_at or hexdump_address: for each const GUID "
            "argument at least the 16 bytes at its address (not needed when path is given).",
            "items": object_schema(
                {
                    "address": address_schema("Address of the first byte."),
                    "data_hex": hex_bytes_schema("The bytes, two hex digits each.", MAX_MEMORY_BLOCK_BYTES),
                },
                ["address", "data_hex"],
            ),
        },
        "strings": {
            "type": "array",
            "maxItems": MAX_CALL_SITES,
            "description": "Strings that const arguments point at (the moniker of CoGetObject, the text of "
            "CLSIDFromString, the ProgID of CLSIDFromProgID), from bn_strings or list_strings.",
            "items": object_schema(
                {
                    "address": address_schema("Start address of the string."),
                    "value": {"type": "string", "maxLength": MAX_STRING_CHARS, "description": "The string."},
                },
                ["address", "value"],
            ),
        },
    },
    ["call_sites"],
    description="COM call sites read from Binary Ninja, and the bytes and strings their arguments point at.",
)

STRINGS_ANALYSIS = object_schema(
    {
        "strings": {
            "type": "array",
            "maxItems": MAX_SUPPLIED_STRINGS,
            "description": "The strings of the view: bn_strings (or list_strings / list_all_strings) returns "
            "them; add {address, value} for each. Pass all of them; strings shorter than 32 characters are "
            "skipped cheaply.",
            "items": object_schema(
                {
                    "address": address_schema("Start address of the string."),
                    "value": {"type": "string", "maxLength": MAX_STRING_CHARS, "description": "The string's text."},
                    "encoding": {"type": "string", "maxLength": 32,
                                 "description": "Optional encoding Binary Ninja reports (ascii, utf16); ignored."},
                },
                ["address", "value"],
            ),
        },
    },
    ["strings"],
    description="Strings listed by Binary Ninja.",
)

GUID_TEXT_ARG = {"type": "string", "maxLength": 128,
                 "description": "A GUID as {8-4-4-4-12}, 8-4-4-4-12 or 32 hex digits in text order."}

TOOLS = [
    define_tool(
        name="com-guid-resolver.find_guids",
        title="Find known COM GUIDs in a file",
        description=(
            "Scan a file's bytes for the 16-byte form of the roughly 15,400 GUIDs of the plugin's database (IIDs, "
            "CLSIDs, LIBIDs, FOLDERID_/SID_/MF_ constants and PROPERTYKEYs, from win32metadata plus a curated "
            "supplement) at the given alignment. Returns each match with its file offset, its virtual address and "
            "section for PE files, the symbol the plugin would define (IID_IWbemLocator, PKEY_Title), its kind, "
            "type and other names, plus counts per kind."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "alignment": {"type": "integer", "minimum": 1, "maximum": MAX_ALIGNMENT, "default": 4,
                              "description": "Only offsets that are multiples of this are tested (default 4, the "
                              "plugin's default; 1 finds unaligned GUIDs too)."},
                "image_base": IMAGE_BASE,
                "offset": offset_schema("Index of the first match to return."),
                "limit": limit_schema(100, 1000, "Most matches to return (default 100)."),
            },
            ["path"],
        ),
        impl=_find_guids,
        data_schema=FIND_GUIDS_DATA,
    ),
    define_tool(
        name="com-guid-resolver.resolve_guids",
        title="Resolve GUIDs and ProgIDs to names",
        description=(
            "Look GUIDs up in the plugin's database: every name (IID_/CLSID_/LIBID_ symbol or GUID constant), the "
            "interface vtable the catalog has for an IID, and the property keys whose format ID it is. GUIDs can "
            "be given as text or as 16 bytes in memory order (as a hex dump shows them); ProgIDs (WScript.Shell) "
            "resolve to their CLSID."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "guids": {"type": "array", "maxItems": MAX_QUERIES, "items": GUID_TEXT_ARG,
                          "description": "GUIDs as text."},
                "raw_hex": {"type": "array", "maxItems": MAX_QUERIES,
                            "items": dict(hex_bytes_schema("16 bytes in memory order (Data1-Data3 little-endian), "
                                                           "32 hex digits.", GUID_SIZE), minLength=2 * GUID_SIZE),
                            "description": "GUIDs as the 16 bytes stored in memory (from bn_bytes_at or a hex dump)."},
                "progids": {"type": "array", "maxItems": MAX_QUERIES,
                            "items": {"type": "string", "maxLength": 128, "description": "A ProgID."},
                            "description": "ProgIDs to map to CLSIDs (case-insensitive)."},
            },
        ),
        impl=_resolve_guids,
        data_schema=RESOLVE_GUIDS_DATA,
    ),
    define_tool(
        name="com-guid-resolver.find_names",
        title="Search the GUID database by name",
        description=(
            "Search the plugin's GUID database: GUID text lists that GUID's names; other text lists the names "
            "whose symbol contains it (case-insensitive, shortest first), such as Locator or IID_IShell. Also "
            "lists matching property keys (PKEY_*)."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "query": {"type": "string", "minLength": 1, "maxLength": 128,
                          "description": "Part of a name, a complete symbol, or a GUID."},
                "offset": offset_schema("Index of the first match to return."),
                "limit": limit_schema(100, 1000, "Most matches to return (default 100)."),
            },
            ["query"],
        ),
        impl=_find_names,
        data_schema=FIND_NAMES_DATA,
    ),
    define_tool(
        name="com-guid-resolver.list_methods",
        title="List the vtable methods of a COM interface",
        description=(
            "List the vtable of a COM interface from the plugin's catalog of the win32metadata interfaces "
            "(inherited slots included): each method's slot index and byte offset, return type and parameters, "
            "and the roles the plugin derives (GUID arguments, interface out-pointers). Use it to name an "
            "indirect call such as call [rax+0x18] on an interface pointer."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "interface": {"type": "string", "minLength": 1, "maxLength": 128,
                              "description": "Interface name (IWbemServices) or its IID as GUID text."},
                "pointer_size": {"enum": [4, 8], "default": 8,
                                 "description": "Pointer size of the target, for the slot offsets (default 8)."},
                "offset": offset_schema("Index of the first method to return."),
                "limit": limit_schema(100, 1000, "Most methods to return (default 100)."),
            },
            ["interface"],
        ),
        impl=_list_methods,
        data_schema=LIST_METHODS_DATA,
    ),
    define_tool(
        name="com-guid-resolver.find_string_guids",
        title="Find GUIDs written as text in strings",
        description=(
            "Find GUIDs written as text ({8-4-4-4-12} or 8-4-4-4-12) in the strings Binary Ninja lists, known or "
            "not, such as elevation monikers (Elevation:Administrator!new:{...}) and CLSID registry paths, and "
            "name them with the plugin's database."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_strings", "list_strings", "list_all_strings", "bn_derived_strings"],
        input_schema=object_schema(
            {
                "analysis": STRINGS_ANALYSIS,
                "offset": offset_schema("Index of the first hit to return."),
                "limit": limit_schema(100, 1000, "Most hits to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_find_string_guids,
        data_schema=FIND_STRING_GUIDS_DATA,
    ),
    define_tool(
        name="com-guid-resolver.resolve_calls",
        title="Resolve COM calls to CLSIDs, IIDs and interfaces",
        description=(
            "Resolve supplied COM call sites with the plugin's models of about 1,100 COM APIs and every "
            "win32metadata interface method: which argument is the CLSID, IID, LIBID or service ID, the GUID and "
            "its name at each GUID argument, the interface each out-pointer receives (with a variable name), "
            "MULTI_QI IIDs, GUIDs produced from strings or ProgIDs, the comment the plugin writes, and the GUID "
            "symbols it would define. GUID bytes come from analysis.memory or, with path, from the PE file."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["decompile_function", "get_il", "list_imports", "get_xrefs_to", "bn_bytes_at",
                    "hexdump_address", "bn_strings", "list_strings"],
        input_schema=object_schema(
            {
                "analysis": RESOLVE_CALLS_ANALYSIS,
                "path": dict(PATH_SCHEMA, description="Optional: the PE file that Binary Ninja analysed; the GUIDs "
                             "and strings that arguments point at are read from it through its section table."),
                "image_base": IMAGE_BASE,
                "pointer_size": {"enum": [4, 8], "default": 8,
                                 "description": "Pointer size of the target, for vtable_offset (default 8)."},
                "offset": offset_schema("Index of the first resolved call to return."),
                "limit": limit_schema(50, 500, "Most resolved calls to return (default 50)."),
            },
            ["analysis"],
        ),
        impl=_resolve_calls,
        data_schema=RESOLVE_CALLS_DATA,
    ),
]
