"""Adapter for the rpc-interface-inventory plugin (RPC Interface Inventory): a raw_bytes tool.

The plugin parses a Windows PE file from its bytes and enumerates the
``RPC_SERVER_INTERFACE`` structures a MIDL-generated server embeds: it locates
every NDR32 transfer-syntax GUID, validates the structure that owns it, and
follows the dispatch table, the interpreter information (``MIDL_SERVER_INFO``),
the stub descriptor and the server-routine array to recover each interface's
UUID and version, opnum count, flags, section, and the RVAs of the dispatch
table, proc and type format strings and per-opnum handlers. It also reports
whether the image negotiates NDR64.

All of that comes from the file alone, so it is exposed as one ``raw_bytes``
tool, ``rpc-interface-inventory.scan`` (core entry point
``rpc_interface_inventory.core.inventory``). The interface list is paginated;
each interface's recovered handler RVAs are capped for display, and a capped
count is reported as "at least N" so a large result is never silently short.
"""

from __future__ import annotations

from typing import Any, Dict, List

from ..errors import AnalysisError
from .base import (
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
)

PLUGIN_ID = "rpc-interface-inventory"
PACKAGE = "rpc_interface_inventory"

#: Most per-opnum handler RVAs shown for one interface. The core reads up to its own MAX_OPNUMS (65536) per
#: interface and MAX_TOTAL_HANDLERS (1048576) across the image; real interfaces have at most a few hundred
#: methods, so this display cap keeps one response bounded. A capped record reports "at least N".
MAX_HANDLER_RVAS = 256

HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
GUID = {"type": "string", "maxLength": 128}
VERSION = {"type": "string", "maxLength": 32}

INTERFACE = {
    "type": "object",
    "required": [
        "file_offset", "rva", "length", "section", "interface_uuid", "interface_version",
        "transfer_syntax_uuid", "transfer_syntax_version", "flags", "dispatch_table_rva", "opnum_count",
        "opnum_count_at_least", "interpreter_info_rva", "server_info_dispatch_rva", "proc_format_string_rva",
        "type_format_string_rva", "handler_rvas", "handler_count", "handler_rvas_at_least", "notes",
    ],
    "properties": {
        "file_offset": HEX_OR_NULL,
        "rva": HEX_OR_NULL,
        "length": {"type": "integer", "minimum": 0},
        "section": {"type": "string"},
        "interface_uuid": GUID,
        "interface_version": VERSION,
        "transfer_syntax_uuid": GUID,
        "transfer_syntax_version": VERSION,
        "flags": HEX_OR_NULL,
        "dispatch_table_rva": HEX_OR_NULL,
        "opnum_count": {"type": ["integer", "null"], "minimum": 0},
        "opnum_count_at_least": {"type": "boolean"},
        "interpreter_info_rva": HEX_OR_NULL,
        "server_info_dispatch_rva": HEX_OR_NULL,
        "proc_format_string_rva": HEX_OR_NULL,
        "type_format_string_rva": HEX_OR_NULL,
        "handler_rvas": {"type": "array", "maxItems": MAX_HANDLER_RVAS, "items": HEX_OR_NULL},
        "handler_count": {"type": "integer", "minimum": 0},
        "handler_rvas_at_least": {"type": "boolean"},
        "notes": {"type": "array", "items": {"type": "string"}},
    },
}

PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": INTERFACE}},
}

DATA_SCHEMA = {
    "type": "object",
    "required": [
        "arch", "pointer_size", "image_base", "ndr32_guid", "ndr64_guid", "ndr64_present",
        "ndr32_occurrences", "ndr32_occurrences_at_least", "ndr64_occurrences", "ndr64_occurrences_at_least",
        "interface_count", "interfaces",
    ],
    "properties": {
        "arch": {"type": "string"},
        "pointer_size": {"type": "integer", "enum": [4, 8]},
        "image_base": HEX_OR_NULL,
        "ndr32_guid": GUID,
        "ndr64_guid": GUID,
        "ndr64_present": {"type": "boolean"},
        "ndr32_occurrences": {"type": "integer", "minimum": 0},
        "ndr32_occurrences_at_least": {"type": "boolean"},
        "ndr64_occurrences": {"type": "integer", "minimum": 0},
        "ndr64_occurrences_at_least": {"type": "boolean"},
        "interface_count": {"type": "integer", "minimum": 0},
        "interfaces": PAGE,
    },
}


def _shape_interface(entry: Dict[str, Any]) -> Dict[str, Any]:
    """One core interface record, with the handler RVAs capped for display."""
    handlers = entry["handler_rvas"]
    handler_count = len(handlers)
    shown = handlers[:MAX_HANDLER_RVAS]
    at_least = bool(entry["handler_rvas_at_least"]) or handler_count > MAX_HANDLER_RVAS
    return {
        "file_offset": entry["file_offset"],
        "rva": entry["rva"],
        "length": entry["length"],
        "section": entry["section"],
        "interface_uuid": entry["interface_uuid"],
        "interface_version": entry["interface_version"],
        "transfer_syntax_uuid": entry["transfer_syntax_uuid"],
        "transfer_syntax_version": entry["transfer_syntax_version"],
        "flags": entry["flags"],
        "dispatch_table_rva": entry["dispatch_table_rva"],
        "opnum_count": entry["opnum_count"],
        "opnum_count_at_least": bool(entry["opnum_count_at_least"]),
        "interpreter_info_rva": entry["interpreter_info_rva"],
        "server_info_dispatch_rva": entry["server_info_dispatch_rva"],
        "proc_format_string_rva": entry["proc_format_string_rva"],
        "type_format_string_rva": entry["type_format_string_rva"],
        "handler_rvas": shown,
        "handler_count": handler_count,
        "handler_rvas_at_least": at_least,
        "notes": list(entry["notes"]),
    }


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary  # loaded by the contract from args["path"] through the secure loader
    binary.require_format("pe")  # unsupported_binary for ELF, Mach-O, DOS-only MZ and raw data
    core = ctx.import_core(PLUGIN_ID, PACKAGE)  # lazily, at call time; re-exports inventory and ParseError
    try:
        report = core.inventory(binary.data)  # raises ParseError only for input it cannot parse
    except core.ParseError as exc:
        raise AnalysisError(
            f"{binary.name} has a PE signature but its RPC interface inventory could not be built: {exc}"
        ) from None
    shaped: List[Dict[str, Any]] = []
    capped = False
    for entry in report["interfaces"]:
        ctx.check()
        item = _shape_interface(entry)
        capped = capped or item["handler_rvas_at_least"]
        shaped.append(item)
    if capped:
        ctx.mark_truncated(
            f"some interfaces have more handler RVAs than the {MAX_HANDLER_RVAS} shown per interface; those "
            "records report 'at least N' (handler_rvas_at_least)"
        )
    data = {
        "arch": report["arch"],
        "pointer_size": report["pointer_size"],
        "image_base": report["image_base"],
        "ndr32_guid": report["ndr32_guid"],
        "ndr64_guid": report["ndr64_guid"],
        "ndr64_present": report["ndr64_present"],
        "ndr32_occurrences": report["ndr32_occurrences"],
        "ndr32_occurrences_at_least": report["ndr32_occurrences_at_least"],
        "ndr64_occurrences": report["ndr64_occurrences"],
        "ndr64_occurrences_at_least": report["ndr64_occurrences_at_least"],
        "interface_count": report["interface_count"],
        "interfaces": ctx.page(shaped, args["offset"], args["limit"]),
    }
    return ToolResult(data, warnings=list(report["warnings"]))


TOOLS = [
    define_tool(
        name="rpc-interface-inventory.scan",
        title="List RPC server interfaces embedded in a PE file",
        description=(
            "Enumerate the RPC_SERVER_INTERFACE structures a MIDL-generated server embeds in a Windows PE "
            "file, from its bytes: for each interface the UUID and version, transfer syntax, flags, section, "
            "opnum count, and the RVAs of the dispatch table, interpreter information, proc and type format "
            "strings and per-opnum handler routines; plus module facts (architecture, pointer size, image "
            "base) and whether the image negotiates the NDR64 transfer syntax. Returns a paginated list of "
            "interfaces with module-level counts."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "offset": offset_schema("Index of the first interface to return."),
                "limit": limit_schema(50, 1000, "Most interfaces to return."),
            },
            ["path"],
        ),
        impl=_scan,
        data_schema=DATA_SCHEMA,
    )
]
