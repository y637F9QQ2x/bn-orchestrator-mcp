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
        "flags": dict(
            HEX_OR_NULL,
            description="The RPC_SERVER_INTERFACE.Flags field as a 0x hex string: the RPC_IF_* flag bitmask "
            "(for example RPC_IF_AUTOLISTEN, RPC_IF_OLE, RPC_IF_ALLOW_SECURE_ONLY); null when it could not be "
            "read.",
        ),
        "dispatch_table_rva": HEX_OR_NULL,
        "opnum_count": {
            "type": ["integer", "null"],
            "minimum": 0,
            "description": "Number of procedures the dispatch table declares (DispatchTableCount); null when "
            "the dispatch table did not resolve. See opnum_count_at_least.",
        },
        "opnum_count_at_least": {
            "type": "boolean",
            "description": "When true, opnum_count is a lower bound: DispatchTableCount exceeded the core's "
            "per-interface opnum cap and was clamped, so the interface has at least opnum_count procedures.",
        },
        "interpreter_info_rva": HEX_OR_NULL,
        "server_info_dispatch_rva": HEX_OR_NULL,
        "proc_format_string_rva": HEX_OR_NULL,
        "type_format_string_rva": HEX_OR_NULL,
        "handler_rvas": {
            "type": "array",
            "maxItems": MAX_HANDLER_RVAS,
            "items": HEX_OR_NULL,
            "description": "RVAs of the per-opnum server-routine handlers as 0x hex strings (null for a slot "
            "whose pointer did not resolve in the image); at most the first handler_count of them, capped for "
            "display. See handler_rvas_at_least.",
        },
        "handler_count": {
            "type": "integer",
            "minimum": 0,
            "description": "Number of handler RVAs the core recovered for this interface; may exceed the length "
            "of handler_rvas, which is capped for display.",
        },
        "handler_rvas_at_least": {
            "type": "boolean",
            "description": "When true, handler_rvas is a lower bound: more handler RVAs exist than are listed, "
            "because a core cap (the per-interface opnum cap or the whole-image handler budget) or this tool's "
            "per-interface display cap clamped the list.",
        },
        "notes": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Per-interface parse diagnostics as short English strings, for example that the "
            "interface carries no interpreter information (hand-written or stubless stubs) or that its "
            "interpreter-information pointer does not resolve in this image. Advisory; may be empty.",
        },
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
        "arch": {
            "type": "string",
            "description": "Short architecture name from the PE COFF machine field (for example x86, x64, "
            "arm64, arm64ec); 'pe-<hex>' when the machine value is unrecognized.",
        },
        "pointer_size": {
            "type": "integer",
            "enum": [4, 8],
            "description": "Pointer width of the image in bytes (4 for PE32, 8 for PE32+).",
        },
        "image_base": dict(HEX_OR_NULL, description="Preferred load address (ImageBase) as a 0x hex string."),
        "ndr32_guid": dict(GUID, description="The NDR32 transfer-syntax GUID the scan looks for (a constant)."),
        "ndr64_guid": dict(GUID, description="The NDR64 transfer-syntax GUID the scan looks for (a constant)."),
        "ndr64_present": {
            "type": "boolean",
            "description": "True when the image contains the NDR64 transfer-syntax GUID, so it negotiates NDR64.",
        },
        "ndr32_occurrences": {
            "type": "integer",
            "minimum": 0,
            "description": "How many times the NDR32 GUID was found in the image. See ndr32_occurrences_at_least.",
        },
        "ndr32_occurrences_at_least": {
            "type": "boolean",
            "description": "When true, ndr32_occurrences is a lower bound: the NDR32 GUID scan hit its cap, so "
            "at least that many occurrences exist in the image.",
        },
        "ndr64_occurrences": {
            "type": "integer",
            "minimum": 0,
            "description": "How many times the NDR64 GUID was found in the image. See ndr64_occurrences_at_least.",
        },
        "ndr64_occurrences_at_least": {
            "type": "boolean",
            "description": "When true, ndr64_occurrences is a lower bound: the NDR64 GUID scan hit its cap, so "
            "at least that many occurrences exist in the image.",
        },
        "interface_count": {
            "type": "integer",
            "minimum": 0,
            "description": "Total number of RPC_SERVER_INTERFACE records recovered (the full count; interfaces "
            "is a paginated view of them).",
        },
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
            "interfaces with module-level counts. Any count a cap clamped is paired with an '_at_least' "
            "boolean: when it is true the paired count is a lower bound and the real value is at least that "
            "number."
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
