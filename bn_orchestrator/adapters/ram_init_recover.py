"""Adapter for the ram-init-recover plugin (RAM Init Recovery): three raw_bytes tools and one none tool.

The plugin finds and decodes the startup RAM initialization of 32-bit
little-endian Arm firmware: the Arm Compiler (armlink) scatter-load tables, the
IAR ``__iar_data_init3`` tables and the GNU ``.data``/``.bss`` startup loops.
Its pure core (``ram_init_recover/core``) works on a mapped memory image, so
each recovery tool is ``raw_bytes``: it reads the file, builds that image from
the bytes (an ELF/AXF file through ``core.elf.file_regions``; a raw ``.bin`` as
one region at a supplied base address) and runs the core analysis.

The live plugin takes the view's symbol set and routine names from Binary
Ninja and names the tables and handlers from them.  The orchestrator has no
Binary Ninja, so the analysis runs with no symbols and no name lookup: the
named-table fast path is unavailable, and tables are found by the anchor scan
and classified by the code fingerprint of their handler routines (the path the
plugin uses for a raw image in any case).  Nothing here mutates a view, reads
live symbols or emits a region's decoded bytes in bulk: the decoded regions are
surfaced as region plans with a has_data flag.

``decompress`` is a ``none`` tool: it decodes one standalone armlink RW data
compression stream (format A or format B) with ``core.lz.decode``.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..errors import AnalysisError, InputError, LimitExceededError, UnsupportedBinaryError
from .base import (
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    SAFE_INTEGER,
    CallContext,
    address_schema,
    bytes_preview,
    define_tool,
    hex_address,
    hex_bytes_schema,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
    parse_hex_bytes,
)

PLUGIN_ID = "ram-init-recover"
PACKAGE = "ram_init_recover"

#: ram_init_recover.core.recover.MAX_TABLES: the anchor scan keeps at most this many tables.
MAX_TABLES = 256
#: ram_init_recover.core.recover.MAX_TOTAL_ENTRIES: entries (and therefore region plans) one analysis keeps.
MAX_TOTAL_ENTRIES = 16384
#: Statistics rows the core produces (a fixed handful); headroom for new ones.
MAX_STATS = 64
#: Warnings surfaced in the data (the report caps its own at 200; recovery adds a bounded number).
MAX_WARNINGS = 500
#: Largest packed stream the decompress tool accepts, in bytes (its hex is twice this).
MAX_STREAM_BYTES = 1 << 20

#: ram_init_recover.core.model.KINDS: what one init entry does.
KIND_ENUM = ["copy", "zero", "lz_rle", "lz_complex", "null", "unsupported", "unknown"]
#: ram_init_recover.core.model.EVIDENCE plus "" (the default when an entry carries no evidence).
EVIDENCE_ENUM = ["symbol", "fingerprint", "shape", "pattern", "selection", ""]
#: ram_init_recover.core.model.STATUSES: the outcome of one entry (only "ok" entries are applicable).
STATUS_ENUM = ["ok", "in-place", "backed", "overlaps-file", "too-large", "skipped", "unsupported",
               "unclassified", "sb-relative", "invalid", "failed", "budget"]
#: ram_init_recover.core.model.DIALECTS: the toolchain an init table belongs to.
DIALECT_ENUM = ["armlink", "iar", "gnu"]
#: ram_init_recover.core.model.ANCHOR_KINDS: how a table was found.
ANCHOR_KIND_ENUM = ["symbol", "pattern", "selection"]

#: Exceptions the core should not raise but a hostile file could provoke (arithmetic on corrupt fields, an
#: index or value a parser did not bound).  They become analysis_failed instead of an internal error.
_CORE_DEFECTS = (ArithmeticError, LookupError, ValueError, RecursionError)

# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
NULLABLE_INT = {"type": ["integer", "null"], "minimum": 0}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
}

IMAGE = {
    "type": "object",
    "required": ["format", "regions"],
    "properties": {
        "format": {"enum": ["elf", "raw"],
                   "description": "How the image was built: elf (an ELF/AXF file mapped by its program headers) "
                   "or raw (a .bin mapped as one region at base_address)."},
        "regions": {"type": "integer", "minimum": 0,
                    "description": "Number of backed regions in the mapped image."},
    },
}
SUMMARY = {
    "type": "object",
    "required": ["tables", "entries", "applicable"],
    "properties": {
        "tables": {"type": "integer", "minimum": 0, "description": "Init tables found."},
        "entries": {"type": "integer", "minimum": 0, "description": "Init entries across all tables."},
        "applicable": {"type": "integer", "minimum": 0,
                       "description": "Entries with status ok (the ones a region is planned for)."},
    },
}
TABLE_ROW = {
    "type": "object",
    "required": ["dialect", "base", "limit", "anchor", "anchor_kind", "entries", "applicable", "partial"],
    "properties": {
        "dialect": {"enum": DIALECT_ENUM, "description": "Toolchain: armlink (Arm Compiler), iar or gnu."},
        "base": dict(HEX, description="Address of the start of the table."),
        "limit": dict(HEX, description="Address just past the end of the table (equal to base for a GNU startup)."),
        "anchor": {"type": "string", "description": "How the table was found (a symbol pair, a scanned anchor "
                   "pair or a selection), in words."},
        "anchor_kind": {"enum": ANCHOR_KIND_ENUM,
                        "description": "symbol (a library/linker symbol named it), pattern (startup code loads it) "
                        "or selection (a caller-chosen range)."},
        "entries": {"type": "integer", "minimum": 0, "description": "Entries decoded in this table."},
        "applicable": {"type": "integer", "minimum": 0, "description": "Entries of this table with status ok."},
        "partial": {"type": "boolean",
                    "description": "True when the table was read only up to the point the walk stopped."},
    },
}
ENTRY_ROW = {
    "type": "object",
    "required": ["dialect", "table", "index", "entry_addr", "kind", "handler", "src", "dst", "size",
                 "packed_size", "evidence", "status", "note"],
    "properties": {
        "dialect": {"enum": DIALECT_ENUM, "description": "Toolchain of the table this entry belongs to."},
        "table": dict(HEX, description="Address of the entry's table (for GNU, the startup routine)."),
        "index": {"type": "integer", "minimum": 0, "description": "Position of the entry in its table."},
        "entry_addr": dict(HEX, description="Address of the table entry (or the startup site) that produced it."),
        "kind": {"enum": KIND_ENUM,
                 "description": "What the step does: copy, zero (zero-init), lz_rle (armlink format A), lz_complex "
                 "(armlink format B), null (no-op), unsupported (a known but not decoded format) or unknown."},
        "handler": dict(NULLABLE_HEX, description="Address of the handler routine (armlink/IAR); null when none "
                        "(GNU)."),
        "src": dict(NULLABLE_HEX, description="Source address the bytes are read from, for a copy or compressed "
                    "entry. For another kind it is the raw source/load field the core recorded (which may be 0), "
                    "or null when the core records none (for example a GNU zero-init)."),
        "dst": dict(HEX, description="Destination RAM address the step fills."),
        "size": {"type": "integer", "minimum": 0, "description": "Bytes written at dst."},
        "packed_size": dict(NULLABLE_INT, description="Bytes read from src (the compressed size for lz entries, the "
                            "copy size for copies); null when not applicable or not decoded."),
        "evidence": {"enum": EVIDENCE_ENUM,
                     "description": "How the entry was recognized: symbol (a library/linker name), fingerprint "
                     "(the handler routine's instructions), shape (the IAR record layout), pattern (startup-code "
                     "literal loads), selection (a caller-chosen range), or \"\" when none applies."},
        "status": {"enum": STATUS_ENUM,
                   "description": "Outcome: ok (applicable and planned); in-place, backed, overlaps-file, "
                   "too-large, skipped, unsupported, unclassified, sb-relative (static-base relative), invalid, "
                   "failed or budget (a work budget stopped before it). Only ok entries become regions."},
        "note": {"type": "string", "description": "A short explanation of the status (may be empty)."},
    },
}
PLAN_ROW = {
    "type": "object",
    "required": ["name", "start", "length", "executable", "has_data"],
    "properties": {
        "name": {"type": "string", "description": "Name of the region (and its section) the plugin would create."},
        "start": dict(HEX, description="Start address of the region (the entry's destination)."),
        "length": {"type": "integer", "minimum": 0, "description": "Length of the region in bytes."},
        "executable": {"type": "boolean",
                       "description": "True when the region would be marked executable (only for copied or "
                       "decompressed entries, and only when executable_copies was set)."},
        "has_data": {"type": "boolean",
                     "description": "True when the region is filled with bytes read or decompressed from the image; "
                     "false for a zero fill (the decoded bytes themselves are not returned)."},
    },
}
STAT_ROW = {
    "type": "object",
    "required": ["label", "value"],
    "properties": {
        "label": {"type": "string", "description": "Name of the measure (for example 'Applicable entries')."},
        "value": {"type": "string", "description": "Its value, as text."},
    },
}
RECOVERY_DATA = {
    "type": "object",
    "required": ["image", "summary", "tables", "entries", "region_plans", "stats", "warnings", "budget_note"],
    "properties": {
        "image": IMAGE,
        "summary": SUMMARY,
        "tables": {"type": "array", "maxItems": MAX_TABLES, "items": TABLE_ROW,
                   "description": "The init tables found, in the order the startup code runs them."},
        "entries": dict(PAGE, properties={"items": {"type": "array", "items": ENTRY_ROW}},
                        description="The init entries across all tables, paged (the list that grows with the input)."),
        "region_plans": {"type": "array", "maxItems": MAX_TOTAL_ENTRIES, "items": PLAN_ROW,
                         "description": "One region per applicable entry: the RAM the plugin would create, with its "
                         "name, span and whether it carries data."},
        "stats": {"type": "array", "maxItems": MAX_STATS, "items": STAT_ROW,
                  "description": "Summary measures of the run (table, entry and byte counts)."},
        "warnings": {"type": "array", "maxItems": MAX_WARNINGS, "items": {"type": "string"},
                     "description": "Caveats the analysis raised (ambiguous tables, a wrong base address, entries "
                     "not applied, and the like)."},
        "budget_note": {"type": "string",
                        "description": "Non-empty when a work budget stopped the search early, naming which one."},
    },
}

DECOMPRESS_DATA = {
    "type": "object",
    "required": ["output", "consumed"],
    "properties": {
        "output": {
            "type": "object",
            "required": ["hex", "size", "truncated"],
            "properties": {
                "hex": {"type": "string", "description": "The first 64 decoded bytes as hex (a preview, not the "
                        "whole output)."},
                "size": {"type": "integer", "minimum": 0, "description": "Total decoded bytes (equals the requested "
                         "size)."},
                "truncated": {"type": "boolean", "description": "True when more than 64 bytes were decoded, so hex "
                              "is only a prefix."},
            },
            "description": "A preview of the decoded bytes; the bulk output is not returned.",
        },
        "consumed": {"type": "integer", "minimum": 0, "description": "Input bytes read from the packed stream."},
    },
}

# ---------------------------------------------------------------------------
# input schemas
# ---------------------------------------------------------------------------


def _common(extra: Dict[str, Any], required: Tuple[str, ...] = ()) -> Dict[str, Any]:
    properties: Dict[str, Any] = {
        "path": dict(PATH_SCHEMA),
        "base_address": address_schema(
            "Base address the image is mapped at (where its first byte lives). Required for a raw .bin firmware "
            "image; omit for an ELF/AXF file, whose load addresses come from its program headers (it is ignored, "
            "with a warning, when given for an ELF)."),
        "thumb": {"type": "boolean",
                  "description": "True for a Thumb-only (Cortex-M) target. If omitted, a Cortex-M vector table at "
                  "the image start decides; pass it for a raw image that has no vector table."},
        "max_region_mib": {"type": "integer", "minimum": 1, "maximum": 256, "default": 64,
                           "description": "Largest single init entry, in MiB, that is decoded or applied "
                           "(default 64, clamped to 1 to 256)."},
        "executable_copies": {"type": "boolean", "default": False,
                              "description": "Mark the region of a copied or decompressed entry executable "
                              "(default false: it is planned as data)."},
        "offset": offset_schema("Index of the first init entry to return."),
        "limit": limit_schema(200, 2000, "Most init entries to return (default 200)."),
    }
    properties.update(extra)
    return object_schema(properties, ["path", *required])


# ---------------------------------------------------------------------------
# core import
# ---------------------------------------------------------------------------


class _Core:
    """The core modules a call uses, imported lazily through the contract (never at module import time)."""

    def __init__(self, ctx: CallContext) -> None:
        self.recover = ctx.import_core(PLUGIN_ID, PACKAGE, "recover")
        self.elf = ctx.import_core(PLUGIN_ID, PACKAGE, "elf")
        self.image = ctx.import_core(PLUGIN_ID, PACKAGE, "image")
        self.model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")
        self.errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
        self.lz = ctx.import_core(PLUGIN_ID, PACKAGE, "lz")
        self.reader = ctx.import_core(PLUGIN_ID, PACKAGE, "reader")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _thumb(args: Dict[str, Any]) -> bool:
    """Whether to force Thumb; absent means the core's vector-table hint decides (so default_thumb is False)."""
    return bool(args["thumb"]) if "thumb" in args else False


def _options(args: Dict[str, Any], core: _Core) -> Any:
    return core.model.AnalysisOptions(
        max_region=int(args["max_region_mib"]) << 20,
        scan=bool(args.get("scan", True)),
        executable_copies=bool(args["executable_copies"]),
    )


def _build_image(args: Dict[str, Any], ctx: CallContext, core: _Core) -> Tuple[Any, str]:
    """Map the loaded file: an ELF/AXF file by its program headers, else a raw .bin at base_address."""
    binary = ctx.binary
    data = binary.data
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there is no firmware image to analyse")
    if data[:4] == b"\x7fELF":
        if args.get("base_address") is not None:
            ctx.warn("base_address was ignored: the load addresses of an ELF/AXF file come from its program headers")
        try:
            regions, unbacked = core.elf.file_regions(data)
        except core.errors.ParseError as exc:
            message = str(exc)
            if "32-bit little-endian" in message or "not an ELF" in message:
                raise UnsupportedBinaryError(
                    f"{binary.name} is not a 32-bit little-endian ELF/AXF image: {message}") from None
            raise AnalysisError(f"the ELF/AXF image {binary.name} could not be mapped: {message}") from None
        except _CORE_DEFECTS as exc:
            raise AnalysisError(
                f"the ELF/AXF image {binary.name} could not be mapped ({type(exc).__name__}: "
                f"{str(exc)[:200]})") from None
        image = core.image.MemoryImage(regions, unbacked=unbacked)
        if not image.regions:
            raise UnsupportedBinaryError(f"{binary.name} is an ELF file with no loadable segments to analyse")
        return image, "elf"
    base_value = args.get("base_address")
    if base_value is None:
        raise InputError(
            f"{binary.name} does not start with the ELF magic, so it is a raw firmware image: pass base_address, "
            "the address it is mapped at (for example 0x8000000)")
    base = parse_address(base_value, "base_address")
    if base >= core.image.ADDRESS_LIMIT:
        raise InputError("base_address must lie in the 32-bit address space (0 to 0xffffffff)")
    region = core.image.Region(base, data, True, False, True, "image")
    image = core.image.MemoryImage([region])
    if not image.regions:
        raise InputError("base_address places the whole image outside the 32-bit address space")
    return image, "raw"


def _run(ctx: CallContext, core: _Core, call: Any) -> Any:
    """Run a core analysis call, translating its cancellation and failures into the contract's errors."""
    try:
        return call()
    except core.errors.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except core.errors.ParseError as exc:  # LimitError (a subclass) too: a cap the schema cannot express
        raise AnalysisError(f"the firmware image could not be analysed: {exc}") from None
    except _CORE_DEFECTS as exc:
        raise AnalysisError(
            f"the firmware image could not be analysed ({type(exc).__name__}: {str(exc)[:200]})") from None


def _table(table: Any) -> Dict[str, Any]:
    return {
        "dialect": table.dialect,
        "base": hex_address(table.base),
        "limit": hex_address(table.limit),
        "anchor": table.anchor,
        "anchor_kind": table.anchor_kind,
        "entries": len(table.entries),
        "applicable": table.applicable,
        "partial": bool(table.partial),
    }


def _entry(entry: Any) -> Dict[str, Any]:
    return {
        "dialect": entry.dialect,
        "table": hex_address(entry.table),
        "index": entry.index,
        "entry_addr": hex_address(entry.entry_addr),
        "kind": entry.kind,
        "handler": hex_address(entry.handler) if entry.handler is not None else None,
        "src": hex_address(entry.src) if entry.src is not None else None,
        "dst": hex_address(entry.dst),
        "size": entry.size,
        "packed_size": entry.packed_size,
        "evidence": entry.evidence,
        "status": entry.status,
        "note": entry.note,
    }


def _plan(plan: Any) -> Dict[str, Any]:
    return {
        "name": plan.name,
        "start": hex_address(plan.start),
        "length": plan.length,
        "executable": bool(plan.executable),
        "has_data": plan.data is not None,
    }


def _recovery_data(args: Dict[str, Any], ctx: CallContext, core: _Core, recovery: Any, image: Any,
                   image_format: str) -> Dict[str, Any]:
    plans = core.recover.plan(recovery, executable_copies=bool(args["executable_copies"]))
    if len(recovery.tables) > MAX_TABLES:
        ctx.mark_truncated(f"only the first {MAX_TABLES} init tables are listed")
    if len(plans) > MAX_TOTAL_ENTRIES:
        ctx.mark_truncated(f"only the first {MAX_TOTAL_ENTRIES} region plans are listed")
    warnings: List[str] = list(recovery.warnings)
    if len(warnings) > MAX_WARNINGS:
        ctx.mark_truncated(f"only the first {MAX_WARNINGS} warnings are listed")
        warnings = warnings[:MAX_WARNINGS]
    page = ctx.page(recovery.entries, args["offset"], args["limit"])
    page["items"] = [_entry(entry) for entry in page["items"]]
    return {
        "image": {"format": image_format, "regions": len(image.regions)},
        "summary": {
            "tables": len(recovery.tables),
            "entries": len(recovery.entries),
            "applicable": len(recovery.applicable),
        },
        "tables": [_table(table) for table in recovery.tables[:MAX_TABLES]],
        "entries": page,
        "region_plans": [_plan(plan) for plan in plans[:MAX_TOTAL_ENTRIES]],
        "stats": [{"label": str(label), "value": str(value)} for label, value in recovery.stats[:MAX_STATS]],
        "warnings": warnings,
        "budget_note": recovery.budget_note,
    }


# ---------------------------------------------------------------------------
# tool implementations
# ---------------------------------------------------------------------------


def _recover(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    image, image_format = _build_image(args, ctx, core)
    options = _options(args, core)
    recovery = _run(ctx, core, lambda: core.recover.analyze(
        image, symbols={}, name_at=None, entries=[], default_thumb=_thumb(args), options=options,
        should_cancel=ctx.should_stop))
    return _recovery_data(args, ctx, core, recovery, image, image_format)


def _decode_selection(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    image, image_format = _build_image(args, ctx, core)
    start = parse_address(args["start"], "start")
    length = int(args["length"])
    options = _options(args, core)
    recovery = _run(ctx, core, lambda: core.recover.decode_selection(
        image, start, length, name_at=None, default_thumb=_thumb(args), options=options,
        should_cancel=ctx.should_stop))
    return _recovery_data(args, ctx, core, recovery, image, image_format)


def _scan_startup_at(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    image, image_format = _build_image(args, ctx, core)
    address = parse_address(args["address"], "address")
    options = _options(args, core)
    recovery = _run(ctx, core, lambda: core.recover.scan_startup_at(
        image, address, name_at=None, default_thumb=_thumb(args), options=options,
        should_cancel=ctx.should_stop))
    return _recovery_data(args, ctx, core, recovery, image, image_format)


def _decompress(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    data = parse_hex_bytes(args["data_hex"], "data_hex")
    kind = core.model.LZ_RLE if args["format"] == "A" else core.model.LZ_COMPLEX
    size = int(args["size"])
    cap = ctx.config.max_file_bytes
    reader = core.reader.ByteReader(data)
    try:
        output, consumed = core.lz.decode(kind, reader, size, cap, should_cancel=ctx.should_stop)
    except core.errors.AnalysisCancelled:
        ctx.check()
        raise
    except core.errors.LimitError as exc:  # size above the cap (checked before any work); a subclass of ParseError
        raise LimitExceededError(
            f"the requested output of {size} bytes is above this server's file size limit of {cap} bytes "
            "(BN_ORCH_MAX_FILE_BYTES)", details={"size": size, "max_bytes": cap}) from None
    except core.errors.ParseError as exc:
        raise InputError(
            f"the packed stream is not a valid format {args['format']} armlink compression stream for the given "
            f"size: {exc}") from None
    return {"output": bytes_preview(output), "consumed": consumed}


# ---------------------------------------------------------------------------
# tool definitions
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="ram-init-recover.recover",
        title="Recover Arm firmware startup RAM init tables",
        description=(
            "Find and decode every startup RAM initialization table of a 32-bit little-endian Arm firmware image "
            "(Arm Compiler armlink scatter-load tables, IAR __iar_data_init3 tables and GNU .data/.bss startup "
            "loops) and report the tables, their entries and the RAM regions they would create. Pass an ELF/AXF "
            "file (its load images are read at their load addresses), or a raw .bin together with base_address. "
            "The analysis runs without Binary Ninja symbols, so tables are found by scanning for their anchors and "
            "classifying their handler routines by code fingerprint. The decoded bytes are not returned: each "
            "applicable entry becomes a region plan with a has_data flag. Entries are paged; the counts in summary "
            "and in each table are complete."
        ),
        requirement=RAW_BYTES,
        input_schema=_common({
            "scan": {"type": "boolean", "default": True,
                     "description": "Also scan for unnamed tables, not only the named ones (default true)."},
        }),
        impl=_recover,
        data_schema=RECOVERY_DATA,
    ),
    define_tool(
        name="ram-init-recover.decode_selection",
        title="Decode an init table in a chosen byte range",
        description=(
            "Read a chosen range of the mapped image as an armlink or IAR init table, the manual fallback for a "
            "table the automatic recovery does not find. Give start and length of the range (for armlink, from "
            "Region$$Table$$Base to Region$$Table$$Limit). Returns the same structure as ram-init-recover.recover "
            "(tables, entries, region plans, statistics and warnings); when the range is not an init table the "
            "result has no tables and a warning says so."
        ),
        requirement=RAW_BYTES,
        input_schema=_common({
            "start": address_schema("Address of the start of the range to decode."),
            "length": {"type": "integer", "minimum": 1, "maximum": SAFE_INTEGER,
                       "description": "Length of the range in bytes."},
        }, ("start", "length")),
        impl=_decode_selection,
        data_schema=RECOVERY_DATA,
    ),
    define_tool(
        name="ram-init-recover.scan_startup_at",
        title="Read init tables from startup code at an address",
        description=(
            "Treat the routine at an address as the startup code and recover the init tables its literal pool "
            "names, plus its GNU .data copy and .bss zero loops. Use it for a reset handler, __scatterload or "
            "__iar_data_init3 whose table the automatic recovery does not reach. Returns the same structure as "
            "ram-init-recover.recover; when the routine holds no init table or copy loop the result has no tables "
            "and a warning says so."
        ),
        requirement=RAW_BYTES,
        input_schema=_common({
            "address": address_schema("Address of the startup routine (for example a reset handler, __scatterload "
                                      "or __iar_data_init3)."),
        }, ("address",)),
        impl=_scan_startup_at,
        data_schema=RECOVERY_DATA,
    ),
    define_tool(
        name="ram-init-recover.decompress",
        title="Decompress an armlink RW data stream",
        description=(
            "Decode one standalone Arm Compiler RW data compression stream: format A (__decompress1 / "
            "__scatterload_decompress) or format B (__decompress2 / __scatterload_decompress2). Give the packed "
            "bytes as hex and the expected decompressed size. Returns a preview of the decoded bytes (the first 64 "
            "as hex, with the total size) and how many input bytes were consumed. Raises invalid_input for a "
            "malformed stream (a zero literal count, a bad back-reference or the wrong output size)."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "data_hex": hex_bytes_schema(
                    "The packed armlink RW compression stream, two hex digits per byte.", MAX_STREAM_BYTES),
                "format": {"enum": ["A", "B"],
                           "description": "A for __decompress1 (format A, run-length with short LZ77 matches); B "
                           "for __decompress2 (format B, LZ77 with up to 16-bit distances)."},
                "size": {"type": "integer", "minimum": 0, "maximum": SAFE_INTEGER,
                         "description": "Expected decompressed output size in bytes (bounded by the server file "
                         "size limit)."},
            },
            ["data_hex", "format", "size"],
        ),
        impl=_decompress,
        data_schema=DECOMPRESS_DATA,
    ),
]
