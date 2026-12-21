"""Adapter for the coverage-explorer plugin (Coverage Explorer): raw_bytes and bn_analysis tools.

The plugin's core reads coverage files (drcov logs, Lighthouse ``module+offset`` text and address lists)
from bytes, matches their modules to the analysed binary (by PE header identity, name, stem or size), and
-- given the analysed functions, basic blocks and control-flow edges -- maps the records onto basic blocks,
builds per-function coverage reports, finds the coverage frontier and evaluates set algebra over several
coverage files.

* ``parse_coverage`` and ``match_modules`` are ``raw_bytes``: they only need the coverage file (and the
  analysed binary's PE header, read from its bytes exactly as the plugin reads it from the raw view).
* ``compute_coverage``, ``find_frontier`` and ``compute_set`` are ``bn_analysis``: basic blocks and CFG edges
  are Binary Ninja's analysis, so the caller supplies them (``bn_functions`` + ``bn_cfg``); the coverage file
  is still read from disk through the optional ``path`` / ``<set>_path`` arguments, or given inline as
  ``records``.  Nothing here disassembles or guesses blocks from bytes.

Core entry points used (the same ones ``coverage_explorer/bn_adapter.py`` calls in production):
``parsers.detect_format``, ``parsers.parse_coverage``, ``pe.parse_pe_header``,
``matching.match_modules_detailed``, ``matching.rebase_intervals``, ``slide.inside_ratio``,
``slide.estimate_slide``, ``profile.CoverageProfile.from_records``, ``index.ViewIndex`` (``add_function``,
``covered_by_profile``, ``outside``, ``function_rows``, ``frontier``, ``unresolved_covered``, ``touched``,
``universe``), ``algebra.evaluate``, ``algebra.format_expression``, ``exporters.summarize`` and
``exporters.sorted_rows``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..envelope import MAX_SAFE_INTEGER
from ..errors import AnalysisError, InputError, LimitExceededError, UnsupportedBinaryError
from .base import (
    BN_ANALYSIS,
    PATH_SCHEMA,
    RAW_BYTES,
    SAFE_INTEGER,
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

PLUGIN_ID = "coverage-explorer"
PACKAGE = "coverage_explorer"

MAX_U64 = (1 << 64) - 1
#: The core's coverage formats (coverage_explorer.core.models.FORMATS).
FORMATS = ("drcov", "module+offset", "address-list")
#: Loader formats that are executables, never coverage files.
EXECUTABLE_FORMATS = ("pe", "mz", "elf", "macho", "macho_fat")
#: matching.MATCH_* values as output enumerations.
MATCH_REASONS = {"pe-header": "pe_header", "name": "name", "stem": "stem", "size": "size"}

# Bounds of the caller-supplied analysis: sized for what a model can relay, far below the core's limits.
MAX_FUNCTIONS = 20_000
MAX_BLOCKS_PER_FUNCTION = 20_000  # bn_cfg returns at most 20000 blocks per answer
MAX_EDGES_PER_FUNCTION = 40_000
MAX_TOTAL_BLOCKS = 200_000
MAX_TOTAL_EDGES = 400_000
MAX_RECORDS = 100_000
#: Largest supplied basic block (no real basic block comes near 4 GiB).  With MAX_TOTAL_BLOCKS this keeps every
#: byte total the tools report below 2**53, so it stays an exact JSON number.
MAX_BLOCK_SIZE = 1 << 32
MAX_NAME_CHARS = 1024
#: Matched coverage modules listed in a coverage summary (more are counted, not listed).
MAX_LISTED_MODULES = 64
#: Uncovered successors listed per frontier entry (a jump table may have many).
MAX_LISTED_SUCCESSORS = 64
#: Covered blocks ending in an unresolved branch listed by find_frontier.
MAX_LISTED_UNRESOLVED = 256
#: Candidate modules named when no coverage module matches the binary.
MAX_CANDIDATES = 20
#: Coverage files compute_set combines (the loader allows four files per call).
SET_ARGUMENTS = (("a_path", "A"), ("b_path", "B"), ("c_path", "C"), ("d_path", "D"))
MAX_EXPRESSION_CHARS = 4096  # algebra.MAX_EXPRESSION_LENGTH

# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
INT = {"type": "integer", "minimum": 0}
INT_OR_NULL = {"type": ["integer", "null"], "minimum": 0}
TEXT_OR_NULL = {"type": ["string", "null"]}


def _page_schema(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {
            "items": {"type": "array", "items": item},
            "total": INT,
            "offset": INT,
            "limit": INT,
            "returned": INT,
            "truncated": {"type": "boolean"},
            "next_offset": INT_OR_NULL,
        },
    }


def _object(properties: Dict[str, Any]) -> Dict[str, Any]:
    return {"type": "object", "required": list(properties), "properties": properties}


SOURCE_FORMAT_SCHEMA = {
    "type": "string",
    "enum": list(FORMATS),
    "description": "Coverage format of the file: drcov, module+offset or address-list; default: detected from "
    "the contents.",
}
STRICT_SCHEMA = {
    "type": "boolean",
    "default": False,
    "description": "Fail on a truncated drcov block table or malformed lines instead of reading what is "
    "readable with a warning (default false).",
}
MODULE_ID_SCHEMA = {
    "type": "integer",
    "minimum": 0,
    "maximum": 0xFFFFFFFF,
    "description": "Id of the coverage module (drcov module table id, or the module+offset module number) that "
    "is the analysed binary. Use it when no module matches automatically (the error lists candidates) or to "
    "override the automatic match. Ignored for address lists and records.",
}
RUNTIME_BASE_SCHEMA = address_schema(
    "Base address the module had while the addresses were recorded (address lists and records only, which "
    "hold absolute addresses). Default: the addresses are used as they are, or moved by the page-aligned "
    "ASLR slide the plugin estimates when most of them lie outside the analysed code."
)

BINARY_SCHEMA = object_schema(
    {
        "name": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_CHARS,
            "description": "File name of the analysed binary (bn_binary_info 'filename'; a path is reduced to its "
            "file name). Coverage modules are matched by this name.",
        },
        "image_base": address_schema("Image base of the view (bn_binary_info 'image base')."),
        "size": {
            "type": "integer",
            "minimum": 0,
            "maximum": SAFE_INTEGER,
            "description": "Size of the loaded image: SizeOfImage for PE files, else the extent of the segments "
            "without .extern/.synthetic_builtins. Optional (0 = unknown); used to reject other builds and to "
            "match by size. coverage-explorer.match_modules reports SizeOfImage from the file.",
        },
        "pe_timestamp": {
            "type": "integer",
            "minimum": 0,
            "maximum": 0xFFFFFFFF,
            "description": "PE TimeDateStamp of the binary (optional; drcov logs of Windows processes carry it, "
            "and an equal value identifies the build). coverage-explorer.match_modules reports it.",
        },
        "pe_checksum": {
            "type": "integer",
            "minimum": 0,
            "maximum": 0xFFFFFFFF,
            "description": "PE CheckSum of the binary (optional, see pe_timestamp).",
        },
    },
    ["name", "image_base"],
    description="The analysed binary, from bn_binary_info.",
)

BLOCK_SCHEMA = object_schema(
    {
        "start": address_schema("Start address of the basic block."),
        "end": address_schema("End address of the basic block (exclusive)."),
    },
    ["start", "end"],
)
EDGE_SCHEMA = object_schema(
    {
        "source": address_schema("Start address of the block the edge leaves."),
        "target": address_schema("Start address of the block the edge enters."),
    },
    ["source", "target"],
)
FUNCTION_SCHEMA = object_schema(
    {
        "address": address_schema("Start address of the function (bn_functions 'start')."),
        "name": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "Function name from bn_functions (optional; default sub_<address>).",
        },
        "blocks": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_BLOCKS_PER_FUNCTION,
            "description": "The function's native basic blocks: bn_cfg with level 'disasm', one {start, end} per "
            "block.",
            "items": BLOCK_SCHEMA,
        },
        "edges": {
            "type": "array",
            "maxItems": MAX_EDGES_PER_FUNCTION,
            "description": "The function's control-flow edges from the same bn_cfg answer, one {source, target} "
            "pair of block starts per edge. Optional, but find_frontier needs them: a block without outgoing "
            "edges has no successors.",
            "items": EDGE_SCHEMA,
        },
        "unresolved": {
            "type": "array",
            "maxItems": MAX_BLOCKS_PER_FUNCTION,
            "description": "Optional starts of blocks that end in an indirect branch Binary Ninja did not resolve "
            "(their successors are unknown).",
            "items": address_schema("Start address of a block with undetermined outgoing edges."),
        },
    },
    ["address", "blocks"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "binary": BINARY_SCHEMA,
        "functions": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_FUNCTIONS,
            "description": "Analysed functions with their basic blocks and CFG edges: list them with bn_functions, "
            "then call bn_cfg (level 'disasm') for each and copy its blocks and edges. At most "
            f"{MAX_TOTAL_BLOCKS} blocks and {MAX_TOTAL_EDGES} edges in total. Coverage outside the supplied "
            "functions is reported as outside analysed code.",
            "items": FUNCTION_SCHEMA,
        },
    },
    ["binary", "functions"],
    description="Binary Ninja analysis of the binary the coverage was recorded from.",
)

RECORDS_SCHEMA = {
    "type": "array",
    "minItems": 1,
    "maxItems": MAX_RECORDS,
    "description": "Inline coverage instead of a file: absolute addresses that ran (for example from a debugger "
    "or a trace), each with an optional size in bytes (0 or absent: the instruction at the address ran, which "
    "marks its whole block). Give either path or records.",
    "items": object_schema(
        {
            "address": address_schema("Absolute address that ran."),
            "size": {"type": "integer", "minimum": 0, "maximum": 0xFFFFFFFF, "description": "Bytes covered (0 = unknown)."},
        },
        ["address"],
    ),
}
COVERAGE_PATH_SCHEMA = dict(PATH_SCHEMA)
COVERAGE_PATH_SCHEMA["description"] = (
    "Absolute path of the coverage file (drcov log, module+offset text or address list) on the machine that "
    "runs the server; read, never executed; inside BN_ORCH_ALLOWED_ROOTS. Give either path or records."
)

MODULE_ITEM = _object(
    {
        "id": INT,
        "name": TEXT_OR_NULL,
        "path": TEXT_OR_NULL,
        "base": HEX,
        "size": INT_OR_NULL,
        "entry": HEX_OR_NULL,
        "pe_checksum": HEX_OR_NULL,
        "pe_timestamp": INT_OR_NULL,
        "records": INT,
        "sized_records": INT,
        "first_offset": HEX_OR_NULL,
        "end_offset": HEX_OR_NULL,
    }
)

COVERAGE_SUMMARY = _object(
    {
        "source": {"type": "string", "enum": ["file", "records"]},
        "file": TEXT_OR_NULL,
        "format": {"type": "string"},
        "description": {"type": "string"},
        "records": INT,
        "mapped_records": INT,
        "modules": {
            "type": "array",
            "maxItems": MAX_LISTED_MODULES,
            "items": _object({"id": INT, "name": TEXT_OR_NULL, "reason": {
                "type": "string",
                "enum": ["pe_header", "name", "stem", "size", "chosen"],
                "description": "Why this coverage module was matched to the binary: 'pe_header' (PE "
                "TimeDateStamp/CheckSum identity), 'name' (file name), 'stem' (name without extension), 'size' "
                "(unique SizeOfImage) or 'chosen' (selected explicitly with module_id).",
            }}),
        },
        "slide": {"type": ["string", "null"], "pattern": "^[+-]0x[0-9a-f]+$"},
        "profile": _object({"ranges": INT, "points": INT, "bytes": INT_OR_NULL, "max_depth": INT}),
        "outside": _object({"ranges": INT, "bytes": INT_OR_NULL}),
    }
)

TOTALS = _object(
    {"functions": INT, "functions_covered": INT, "blocks": INT, "blocks_covered": INT, "percent": {"type": "number"}}
)

# ---------------------------------------------------------------------------
# core access
# ---------------------------------------------------------------------------

_MODULES = ("errors", "parsers", "pe", "matching", "profile", "index", "slide", "algebra", "exporters")


def _core(ctx: CallContext) -> SimpleNamespace:
    """The core sub-modules this adapter uses, imported lazily (plugin_unavailable when missing)."""
    return SimpleNamespace(**{name: ctx.import_core(PLUGIN_ID, PACKAGE, name) for name in _MODULES})


def _cancellable(core: SimpleNamespace, ctx: CallContext, call: Any, *args: Any, **kwargs: Any) -> Any:
    """Run a core call with ``ctx.should_stop`` as its ``cancelled`` hook.

    The core's ``OperationCancelled`` subclasses ``CoverageExplorerError``; it is turned into the precise
    envelope error (timeout or cancelled) here, before a caller's handler could report it as bad input.
    """
    try:
        return call(*args, cancelled=ctx.should_stop, **kwargs)
    except core.errors.OperationCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise


def _basename(path: str) -> str:
    """OS-independent file name (both separators)."""
    return path.strip().replace("\\", "/").rsplit("/", 1)[-1].strip()


def _hex_or_null(value: int) -> Optional[str]:
    return hex_address(value) if value else None


def _signed_hex(value: int) -> str:
    return f"{value:+#x}"


# ---------------------------------------------------------------------------
# coverage files
# ---------------------------------------------------------------------------


def _parse_file(core: SimpleNamespace, ctx: CallContext, binary: Any, source_format: Optional[str], *,
                base: int = 0, name: str = "", strict: bool = False) -> Any:
    """Parse a loaded coverage file with ``parsers.parse_coverage``; core errors become envelope errors."""
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: it holds no coverage records")
    if binary.format in EXECUTABLE_FORMATS:
        raise UnsupportedBinaryError(
            f"{binary.name} is a {binary.format} executable, not a coverage file (drcov log, module+offset text "
            "or address list)"
        )
    # every record becomes a Python object: a file of tiny lines takes about 47 times its size once parsed
    ctx.require_document(binary, "coverage files")
    parse_error = core.errors.ParseError
    limit_error = core.errors.LimitError
    fmt = source_format
    if fmt is None:
        try:
            fmt = core.parsers.detect_format(binary.data)
        except parse_error as exc:
            raise UnsupportedBinaryError(
                f"{binary.name} is not a coverage file the plugin reads (drcov, module+offset or address list): {exc}"
            ) from None
    try:
        return _cancellable(core, ctx, core.parsers.parse_coverage, binary.data, base=base, name=name,
                            source_format=fmt, strict=strict)
    except limit_error as exc:
        raise LimitExceededError(f"{binary.name} exceeds a limit of the coverage parser: {exc}") from None
    except parse_error as exc:
        raise AnalysisError(f"{binary.name} cannot be parsed as a {fmt} coverage file: {exc}") from None
    except (ValueError, TypeError, OverflowError) as exc:
        # The core's models reject some values its parsers let through (an address list ending at the top of the
        # 64-bit address space builds a module one byte too large); the file is still unusable, not a server fault.
        raise AnalysisError(f"{binary.name} cannot be read as {fmt} coverage: {exc}") from None


def _safe_size(value: int, ctx: CallContext) -> Optional[int]:
    """A size from the coverage file as an exact JSON number; ``None`` (with a warning) above 2**53-1."""
    if value > MAX_SAFE_INTEGER:
        ctx.warn("some coverage modules declare a size above 2**53-1 (a damaged module table); it is reported as null")
        return None
    return value


def _safe_total(value: int, what: str, ctx: CallContext) -> Optional[int]:
    """A byte total summed over coverage records as an exact JSON number; ``None`` (with a warning) above 2**53-1.

    Text drcov records carry sizes up to 2**32-1, so a large hostile file can sum past the JSON-safe range.
    """
    if value > MAX_SAFE_INTEGER:
        ctx.warn(f"the {what} byte total exceeds 2**53-1 (implausibly large record sizes); it is reported as null")
        return None
    return value


def _module_stats(coverage: Any) -> Dict[int, List[int]]:
    """module id -> [records, sized records, lowest offset, highest end offset] (offsets -1 when none)."""
    stats: Dict[int, List[int]] = {module.id: [0, 0, -1, -1] for module in coverage.modules}
    for module_id, offset, size in coverage.blocks:
        entry = stats.setdefault(module_id, [0, 0, -1, -1])
        entry[0] += 1
        if size:
            entry[1] += 1
        if entry[2] < 0 or offset < entry[2]:
            entry[2] = offset
        end = offset + max(size, 1)
        if end > entry[3]:
            entry[3] = end
    return stats


def _offset_or_null(value: int) -> Optional[str]:
    return hex_address(min(value, MAX_U64)) if value >= 0 else None


def _module_item(module: Any, stats: Sequence[int], ctx: CallContext) -> Dict[str, Any]:
    return {
        "id": module.id,
        "name": module.name or None,
        "path": module.path or None,
        "base": hex_address(module.base),
        "size": _safe_size(module.size, ctx),
        "entry": _hex_or_null(module.entry),
        "pe_checksum": _hex_or_null(module.checksum),
        "pe_timestamp": module.timestamp or None,
        "records": stats[0],
        "sized_records": stats[1],
        "first_offset": _offset_or_null(stats[2]),
        "end_offset": _offset_or_null(stats[3]),
    }


def _format_fields(coverage: Any) -> Dict[str, Any]:
    drcov = coverage.source_format == "drcov"
    return {
        "format": coverage.source_format,
        "description": coverage.describe(),
        "drcov_version": coverage.version if drcov else None,
        "drcov_flavor": (coverage.flavor or None) if drcov else None,
        "module_table_version": coverage.module_table_version if drcov else None,
    }


# ---------------------------------------------------------------------------
# coverage-explorer.parse_coverage (raw_bytes)
# ---------------------------------------------------------------------------

PARSE_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "format", "description", "drcov_version", "drcov_flavor", "module_table_version",
                 "records", "modules"],
    "properties": {
        "file": _object({"name": {"type": "string"}, "size": INT}),
        "format": {"type": "string", "enum": list(FORMATS)},
        "description": {"type": "string"},
        "drcov_version": INT_OR_NULL,
        "drcov_flavor": TEXT_OR_NULL,
        "module_table_version": INT_OR_NULL,
        "records": _object({"total": INT, "sized": INT, "unsized": INT, "bytes": INT_OR_NULL,
                            "modules_with_records": INT}),
        "modules": _page_schema(MODULE_ITEM),
    },
}


def _parse_coverage(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _core(ctx)
    binary = ctx.binary
    base = parse_address(args["base"], "base") if "base" in args else 0
    coverage = _parse_file(core, ctx, binary, args.get("source_format"), base=base, name=binary.name,
                           strict=args["strict"])
    ctx.check()
    if "base" in args and coverage.source_format != "address-list":
        ctx.warn(f"base applies to address lists only; it was ignored for this {coverage.source_format} file")
    stats = _module_stats(coverage)
    modules = [_module_item(module, stats[module.id], ctx) for module in coverage.modules]
    if args["order"] == "records":
        modules.sort(key=lambda item: (-item["records"], item["id"]))
    sized = sum(1 for block in coverage.blocks if block.size)
    if not coverage.blocks:
        ctx.warn(f"{binary.name} is a {coverage.source_format} coverage file without any usable record")
    data = {
        "file": {"name": binary.name, "size": binary.size},
        **_format_fields(coverage),
        "records": {
            "total": len(coverage.blocks),
            "sized": sized,
            "unsized": len(coverage.blocks) - sized,
            "bytes": _safe_total(sum(block.size for block in coverage.blocks), "record", ctx),
            "modules_with_records": sum(1 for item in modules if item["records"]),
        },
        "modules": ctx.page(modules, args["offset"], args["limit"]),
    }
    return ToolResult(data, warnings=list(coverage.warnings))


# ---------------------------------------------------------------------------
# coverage-explorer.match_modules (raw_bytes)
# ---------------------------------------------------------------------------

MATCH_ITEM = _object(
    {
        "id": INT,
        "name": TEXT_OR_NULL,
        "path": TEXT_OR_NULL,
        "size": INT_OR_NULL,
        "records": INT,
        "status": {"type": "string", "enum": ["matched", "rejected", "unmatched", "address_list"]},
        "reason": {"type": ["string", "null"], "enum": ["pe_header", "name", "stem", "size", None]},
        "rejection": TEXT_OR_NULL,
        "mapped": {
            "type": ["object", "null"],
            "required": ["start", "end", "records"],
            "properties": {"start": HEX, "end": HEX, "records": INT},
        },
    }
)

MATCH_DATA_SCHEMA = {
    "type": "object",
    "required": ["binary", "coverage", "matched_modules", "mapped_records", "modules"],
    "properties": {
        "binary": _object(
            {
                "name": {"type": "string"},
                "format": {"type": "string"},
                "image_base": HEX,
                "size": INT,
                "pe_timestamp": INT_OR_NULL,
                "pe_checksum": HEX_OR_NULL,
                "pe_machine": HEX_OR_NULL,
            }
        ),
        "coverage": _object({"file": {"type": "string"}, "format": {"type": "string"},
                             "description": {"type": "string"}, "modules": INT, "records": INT}),
        "matched_modules": INT,
        "mapped_records": INT,
        "modules": _page_schema(MATCH_ITEM),
    },
}


def _binary_module(core: SimpleNamespace, binary: Any, args: Dict[str, Any], ctx: CallContext) -> Tuple[Any, Dict[str, Any]]:
    """The analysed binary as a core ``Module`` (id 0), with its PE identity when it is a PE image."""
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty; binary_path must name the analysed binary")
    header = None
    if binary.format == "pe":
        try:
            header = core.pe.parse_pe_header(binary.data)
        except core.errors.ParseError as exc:
            raise AnalysisError(f"{binary.name} has a PE signature but its header cannot be read: {exc}") from None
    else:
        ctx.warn(
            f"{binary.name} is not a PE image ({binary.format}): without Binary Ninja's segments its size and build "
            "identity are unknown, so modules are matched by name only (pass image_base and image_size to refine)"
        )
    base = parse_address(args["image_base"], "image_base") if "image_base" in args else (
        header.image_base if header is not None else 0)
    size = args["image_size"] if "image_size" in args else (header.size_of_image if header is not None else 0)
    size = min(size, MAX_U64 + 1 - base)
    module = core.matching.Module(
        0, binary.name, base, size, binary.name,
        checksum=header.checksum if header is not None else 0,
        timestamp=header.timestamp if header is not None else 0,
    )
    described = {
        "name": binary.name,
        "format": binary.format,
        "image_base": hex_address(base),
        "size": size,
        "pe_timestamp": header.timestamp if header is not None else None,
        "pe_checksum": hex_address(header.checksum) if header is not None else None,
        "pe_machine": hex_address(header.machine) if header is not None else None,
    }
    return module, described


def _match_modules(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _core(ctx)
    coverage_file = ctx.binary
    binary = ctx.load(args["binary_path"])
    target, described = _binary_module(core, binary, args, ctx)
    coverage = _parse_file(core, ctx, coverage_file, args.get("source_format"), name=binary.name,
                           strict=args["strict"])
    ctx.check()
    stats = _module_stats(coverage)
    items: List[Dict[str, Any]] = []
    mapped_total = matched = 0
    if coverage.source_format == "address-list":
        ctx.warn(
            "an address list names no module: its records are absolute addresses, matched by address (use "
            "coverage-explorer.compute_coverage, which also estimates an ASLR slide)"
        )
        for module in coverage.modules:
            items.append(_match_item(module, stats[module.id], "address_list", None, None, None, ctx))
    else:
        result = core.matching.match_modules_detailed(coverage.modules, [target])
        for message in result.warnings:
            ctx.warn(message)
        for module in coverage.modules:
            mapped = None
            if module.id in result.mapping:
                intervals = core.matching.rebase_intervals(
                    coverage.blocks_for(module.id), {module.id: 0}, {0: target.base}
                )
                if intervals:
                    mapped = {
                        "start": hex_address(min(start for start, _ in intervals)),
                        "end": hex_address(min(max(end for _, end in intervals), MAX_U64)),
                        "records": len(intervals),
                    }
                    mapped_total += len(intervals)
                matched += 1
                status, reason = "matched", MATCH_REASONS.get(result.reasons.get(module.id, ""), None)
            elif module.id in result.rejected:
                status, reason = "rejected", None
            else:
                status, reason = "unmatched", None
            items.append(_match_item(module, stats[module.id], status, reason, result.rejected.get(module.id), mapped,
                                     ctx))
        if not matched:
            ctx.warn(
                f"none of the {len(coverage.modules)} coverage modules matches {binary.name} by PE header, name, "
                "stem or size; pass module_id to compute_coverage to map one explicitly"
            )
    items.sort(key=lambda item: (item["status"] != "matched", -item["records"], item["id"]))
    data = {
        "binary": described,
        "coverage": {
            "file": coverage_file.name,
            "format": coverage.source_format,
            "description": coverage.describe(),
            "modules": len(coverage.modules),
            "records": len(coverage.blocks),
        },
        "matched_modules": matched,
        "mapped_records": mapped_total,
        "modules": ctx.page(items, args["offset"], args["limit"]),
    }
    return ToolResult(data, warnings=list(coverage.warnings))


def _match_item(module: Any, stats: Sequence[int], status: str, reason: Optional[str], rejection: Optional[str],
                mapped: Optional[Dict[str, Any]], ctx: CallContext) -> Dict[str, Any]:
    return {
        "id": module.id,
        "name": module.name or None,
        "path": module.path or None,
        "size": _safe_size(module.size, ctx),
        "records": stats[0],
        "status": status,
        "reason": reason,
        "rejection": rejection,
        "mapped": mapped,
    }


# ---------------------------------------------------------------------------
# bn_analysis: the supplied analysis and mapping coverage onto it
# ---------------------------------------------------------------------------


def _build_index(core: SimpleNamespace, analysis: Dict[str, Any], ctx: CallContext) -> Any:
    """A ``ViewIndex`` of the supplied functions, blocks and edges (validated, with JSON paths in errors)."""
    index = core.index.ViewIndex()
    total_blocks = total_edges = 0
    starts: set = set()
    pending_edges: List[Tuple[int, int]] = []
    for position, function in enumerate(analysis["functions"]):
        where = f"$.analysis.functions[{position}]"
        start = parse_address(function["address"], f"{where}.address")
        blocks = []
        for block_position, block in enumerate(function["blocks"]):
            low = parse_address(block["start"], f"{where}.blocks[{block_position}].start")
            high = parse_address(block["end"], f"{where}.blocks[{block_position}].end")
            if high < low:
                raise InputError(
                    f"{where}.blocks[{block_position}] ends at {hex_address(high)}, before its start {hex_address(low)}"
                )
            if high - low > MAX_BLOCK_SIZE:
                raise InputError(
                    f"{where}.blocks[{block_position}] spans {high - low:#x} bytes; a basic block is at most "
                    f"{MAX_BLOCK_SIZE:#x} bytes (copy start and end from bn_cfg)"
                )
            blocks.append((low, high))
        edges = [
            (parse_address(edge["source"], f"{where}.edges[{edge_position}].source"),
             parse_address(edge["target"], f"{where}.edges[{edge_position}].target"))
            for edge_position, edge in enumerate(function.get("edges", []))
        ]
        unresolved = [parse_address(item, f"{where}.unresolved[{item_position}]")
                      for item_position, item in enumerate(function.get("unresolved", []))]
        total_blocks += len(blocks)
        total_edges += len(edges)
        if total_blocks > MAX_TOTAL_BLOCKS or total_edges > MAX_TOTAL_EDGES:
            raise LimitExceededError(
                f"the supplied analysis holds more than {MAX_TOTAL_BLOCKS} basic blocks or {MAX_TOTAL_EDGES} edges; "
                "split it into several calls (for example by address range)",
                details={"max_blocks": MAX_TOTAL_BLOCKS, "max_edges": MAX_TOTAL_EDGES},
            )
        name = function.get("name") or f"sub_{start:x}"
        index.add_function(start, name, blocks, edges, unresolved=unresolved)
        starts.update(low for low, _ in blocks)
        pending_edges.extend(edges)
        if position % 1024 == 1023:
            ctx.check()
    dangling = sum(1 for source, target in pending_edges if source not in starts or target not in starts)
    if dangling:
        ctx.warn(
            f"{dangling} of the supplied CFG edges join addresses that are not supplied block starts; the frontier "
            "only follows edges between supplied blocks"
        )
    return index


def _target_module(core: SimpleNamespace, binary: Dict[str, Any]) -> Any:
    name = _basename(binary["name"]) or binary["name"]
    base = parse_address(binary["image_base"], "$.analysis.binary.image_base")
    size = min(binary.get("size", 0), MAX_U64 + 1 - base)
    return core.matching.Module(
        0, name, base, size, name, checksum=binary.get("pe_checksum", 0), timestamp=binary.get("pe_timestamp", 0)
    )


def _shift_intervals(intervals: List[Tuple[int, int]], delta: int) -> List[Tuple[int, int]]:
    moved = []
    for start, end in intervals:
        low, high = start + delta, end + delta
        if 0 <= low <= MAX_U64:
            moved.append((low, min(high, MAX_U64 + 1)))
    return moved


def _candidates_text(coverage: Any) -> str:
    counts = coverage.block_counts()
    ranked = sorted(coverage.modules, key=lambda module: (-counts.get(module.id, 0), module.id))[:MAX_CANDIDATES]
    return "; ".join(f"{module.id}: {module.name or module.path or 'unnamed'} ({counts.get(module.id, 0)} records)"
                     for module in ranked)


def _module_intervals(core: SimpleNamespace, coverage: Any, target: Any, module_id: Optional[int],
                      label: str, ctx: CallContext) -> Tuple[List[Tuple[int, int]], List[Dict[str, Any]]]:
    """Records of the coverage module(s) that are the binary, rebased onto its image base."""
    if module_id is not None:
        if coverage.module_by_id(module_id) is None:
            known = ", ".join(str(module.id) for module in coverage.modules[:MAX_CANDIDATES]) or "none"
            raise InputError(f"{label} has no coverage module with id {module_id} (ids: {known})")
        mapping, reasons = {module_id: target.id}, {module_id: "chosen"}
    else:
        result = core.matching.match_modules_detailed(coverage.modules, [target])
        for message in result.warnings:
            ctx.warn(message)
        mapping, reasons = dict(result.mapping), {key: MATCH_REASONS.get(value, value)
                                                  for key, value in result.reasons.items()}
        if not mapping:
            detail = f" ({'; '.join(result.rejected.values())})" if result.rejected else ""
            raise InputError(
                f"none of the {len(coverage.modules)} modules in {label} matches {target.name} by PE header, name, "
                f"stem or size{detail}; pass module_id to choose one. Candidates: {_candidates_text(coverage)}"
            )
    intervals = core.matching.rebase_intervals(coverage.blocks, mapping, {target.id: target.base}, keep_unsized=True)
    matched = [{"id": module.id, "name": module.name or module.path or None, "reason": reasons[module.id]}
               for module in coverage.modules if module.id in mapping]
    if len(matched) > MAX_LISTED_MODULES:
        ctx.warn(f"{len(matched)} coverage modules map onto the binary; the first {MAX_LISTED_MODULES} are listed")
    return intervals, matched[:MAX_LISTED_MODULES]


def _map_coverage(core: SimpleNamespace, ctx: CallContext, index: Any, target: Any, args: Dict[str, Any],
                  binary: Any = None, label: Optional[str] = None) -> Tuple[Any, frozenset, Dict[str, Any]]:
    """Coverage profile and covered block starts, as ``bn_adapter._map`` computes them (without prompts).

    The coverage comes from ``binary`` (a loaded coverage file) or, without one, from ``args["records"]``.
    """
    module_id = args.get("module_id")
    runtime_base = parse_address(args["runtime_base"], "runtime_base") if "runtime_base" in args else None
    matched: List[Dict[str, Any]] = []
    if binary is not None:
        label = label or binary.name
        coverage = _parse_file(core, ctx, binary, args.get("source_format"), base=0, name=target.path,
                               strict=args.get("strict", False))
        for message in coverage.warnings:
            ctx.warn(f"{label}: {message}")
        if not coverage.blocks:
            raise AnalysisError(f"{label} contains no usable coverage records")
        source, fmt, description, records = "file", coverage.source_format, coverage.describe(), len(coverage.blocks)
        absolute = fmt == "address-list"
        if absolute:  # parsed with base 0: the records hold the addresses as written
            intervals = core.matching.rebase_intervals(coverage.blocks, {0: 0}, {0: 0}, keep_unsized=True)
        else:
            intervals, matched = _module_intervals(core, coverage, target, module_id, label, ctx)
    else:
        label = "the supplied records"
        intervals = []
        for item in args["records"]:
            start = parse_address(item["address"], "records[].address")
            size = item.get("size", 0)
            intervals.append((start, min(start + size, MAX_U64 + 1)) if size else (start, start))
        source, fmt, description, records, absolute = "records", "records", "inline absolute addresses", len(intervals), True
    if absolute and module_id is not None:
        ctx.warn("module_id applies to drcov and module+offset coverage only; it was ignored")
    if not absolute and runtime_base is not None:
        ctx.warn("runtime_base applies to address lists and records only; it was ignored")
    ctx.check()
    slide = None
    if absolute:
        starts = [start for start, _ in intervals]
        blocks = index.blocks_map()
        delta = 0
        if runtime_base is not None:
            delta = target.base - runtime_base
        elif intervals and core.slide.inside_ratio(starts, blocks) < 0.5:
            estimate = core.slide.estimate_slide(starts, sorted(index.block_starts()), blocks)
            if estimate is not None:
                delta = estimate.delta
                recorded = target.base - delta
                recorded_text = hex_address(recorded) if 0 <= recorded <= MAX_U64 else _signed_hex(recorded)
                ctx.warn(
                    f"the addresses of {label} were recorded with the module at {recorded_text}, not at the image "
                    f"base {hex_address(target.base)}; they were moved by {_signed_hex(delta)} "
                    f"({estimate.score:.0%} of them then fall inside analysed code, {estimate.baseline:.0%} before)"
                )
            else:
                ctx.warn(
                    f"most addresses of {label} lie outside the supplied analysed code and no page-aligned slide fits; "
                    "pass runtime_base if the module was loaded elsewhere while they were recorded"
                )
        if delta:
            intervals = _shift_intervals(intervals, delta)
            slide = _signed_hex(delta)
    profile = core.profile.CoverageProfile.from_records(intervals)
    covered = frozenset(index.covered_by_profile(profile))
    ctx.check()
    if not covered:
        hint = ("the addresses were probably recorded at another base address (pass runtime_base) or for another "
                "module") if absolute else "the coverage was probably recorded for another build of the module"
        raise InputError(
            f"none of the {len(intervals)} coverage records of {label} falls inside a supplied basic block; {hint}"
        )
    outside = index.outside(profile)
    summary = {
        "source": source,
        "file": binary.name if binary is not None else None,
        "format": fmt,
        "description": description,
        "records": records,
        "mapped_records": len(intervals),
        "modules": matched,
        "slide": slide,
        "profile": {
            "ranges": profile.range_count,
            "points": profile.point_count,
            "bytes": _safe_total(profile.covered_size(), f"covered ({label})", ctx),
            "max_depth": profile.max_depth(),
        },
        "outside": {"ranges": len(outside),
                    "bytes": _safe_total(sum(end - start for start, end in outside), f"outside ({label})", ctx)},
    }
    if outside:
        ctx.warn(
            f"{len(outside)} covered address ranges of {label} lie in no supplied basic block (code Binary Ninja did "
            "not analyse, or functions missing from the supplied data)"
        )
    return profile, covered, summary


def _coverage_input(args: Dict[str, Any], ctx: CallContext) -> Any:
    """The loaded coverage file, or ``None`` for inline records; exactly one of them must be given."""
    has_path, has_records = "path" in args, "records" in args
    if has_path == has_records:
        raise InputError("give the coverage either as path (a coverage file) or as records (inline addresses), "
                         "not both and not neither")
    return ctx.binary if has_path else None


def _coverage_arguments() -> Dict[str, Any]:
    return {
        "path": COVERAGE_PATH_SCHEMA,
        "records": RECORDS_SCHEMA,
        "source_format": SOURCE_FORMAT_SCHEMA,
        "strict": STRICT_SCHEMA,
        "module_id": MODULE_ID_SCHEMA,
        "runtime_base": RUNTIME_BASE_SCHEMA,
    }


# ---------------------------------------------------------------------------
# coverage-explorer.compute_coverage (bn_analysis)
# ---------------------------------------------------------------------------

ROW_ITEM = _object(
    {
        "address": HEX,
        "name": {"type": "string"},
        "blocks": INT,
        "blocks_covered": INT,
        "percent": {"type": "number", "minimum": 0, "maximum": 100},
        "bytes": INT,
        "bytes_covered": INT,
        "partial_blocks": INT,
        "hits": INT,
    }
)

REPORT_DATA_SCHEMA = {
    "type": "object",
    "required": ["coverage", "totals", "order", "functions"],
    "properties": {
        "coverage": COVERAGE_SUMMARY,
        "totals": TOTALS,
        "order": {"type": "string", "enum": ["coverage", "address"]},
        "functions": _page_schema(ROW_ITEM),
    },
}


def _compute_coverage(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = _coverage_input(args, ctx)
    core = _core(ctx)
    analysis = args["analysis"]
    index = _build_index(core, analysis, ctx)
    target = _target_module(core, analysis["binary"])
    profile, covered, summary = _map_coverage(core, ctx, index, target, args, binary)
    rows = _cancellable(core, ctx, index.function_rows, covered, profile=profile)
    totals = core.exporters.summarize(rows, blocks=index.block_count, blocks_covered=len(covered))
    ordered = core.exporters.sorted_rows(rows, args["order"])
    if args["touched_only"]:
        ordered = [row for row in ordered if row.coverage.covered_blocks]
    items = [
        {
            "address": hex_address(row.address),
            "name": row.name,
            "blocks": row.coverage.total_blocks,
            "blocks_covered": row.coverage.covered_blocks,
            "percent": round(row.coverage.pct, 2),
            "bytes": row.detail.bytes_total,
            "bytes_covered": row.detail.bytes_covered,
            "partial_blocks": row.detail.partial_blocks,
            "hits": row.detail.hits or 0,
        }
        for row in ordered
    ]
    return {
        "coverage": summary,
        "totals": dict(totals),
        "order": args["order"],
        "functions": ctx.page(items, args["offset"], args["limit"]),
    }


# ---------------------------------------------------------------------------
# coverage-explorer.find_frontier (bn_analysis)
# ---------------------------------------------------------------------------

FRONTIER_ITEM = _object(
    {
        "block": HEX,
        "block_end": HEX_OR_NULL,
        "function": HEX,
        "function_name": TEXT_OR_NULL,
        "uncovered_successors": {"type": "array", "maxItems": MAX_LISTED_SUCCESSORS, "items": HEX},
        "successor_count": INT,
        "reachable": {"type": "array", "maxItems": MAX_LISTED_SUCCESSORS, "items": INT,
                      "description": "For each uncovered successor, the number of uncovered blocks reachable "
                      "through it; aligned index-for-index with uncovered_successors."},
        "behind": INT_OR_NULL,
    }
)

FRONTIER_DATA_SCHEMA = {
    "type": "object",
    "required": ["coverage", "totals", "order", "frontier", "unresolved"],
    "properties": {
        "coverage": COVERAGE_SUMMARY,
        "totals": _object({"blocks": INT, "blocks_covered": INT, "frontier_blocks": INT, "frontier_edges": INT,
                           "unresolved_covered": INT}),
        "order": {"type": "string", "enum": ["reach", "address"]},
        "frontier": _page_schema(FRONTIER_ITEM),
        "unresolved": {
            "type": "array",
            "maxItems": MAX_LISTED_UNRESOLVED,
            "items": _object({"block": HEX, "function": HEX, "function_name": TEXT_OR_NULL}),
        },
    },
}


def _find_frontier(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = _coverage_input(args, ctx)
    core = _core(ctx)
    analysis = args["analysis"]
    index = _build_index(core, analysis, ctx)
    target = _target_module(core, analysis["binary"])
    _, covered, summary = _map_coverage(core, ctx, index, target, args, binary)
    entries = _cancellable(core, ctx, index.frontier, covered, reach=True)  # sorted by block address
    ctx.check()
    if args["order"] == "reach":  # the order of the plugin's frontier report: most uncovered code behind first
        entries = sorted(entries, key=lambda entry: (-(entry.behind if entry.behind is not None else -1),
                                                     entry.block, entry.function))
    if any(entry.behind is None for entry in entries):
        ctx.warn("the reach estimate stopped at the plugin's visit budget; some entries have behind = null")
    items = []
    edges = 0
    cut = False
    for entry in entries:
        successors = list(entry.uncovered_successors)
        edges += len(successors)
        cut = cut or len(successors) > MAX_LISTED_SUCCESSORS
        end = index.block_end(entry.block)
        items.append({
            "block": hex_address(entry.block),
            "block_end": hex_address(min(end, MAX_U64)) if end is not None else None,
            "function": hex_address(entry.function),
            "function_name": entry.function_name or None,
            "uncovered_successors": [hex_address(item) for item in successors[:MAX_LISTED_SUCCESSORS]],
            "successor_count": len(successors),
            "reachable": list(entry.reachable[:MAX_LISTED_SUCCESSORS]),
            "behind": entry.behind,
        })
    if cut:
        ctx.mark_truncated(f"frontier entries list at most {MAX_LISTED_SUCCESSORS} uncovered successors each "
                           "(successor_count has the full number)")
    if not entries:
        ctx.warn("no covered block has an uncovered successor in the supplied CFG edges; blocks without supplied "
                 "edges have no successors, so missing edges hide frontier blocks")
    unresolved = index.unresolved_covered(covered)
    if len(unresolved) > MAX_LISTED_UNRESOLVED:
        ctx.mark_truncated(f"{len(unresolved)} covered blocks end in an unresolved branch; the first "
                           f"{MAX_LISTED_UNRESOLVED} are listed")
    return {
        "coverage": summary,
        "totals": {
            "blocks": index.block_count,
            "blocks_covered": len(covered),
            "frontier_blocks": len(entries),
            "frontier_edges": edges,
            "unresolved_covered": len(unresolved),
        },
        "order": args["order"],
        "frontier": ctx.page(items, args["offset"], args["limit"]),
        "unresolved": [
            {"block": hex_address(block), "function": hex_address(function), "function_name": name or None}
            for block, function, name in unresolved[:MAX_LISTED_UNRESOLVED]
        ],
    }


# ---------------------------------------------------------------------------
# coverage-explorer.compute_set (bn_analysis)
# ---------------------------------------------------------------------------

SET_DATA_SCHEMA = {
    "type": "object",
    "required": ["expression", "sets", "result", "blocks"],
    "properties": {
        "expression": {"type": "string"},
        "sets": {
            "type": "array",
            "maxItems": len(SET_ARGUMENTS),
            "items": _object({"name": {"type": "string"}, "coverage": COVERAGE_SUMMARY, "blocks": INT}),
        },
        "result": _object({"blocks": INT, "bytes": INT, "functions_touched": INT, "universe_blocks": INT}),
        "blocks": _page_schema(_object({"start": HEX, "end": HEX, "function": HEX, "function_name": TEXT_OR_NULL})),
    },
}


def _compute_set(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx)
    analysis = args["analysis"]
    index = _build_index(core, analysis, ctx)
    target = _target_module(core, analysis["binary"])
    sets: Dict[str, frozenset] = {}
    described = []
    for argument, set_name in SET_ARGUMENTS:
        if argument not in args:
            continue
        coverage_file = ctx.load(args[argument])
        _, covered, summary = _map_coverage(core, ctx, index, target, args, coverage_file,
                                            label=f"set {set_name} ({coverage_file.name})")
        sets[set_name] = covered
        described.append({"name": set_name, "coverage": summary, "blocks": len(covered)})
    algebra = core.algebra
    try:
        expression = algebra.format_expression(args["expression"])
        result = algebra.evaluate(args["expression"], sets, universe=index.universe(), touched=index.touched,
                                  cancelled=ctx.should_stop)
    except core.errors.OperationCancelled:  # a subclass of CoverageExplorerError: a timeout, not a bad expression
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except core.errors.CoverageExplorerError as exc:  # ExpressionError, UnknownSetError, EvaluationError
        raise InputError(f"the expression {args['expression']!r} cannot be evaluated: {exc}") from None
    ctx.check()
    blocks = []
    functions = set()
    total_bytes = 0
    for start in sorted(result):
        end = index.block_end(start)
        owners = index.owners(start)
        function = owners[0] if owners else start
        functions.update(owners)
        info = index.function(function)
        total_bytes += end - start
        blocks.append({
            "start": hex_address(start),
            "end": hex_address(min(end, MAX_U64)),
            "function": hex_address(function),
            "function_name": (info.name or None) if info is not None else None,
        })
    if not blocks:
        ctx.warn(f"the expression {expression} selects no basic block of the supplied analysis")
    return {
        "expression": expression,
        "sets": described,
        "result": {"blocks": len(blocks), "bytes": total_bytes, "functions_touched": len(functions),
                   "universe_blocks": index.block_count},
        "blocks": ctx.page(blocks, args["offset"], args["limit"]),
    }


# ---------------------------------------------------------------------------
# tool specifications
# ---------------------------------------------------------------------------

BN_SOURCES = ["bn_binary_info", "bn_functions", "bn_cfg"]

TOOLS = [
    define_tool(
        name="coverage-explorer.parse_coverage",
        title="Parse a coverage file",
        description=(
            "Parse a code coverage file (DynamoRIO drcov log v2/v3, Lighthouse module+offset text, or an address "
            "list) from its bytes: the detected format, the module table (base, size, PE checksum and timestamp, "
            "records per module, offset span) and record totals. Damaged block tables are read as far as they go, "
            "with warnings."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "source_format": SOURCE_FORMAT_SCHEMA,
                "base": address_schema(
                    "Address lists only: base address of the module the addresses belong to; records are stored "
                    "relative to it and addresses below it are skipped (default 0)."
                ),
                "strict": STRICT_SCHEMA,
                "order": {"type": "string", "enum": ["id", "records"], "default": "id",
                          "description": "Module order: by id (default) or most records first."},
                "offset": offset_schema("Index of the first module to return."),
                "limit": limit_schema(100, 1000, "Most modules to return (default 100)."),
            },
            ["path"],
        ),
        impl=_parse_coverage,
        data_schema=PARSE_DATA_SCHEMA,
    ),
    define_tool(
        name="coverage-explorer.match_modules",
        title="Match coverage modules to a binary",
        description=(
            "Decide which modules of a coverage file are the analysed binary, the way the plugin does before "
            "loading coverage: by PE TimeDateStamp/CheckSum identity, file name, name without extension, or "
            "unique size; other builds are rejected with the reason. Returns the binary's identity read from its "
            "PE header and, per coverage module, the match status and where its records land at the image base."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": COVERAGE_PATH_SCHEMA | {"description": "Absolute path of the coverage file (inside "
                                                "BN_ORCH_ALLOWED_ROOTS); read, never executed."},
                "binary_path": dict(PATH_SCHEMA) | {"description": "Absolute path of the analysed binary (inside "
                                                    "BN_ORCH_ALLOWED_ROOTS); only its PE header is used."},
                "source_format": SOURCE_FORMAT_SCHEMA,
                "strict": STRICT_SCHEMA,
                "image_base": address_schema("Image base to rebase onto; default: the PE ImageBase (0 for "
                                             "non-PE files). Pass Binary Ninja's image base if it differs."),
                "image_size": {"type": "integer", "minimum": 0, "maximum": MAX_SAFE_INTEGER,
                               "description": "Image size; default: the PE SizeOfImage (0 = unknown for non-PE)."},
                "offset": offset_schema("Index of the first coverage module to return."),
                "limit": limit_schema(100, 1000, "Most coverage modules to return (default 100)."),
            },
            ["path", "binary_path"],
        ),
        impl=_match_modules,
        data_schema=MATCH_DATA_SCHEMA,
    ),
    define_tool(
        name="coverage-explorer.compute_coverage",
        title="Compute per-function block coverage",
        description=(
            "Map a coverage file (or inline addresses) onto the basic blocks of the supplied Binary Ninja "
            "analysis and report per-function block and byte coverage with hit counts, plus totals and how much "
            "coverage lies outside analysed code. Modules are matched to the binary as the plugin does; address "
            "lists recorded under ASLR are moved by the estimated page-aligned slide."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=BN_SOURCES,
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                **_coverage_arguments(),
                "order": {"type": "string", "enum": ["coverage", "address"], "default": "coverage",
                          "description": "Row order: touched functions first, most covered first (default), or "
                          "by address."},
                "touched_only": {"type": "boolean", "default": False,
                                 "description": "List only functions with at least one covered block."},
                "offset": offset_schema("Index of the first function row to return."),
                "limit": limit_schema(100, 1000, "Most function rows to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_compute_coverage,
        data_schema=REPORT_DATA_SCHEMA,
    ),
    define_tool(
        name="coverage-explorer.find_frontier",
        title="Find the coverage frontier",
        description=(
            "Find the coverage frontier in the supplied Binary Ninja analysis: covered basic blocks with a CFG "
            "successor that never ran, each with its uncovered successors and how many uncovered blocks lie "
            "behind them (most first), plus covered blocks ending in a branch Binary Ninja did not resolve. These "
            "are the branches where new inputs would reach new code."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=BN_SOURCES,
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                **_coverage_arguments(),
                "order": {"type": "string", "enum": ["reach", "address"], "default": "reach",
                          "description": "Entry order: most uncovered blocks behind first (default), or by address."},
                "offset": offset_schema("Index of the first frontier entry to return."),
                "limit": limit_schema(100, 1000, "Most frontier entries to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_find_frontier,
        data_schema=FRONTIER_DATA_SCHEMA,
    ),
    define_tool(
        name="coverage-explorer.compute_set",
        title="Combine coverage sets with set algebra",
        description=(
            "Map up to four coverage files (sets A-D) onto the supplied Binary Ninja analysis and evaluate a set "
            "expression over their covered blocks: | union, & intersection, - difference, ^ symmetric difference, "
            "~ complement, ALL (every supplied block) and TOUCHED(x) (every block of the functions x touches). "
            "'B - A' is the code only input B reached. Returns the resulting blocks with their functions."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=BN_SOURCES,
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "expression": {"type": "string", "minLength": 1, "maxLength": MAX_EXPRESSION_CHARS,
                               "description": "Set expression over the names A-D, for example 'B - A' or "
                               "'ALL - (A | B)'."},
                "a_path": dict(PATH_SCHEMA) | {"description": "Coverage file of set A (inside BN_ORCH_ALLOWED_ROOTS)."},
                "b_path": dict(PATH_SCHEMA) | {"description": "Coverage file of set B (optional)."},
                "c_path": dict(PATH_SCHEMA) | {"description": "Coverage file of set C (optional)."},
                "d_path": dict(PATH_SCHEMA) | {"description": "Coverage file of set D (optional)."},
                "source_format": SOURCE_FORMAT_SCHEMA | {"description": "Coverage format of every set file; "
                                                         "default: detected per file."},
                "strict": STRICT_SCHEMA,
                "module_id": MODULE_ID_SCHEMA,
                "runtime_base": RUNTIME_BASE_SCHEMA,
                "offset": offset_schema("Index of the first resulting block to return."),
                "limit": limit_schema(200, 2000, "Most resulting blocks to return (default 200)."),
            },
            ["analysis", "expression", "a_path"],
        ),
        impl=_compute_set,
        data_schema=SET_DATA_SCHEMA,
    ),
]
