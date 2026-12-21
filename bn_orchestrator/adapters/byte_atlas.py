"""Adapter for the byte-atlas plugin (Byte Atlas): byte-level entropy tools.

Every analysis of the byte-atlas core works on bytes alone -- block entropy,
high-entropy regions, chi-square randomness, byte classes and byte pairs -- so
the file tools are ``raw_bytes``: they read the file through the secure loader
and feed the same core entry points the plugin feeds from a Binary Ninja view
(``regions.scan_source`` + ``regions.combine_scans`` and
``statistics.randomness`` as in the plugin's region report,
``profile.EntropyProfile`` for its entropy profile and
``renderer.digraph_map_source`` for its byte-pair map; the entropy profile is
filled by ``regions.scan_source`` as the plugin fills its chart).  The plugin's
default source is the raw file, which is what these tools analyse -- as one
piece, which is what the plugin does for a file opened as raw data.  For a
file Binary Ninja parses, the plugin scans each segment/section's file range
separately, so a region it reports never crosses such a boundary, whereas a
region found here may.

What the plugin adds inside Binary Ninja -- placing file offsets at virtual
addresses and checking for overlapping functions -- needs each segment's file
offset (``Segment.data_offset``), which the Binary Ninja MCP server does not
list; that part is therefore not offered (see the manifest note), and no
address is ever guessed from the bytes.  ``byte-atlas.resolve_pixel`` is a
``none`` tool: it maps a pixel of a Hilbert map the plugin drew back to the
source bytes it shows (and back), from the source length alone.
"""

from __future__ import annotations

import collections
import hashlib
from typing import Any, Callable, Dict, List, Tuple

from ..errors import InputError, UnsupportedBinaryError
from .base import (
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
)

PLUGIN_ID = "byte-atlas"
PACKAGE = "byte_atlas"

DEFAULT_BLOCK = 1024  # byte_atlas.core.regions.DEFAULT_BLOCK
MIN_REGION_BLOCK = 64  # the plugin's byteatlas.regionBlockSize minimum
MIN_PROFILE_BLOCK = 16
MAX_BLOCK = 1 << 20  # the plugin's byteatlas.regionBlockSize maximum
DEFAULT_THRESHOLD = 7.2  # byte_atlas.core.regions.DEFAULT_THRESHOLD
MAX_GAP_BLOCKS = 64  # byte_atlas.core.regions.MAX_GAP_BLOCKS
DEFAULT_MAX_REGIONS = 1000  # byte_atlas.core.regions.DEFAULT_LIMIT
MAX_REGIONS = 100_000  # byte_atlas.core.regions.MAX_LIMIT
MAX_WINDOW = 1 << 24  # byte_atlas.core.entropy.MAX_WINDOW (expected_random_entropy accepts at most this length)
DEFAULT_COLUMNS = 64
MAX_COLUMNS = 1024
DEFAULT_PAIR_BUDGET = 64 * 1024 * 1024  # the plugin's byteatlas.maxBytes default
MIN_PAIR_BUDGET = 1024
MAX_PAIR_BUDGET = 1 << 31
TOP_PAIRS = 10  # renderer.digraph_map_source keeps the 10 most frequent pairs
MAX_ORDER = 10  # byte_atlas.core.renderer.MAX_ORDER
DEFAULT_ORDER = 9  # byte_atlas.core.renderer.DEFAULT_ORDER
MAX_SIDE = 1 << MAX_ORDER
MAX_LENGTH = 9007199254740991
#: Bytes the profile scan reads per piece (regions.scan_source ``chunk``); cancellation is checked between pieces.
_PROFILE_PIECE = 1 << 22
#: Bytes counted per step for the entropy of a whole range: counting a 256 MiB range in one call holds the GIL for
#: seconds (CPython's counting loop is C code), freezing the server; one step holds it for a few milliseconds.
_HISTOGRAM_STEP = 1 << 20
CLASS_KEYS = ("zero", "printable", "control", "high", "ff")  # entropy.CLASS_NAMES, as snake_case keys

# -- schema fragments ------------------------------------------------------------------------------------

UNIT = {"type": "number", "minimum": 0, "maximum": 1}
BITS = {"type": "number", "minimum": 0, "maximum": 8}
COUNT = {"type": "integer", "minimum": 0}
PAGE = {"type": "object", "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]}
#: The container formats the secure loader reports (bn_orchestrator.loader.FORMATS); binary.format is always one.
FORMAT_VALUES = ["pe", "mz", "elf", "macho", "macho_fat", "raw", "empty"]
#: The four fixed readings byte_atlas.core.statistics.verdict() returns for a chi-square result.
VERDICT_VALUES = [
    "too short to tell",
    "likely compressed (byte frequencies are not uniform)",
    "too even for random data (a table or counter?)",
    "likely encrypted or random, or LZMA-style compressed (uniform byte frequencies)",
]
FILE = {
    "type": "object",
    "required": ["name", "size", "sha256", "format"],
    "properties": {"name": {"type": "string"}, "size": COUNT, "sha256": {"type": "string"},
                   "format": {"enum": FORMAT_VALUES,
                              "description": "Container format the loader detected from the file header."}},
}
RANGE = {
    "type": "object",
    "required": ["file_offset", "length", "end_offset"],
    "properties": {"file_offset": COUNT, "length": COUNT, "end_offset": COUNT},
}
RANDOMNESS = {
    "type": "object",
    "required": ["bytes_tested", "sampled", "chi_square", "p_value", "serial_correlation", "verdict"],
    "properties": {
        "bytes_tested": COUNT,
        "sampled": {"type": "boolean"},
        "chi_square": {"type": "number", "minimum": 0},
        "p_value": UNIT,
        "serial_correlation": {"type": ["number", "null"], "minimum": -1, "maximum": 1},
        "verdict": {
            "enum": VERDICT_VALUES,
            "description": "A one-line reading of the chi-square result: 'too short to tell' (fewer than 1280 "
            "bytes tested), 'likely compressed ...' (byte frequencies not uniform, p < 0.01), 'too even for "
            "random data ...' (p > 0.99), or 'likely encrypted or random, or LZMA-style compressed ...' "
            "(uniform byte frequencies).",
        },
    },
}


def _range_arguments(subject: str) -> Dict[str, Any]:
    return {
        "file_offset": {"type": "integer", "minimum": 0, "maximum": MAX_LENGTH, "default": 0,
                        "description": f"File offset where the {subject} starts (default 0, the start of the file)."},
        "length": {"type": "integer", "minimum": 1, "maximum": MAX_LENGTH,
                   "description": f"Bytes to {subject} from file_offset (default: up to the end of the file; a "
                   "range running past the end is clipped)."},
    }


# -- shared helpers --------------------------------------------------------------------------------------

def _stopper(ctx: CallContext) -> Callable[[int, int], bool]:
    """A byte-atlas progress callback: returning ``False`` makes the core raise ``Cancelled``."""
    return lambda done, total: not ctx.should_stop()


def _call(ctx: CallContext, errors: Any, what: str, function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run a core function, translating its cancellation and its own error types."""
    try:
        return function(*args, **kwargs)
    except errors.Cancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except errors.ByteAtlasError as exc:  # the core's base class: an argument outside its domain
        raise InputError(f"the byte-atlas core rejected the {what}: {exc}") from None


def _select(args: Dict[str, Any], ctx: CallContext) -> Tuple[int, int]:
    """``(file_offset, length)`` of the requested range of the loaded file."""
    binary = ctx.binary
    if not binary.size:
        raise UnsupportedBinaryError(f"{binary.name} is empty; there are no bytes to analyse",
                                     details={"format": binary.format})
    start = args["file_offset"]
    if start >= binary.size:
        raise InputError(f"file_offset {start} is past the end of {binary.name} ({binary.size} bytes)",
                         details={"file_offset": start, "size": binary.size})
    available = binary.size - start
    length = args.get("length")
    if length is None:
        length = available
    elif length > available:
        ctx.warn(f"the range was clipped to the end of the file: {available} bytes from file offset {start} "
                 f"instead of {length}")
        length = available
    return start, length


def _file(ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    return {"name": binary.name, "size": binary.size, "sha256": binary.sha256, "format": binary.format}


def _range(start: int, length: int) -> Dict[str, int]:
    return {"file_offset": start, "length": length, "end_offset": start + length}


def _randomness(stats: Any) -> Dict[str, Any]:
    return {
        "bytes_tested": stats.size,
        "sampled": stats.sampled,
        "chi_square": stats.chi_square,
        "p_value": stats.p_value,
        "serial_correlation": stats.correlation,
        "verdict": stats.verdict,
    }


def _range_reader(data: bytes, start: int) -> Callable[[int, int], bytes]:
    """A byte-atlas reader whose offset 0 is file offset ``start``."""
    return lambda offset, size: data[start + offset:start + offset + size]


# -- byte-atlas.find_regions -----------------------------------------------------------------------------

REGION = {
    "type": "object",
    "required": ["file_offset", "length", "end_offset", "mean_entropy", "peak_entropy", "randomness"],
    "properties": {
        "file_offset": COUNT, "length": COUNT, "end_offset": COUNT,
        "mean_entropy": BITS, "peak_entropy": BITS, "randomness": RANDOMNESS,
    },
}

REGIONS_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "range", "parameters", "blocks", "exhaustive", "summary", "regions"],
    "properties": {
        "file": FILE,
        "range": RANGE,
        "parameters": {
            "type": "object",
            "required": ["block", "threshold", "threshold_bits_per_byte", "relative", "merge_gap", "max_regions"],
            "properties": {"block": COUNT, "threshold": BITS, "threshold_bits_per_byte": BITS,
                           "relative": {"const": True}, "merge_gap": COUNT, "max_regions": COUNT},
        },
        "blocks": COUNT,
        "exhaustive": {"type": "boolean"},
        "summary": {
            "type": "object",
            "required": ["regions", "high_entropy_bytes", "high_entropy_fraction"],
            "properties": {"regions": COUNT, "high_entropy_bytes": COUNT, "high_entropy_fraction": UNIT},
        },
        "regions": {**PAGE, "properties": {"items": {"type": "array", "items": REGION}}},
    },
}


def _find_regions(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    start, length = _select(args, ctx)
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    regions = ctx.import_core(PLUGIN_ID, PACKAGE, "regions")
    statistics = ctx.import_core(PLUGIN_ID, PACKAGE, "statistics")
    stream = ctx.import_core(PLUGIN_ID, PACKAGE, "stream")
    entropy = ctx.import_core(PLUGIN_ID, PACKAGE, "entropy")
    reader = stream.bytes_reader(ctx.binary.data)
    block, threshold, cap = args["block"], args["threshold"], args["max_regions"]
    # The plugin scans each piece of its source like this (relative scores, refined edges) and combines the scans.
    scan = _call(ctx, errors, "scan parameters", regions.scan_source, reader, length, offset=start, base=start,
                 block=block, threshold=threshold, limit=cap, relative=True, refine=True,
                 merge_gap=args["merge_gap"], progress=_stopper(ctx))
    scan = regions.combine_scans([scan], cap)
    if scan.truncated:
        ctx.mark_truncated(f"more than max_regions ({cap}) high-entropy regions exist; only the first {cap} by "
                           "file offset are listed")
    if length < block:
        ctx.warn(f"the range ({length} bytes) is shorter than one block ({block} bytes), so no region can reach "
                 "the minimum region length; use a smaller block")
    high_bytes = sum(region.length for region in scan.regions)
    page = ctx.page(scan.regions, args["offset"], args["limit"])
    items: List[Dict[str, Any]] = []
    for region in page["items"]:  # randomness only for the regions returned: each test reads up to 4 MiB
        stats = _call(ctx, errors, "region", statistics.randomness, reader, region.start, region.length,
                      progress=_stopper(ctx))
        items.append({
            "file_offset": region.start,
            "length": region.length,
            "end_offset": region.end,
            "mean_entropy": region.mean_entropy,
            "peak_entropy": region.peak_entropy,
            "randomness": _randomness(stats),
        })
    page["items"] = items
    data = {
        "file": _file(ctx),
        "range": _range(start, length),
        "parameters": {
            "block": block,
            "threshold": threshold,
            # what the relative threshold means for a full block, in plain bits per byte (as the plugin reports it)
            "threshold_bits_per_byte": threshold * entropy.expected_random_entropy(block) / 8.0,
            "relative": True,
            "merge_gap": args["merge_gap"],
            "max_regions": cap,
        },
        "blocks": scan.blocks,
        "exhaustive": not scan.truncated,
        "summary": {
            "regions": len(scan.regions),
            "high_entropy_bytes": high_bytes,
            "high_entropy_fraction": high_bytes / length,
        },
        "regions": page,
    }
    return ToolResult(data)


# -- byte-atlas.compute_entropy --------------------------------------------------------------------------

COLUMN = {
    "type": "object",
    "required": ["file_offset", "end_offset", "low", "mean", "high"],
    "properties": {
        "file_offset": COUNT, "end_offset": COUNT,
        "low": {"type": ["number", "null"]}, "mean": {"type": ["number", "null"]}, "high": {"type": ["number", "null"]},
    },
}
CLASS = {"type": "object", "required": ["count", "fraction"], "properties": {"count": COUNT, "fraction": UNIT}}

ENTROPY_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "range", "entropy", "byte_classes", "randomness", "profile"],
    "properties": {
        "file": FILE,
        "range": RANGE,
        "entropy": {
            "type": "object",
            "required": ["bits_per_byte", "max_bits_per_byte", "expected_random_bits_per_byte", "relative_score"],
            "properties": {"bits_per_byte": BITS, "max_bits_per_byte": BITS,
                           "expected_random_bits_per_byte": BITS, "relative_score": BITS},
        },
        "byte_classes": {
            "type": "object",
            "required": list(CLASS_KEYS),
            "properties": {key: CLASS for key in CLASS_KEYS},
        },
        "randomness": RANDOMNESS,
        "profile": {
            "type": "object",
            "required": ["block", "columns"],
            "properties": {"block": COUNT, "columns": {"type": "array", "maxItems": MAX_COLUMNS, "items": COLUMN}},
        },
    },
}


def _round(value: float) -> float:
    return round(value, 4)


def _shannon_entropy(entropy: Any, data: bytes, ctx: CallContext) -> float:
    """``entropy.shannon_entropy(data)``, with the bytes counted in steps (the GIL is released between them and
    the deadline is checked).

    The core's value depends only on the byte counts, summed in exact fixed point, so counting in steps gives the
    identical result; a core without those helpers is simply called on the whole range.
    """
    from_counts = getattr(entropy, "_histogram_entropy", None)
    table = getattr(entropy, "_FixedLog", None)
    if from_counts is None or table is None or len(data) <= _HISTOGRAM_STEP:
        return entropy.shannon_entropy(data)
    counts: "collections.Counter[int]" = collections.Counter()
    for start in range(0, len(data), _HISTOGRAM_STEP):
        ctx.check()
        counts.update(bytes(data[start:start + _HISTOGRAM_STEP]))
    return from_counts(counts.values(), len(data), table())


def _class_histogram(entropy: Any, data: Any, ctx: CallContext) -> Tuple[int, ...]:
    """``entropy.class_histogram(data)``, with the bytes classified and counted in steps (the GIL is released
    between them, the deadline is checked, and no full-size copy of the range is made).

    Each count is a plain sum over the bytes, so summing the counts of the steps gives the identical result.
    """
    if len(data) <= _HISTOGRAM_STEP:
        return tuple(entropy.class_histogram(data))
    totals: List[int] = []
    for start in range(0, len(data), _HISTOGRAM_STEP):
        ctx.check()
        counts = entropy.class_histogram(data[start:start + _HISTOGRAM_STEP])
        totals = [a + b for a, b in zip(totals, counts)] if totals else list(counts)
    return tuple(totals)


def _compute_entropy(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    start, length = _select(args, ctx)
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    entropy = ctx.import_core(PLUGIN_ID, PACKAGE, "entropy")
    profile = ctx.import_core(PLUGIN_ID, PACKAGE, "profile")
    regions = ctx.import_core(PLUGIN_ID, PACKAGE, "regions")
    statistics = ctx.import_core(PLUGIN_ID, PACKAGE, "statistics")
    data = ctx.binary.data
    # a view, not a copy: the range may be as large as the file-size cap
    piece = data if (start, length) == (0, len(data)) else memoryview(data)[start:start + length]
    block, width = args["block"], args["columns"]
    bits = _shannon_entropy(entropy, piece, ctx)
    classes = _class_histogram(entropy, piece, ctx)
    ctx.check()
    chart = profile.EntropyProfile(length, width)
    # The plugin fills its entropy chart from the region scan (relative scores, so a short trailing block is merged
    # into the one before it); the scan reads _PROFILE_PIECE bytes at a time and honours cancellation in between.
    _call(ctx, errors, "profile block", regions.scan_source, _range_reader(data, start), length, block=block,
          threshold=DEFAULT_THRESHOLD, limit=1, relative=True, refine=False, profile=chart, chunk=_PROFILE_PIECE,
          progress=_stopper(ctx))
    stats = _call(ctx, errors, "range", statistics.randomness, _range_reader(data, start), 0, length,
                  progress=_stopper(ctx))
    reference = min(length, MAX_WINDOW)  # the expectation is within 1e-5 of 8.0 long before this length
    columns = []
    for index, column in enumerate(chart.columns()):
        low, mean, high = column if column is not None else (None, None, None)
        columns.append({
            "file_offset": start + -(-index * length // chart.width),
            "end_offset": start + -(-(index + 1) * length // chart.width),
            "low": None if low is None else _round(low),
            "mean": None if mean is None else _round(mean),
            "high": None if high is None else _round(high),
        })
    if chart.width < width:
        ctx.warn(f"the range holds only {length} bytes, so the profile has {chart.width} columns instead of {width}")
    data_out = {
        "file": _file(ctx),
        "range": _range(start, length),
        "entropy": {
            "bits_per_byte": bits,
            "max_bits_per_byte": entropy.max_entropy(length),
            "expected_random_bits_per_byte": entropy.expected_random_entropy(reference),
            # scaled so that uniformly random data of this length scores 8.0 (the plugin's colour scale)
            "relative_score": 8.0 * entropy.relative_entropy(bits, reference),
        },
        "byte_classes": {key: {"count": count, "fraction": count / length} for key, count in zip(CLASS_KEYS, classes)},
        "randomness": _randomness(stats),
        "profile": {"block": block, "columns": columns},
    }
    return ToolResult(data_out)


# -- byte-atlas.compute_byte_pairs -----------------------------------------------------------------------

PAIR = {
    "type": "object",
    "required": ["first", "second", "pair_hex", "count", "fraction"],
    "properties": {"first": {"type": "integer", "minimum": 0, "maximum": 255},
                   "second": {"type": "integer", "minimum": 0, "maximum": 255},
                   "pair_hex": {"type": "string", "pattern": "^[0-9a-f]{4}$"}, "count": COUNT, "fraction": UNIT},
}

PAIRS_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "range", "pairs_counted", "distinct_pairs", "distinct_fraction", "peak_count", "top_pairs",
                 "sampled", "bytes_read", "image"],
    "properties": {
        "file": FILE,
        "range": RANGE,
        "pairs_counted": COUNT,
        "distinct_pairs": {"type": "integer", "minimum": 0, "maximum": 65536},
        "distinct_fraction": UNIT,
        "peak_count": COUNT,
        "top_pairs": {"type": "array", "maxItems": TOP_PAIRS, "items": PAIR},
        "sampled": {"type": "boolean"},
        "bytes_read": COUNT,
        "image": {
            "type": "object",
            "required": ["format", "width", "height", "size", "sha256"],
            "properties": {"format": {"const": "png"}, "width": {"const": 256}, "height": {"const": 256},
                           "size": COUNT, "sha256": {"type": "string"}},
        },
    },
}


def _compute_byte_pairs(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    start, length = _select(args, ctx)
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    renderer = ctx.import_core(PLUGIN_ID, PACKAGE, "renderer")
    budget = args["max_bytes"]
    result = _call(ctx, errors, "byte-pair parameters", renderer.digraph_map_source,
                   _range_reader(ctx.binary.data, start), length, max_bytes=budget, progress=_stopper(ctx))
    if result.sampled:
        ctx.warn(f"the range holds {length} bytes, more than max_bytes ({budget}): pairs were counted in evenly "
                 f"spaced samples ({result.bytes_read} bytes) across the whole range, as the plugin does")
    total = result.pairs
    data = {
        "file": _file(ctx),
        "range": _range(start, length),
        "pairs_counted": total,
        "distinct_pairs": result.distinct,
        "distinct_fraction": result.distinct / 65536,
        "peak_count": result.peak,
        "top_pairs": [
            {"first": first, "second": second, "pair_hex": f"{first:02x}{second:02x}", "count": count,
             "fraction": count / total}
            for first, second, count in result.top  # count > 0 implies total > 0
        ],
        "sampled": result.sampled,
        "bytes_read": result.bytes_read,
        # the plugin's 256 x 256 byte-pair image, described but never returned in bulk
        "image": {"format": "png", "width": 256, "height": 256, "size": len(result.png),
                  "sha256": hashlib.sha256(result.png).hexdigest()},
    }
    return ToolResult(data)


# -- byte-atlas.resolve_pixel ----------------------------------------------------------------------------

PIXEL_DATA_SCHEMA = {
    "type": "object",
    "required": ["layout", "pixel", "source_range", "tile"],
    "properties": {
        "layout": {
            "type": "object",
            "required": ["order", "side", "length", "bytes_per_pixel", "pixels_used", "capacity"],
            "properties": {"order": COUNT, "side": COUNT, "length": COUNT, "bytes_per_pixel": COUNT,
                           "pixels_used": COUNT, "capacity": COUNT},
        },
        "pixel": {"type": "object", "required": ["x", "y"], "properties": {"x": COUNT, "y": COUNT}},
        "source_range": {
            "type": "object",
            "required": ["start", "end", "empty"],
            "properties": {"start": COUNT, "end": COUNT, "empty": {"type": "boolean"}},
        },
        "tile": {
            "type": "object",
            "required": ["x", "y", "size", "start", "end"],
            "properties": {"x": COUNT, "y": COUNT, "size": COUNT, "start": COUNT, "end": COUNT},
        },
    },
}


def _resolve_pixel(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    has_pixel = "x" in args or "y" in args
    has_offset = "source_offset" in args
    if has_pixel == has_offset or (has_pixel and not ("x" in args and "y" in args)):
        raise InputError("give either both x and y (a pixel to resolve) or source_offset (a byte to locate), "
                         "not both and not neither")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    renderer = ctx.import_core(PLUGIN_ID, PACKAGE, "renderer")
    navigation = ctx.import_core(PLUGIN_ID, PACKAGE, "navigation")
    layout = _call(ctx, errors, "map size", renderer.plan_layout, args["length"], args["order"])
    if has_offset:
        x, y = _call(ctx, errors, "source_offset", navigation.pixel_of_offset, layout, args["source_offset"])
    else:
        x, y = args["x"], args["y"]
    begin, end = _call(ctx, errors, "pixel", navigation.pixel_range, layout, x, y)
    if begin >= end:
        ctx.warn(f"pixel ({x}, {y}) is past the end of the data; it shows no bytes (background)")
    grid = navigation.tiles(layout)
    size = grid[0][0].size
    tile = grid[y // size][x // size]
    return {
        "layout": {"order": layout.order, "side": layout.side, "length": layout.length,
                   "bytes_per_pixel": layout.bytes_per_pixel, "pixels_used": layout.pixels_used,
                   "capacity": layout.capacity},
        "pixel": {"x": x, "y": y},
        "source_range": {"start": begin, "end": end, "empty": begin >= end},
        "tile": {"x": tile.x, "y": tile.y, "size": tile.size, "start": tile.start, "end": tile.end},
    }


# -- the tools -------------------------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="byte-atlas.find_regions",
        title="Find high-entropy regions",
        description=(
            "Find the high-entropy (compressed, packed or encrypted) regions of a file, exactly as the Byte Atlas "
            "region report does: block entropies scaled so that random data scores 8.0 at any block size, runs of "
            "blocks at or above the threshold, edges refined to the byte. Each returned region has its file offset, "
            "length, mean and peak entropy, and a chi-square randomness test (p-value, lag-1 serial correlation and "
            "a verdict: likely encrypted/random, likely compressed, too even, or too short to tell). Works on any "
            "file format; the file is scanned as one piece (as the plugin scans a raw file), so a region may cross "
            "a section boundary. The regions are paginated."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                **_range_arguments("scan"),
                "block": {"type": "integer", "minimum": MIN_REGION_BLOCK, "maximum": MAX_BLOCK,
                          "default": DEFAULT_BLOCK,
                          "description": "Block length in bytes whose entropy is compared with the threshold "
                          "(default 1024, the plugin's)."},
                "threshold": {"type": "number", "minimum": 0, "maximum": 8, "default": DEFAULT_THRESHOLD,
                              "description": "Relative score (random data scores 8.0 at any block size) a block "
                              "needs to be high-entropy (default 7.2, the plugin's)."},
                "merge_gap": {"type": "integer", "minimum": 0, "maximum": MAX_GAP_BLOCKS, "default": 0,
                              "description": "Join runs separated by at most this many low-entropy blocks "
                              "(default 0: keep every run separate)."},
                "max_regions": {"type": "integer", "minimum": 1, "maximum": MAX_REGIONS,
                                "default": DEFAULT_MAX_REGIONS,
                                "description": "Most regions the core collects (default 1000); more mark the "
                                "result truncated."},
                # capped: the core never collects more than MAX_REGIONS, and the offset is echoed in the page
                "offset": {**offset_schema("Index of the first region to return."), "maximum": MAX_REGIONS},
                "limit": limit_schema(50, 1000, "Most regions to return (default 50)."),
            },
            ["path"],
        ),
        impl=_find_regions,
        data_schema=REGIONS_DATA_SCHEMA,
    ),
    define_tool(
        name="byte-atlas.compute_entropy",
        title="Compute the entropy profile of a file",
        description=(
            "Compute the entropy of a file or of a byte range: overall Shannon entropy (bits per byte, and scaled "
            "so random data scores 8.0), how many bytes are zero, printable ASCII, control, high (0x80-0xFE) or "
            "0xFF, a chi-square randomness test of the whole range, and an entropy profile -- the range cut into "
            "columns with the lowest, mean and highest block entropy of each (the plugin's entropy chart, as "
            "numbers)."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                **_range_arguments("measure"),
                "block": {"type": "integer", "minimum": MIN_PROFILE_BLOCK, "maximum": MAX_BLOCK,
                          "default": DEFAULT_BLOCK,
                          "description": "Block length in bytes whose entropies make up the profile (default 1024)."},
                "columns": {"type": "integer", "minimum": 1, "maximum": MAX_COLUMNS, "default": DEFAULT_COLUMNS,
                            "description": "Columns of the entropy profile (default 64; fewer when the range is "
                            "shorter)."},
            },
            ["path"],
        ),
        impl=_compute_entropy,
        data_schema=ENTROPY_DATA_SCHEMA,
    ),
    define_tool(
        name="byte-atlas.compute_byte_pairs",
        title="Compute byte-pair statistics of a file",
        description=(
            "Count how often each byte value is directly followed by each other one in a file or byte range, as "
            "the Byte Atlas byte-pair map does: pairs counted, distinct pairs out of 65536, the peak count and the "
            "10 most frequent pairs. Ranges longer than max_bytes are counted in evenly spaced samples. The "
            "plugin's 256 x 256 PNG is described by size and SHA-256 only."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                **_range_arguments("count"),
                "max_bytes": {"type": "integer", "minimum": MIN_PAIR_BUDGET, "maximum": MAX_PAIR_BUDGET,
                              "default": DEFAULT_PAIR_BUDGET,
                              "description": "Longer ranges are sampled down to about this many bytes (default "
                              "64 MiB, the plugin's byteatlas.maxBytes)."},
            },
            ["path"],
        ),
        impl=_compute_byte_pairs,
        data_schema=PAIRS_DATA_SCHEMA,
    ),
    define_tool(
        name="byte-atlas.resolve_pixel",
        title="Resolve a Hilbert map pixel to source bytes",
        description=(
            "Map a pixel of a Byte Atlas Hilbert map to the source bytes it shows, or a source offset to the pixel "
            "showing it, from the map's source length and order alone (the plugin's Go to Pixel and Locate "
            "Address). Returns the map layout (side, bytes per pixel), the pixel, its byte range [start, end) and "
            "the report tile holding it. Offsets are source offsets: file offsets for the default file source."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "length": {"type": "integer", "minimum": 1, "maximum": MAX_LENGTH,
                           "description": "Number of bytes the map shows (the source length the report states; the "
                           "file size for the default file source)."},
                "order": {"type": "integer", "minimum": 0, "maximum": MAX_ORDER, "default": DEFAULT_ORDER,
                          "description": "Map order: the map is 2^order pixels wide (default 9, 512 x 512, the "
                          "plugin's byteatlas.hilbertOrder default)."},
                "x": {"type": "integer", "minimum": 0, "maximum": MAX_SIDE - 1,
                      "description": "Pixel column (0 is the left edge); give it with y."},
                "y": {"type": "integer", "minimum": 0, "maximum": MAX_SIDE - 1,
                      "description": "Pixel row (0 is the top edge); give it with x."},
                "source_offset": {"type": "integer", "minimum": 0, "maximum": MAX_LENGTH,
                                  "description": "A source offset to locate instead of a pixel."},
            },
            ["length"],
        ),
        impl=_resolve_pixel,
        data_schema=PIXEL_DATA_SCHEMA,
    ),
]

__all__ = ["PLUGIN_ID", "PACKAGE", "TOOLS"]
