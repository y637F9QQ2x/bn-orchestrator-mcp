"""Adapter for the patch-ledger plugin (Patch Ledger): four raw_bytes tools and one none tool.

Inside Binary Ninja the plugin tracks byte patches of a view.  Its glue
(``patch_ledger/bn_adapter.py``) feeds the pure core with bytes and nothing
else: ``scan_view`` compares the file data with an unmodified copy through
``core.diff_bytes`` / ``core.coalesce`` / ``core.resolve_from_file``; imports
parse patch files with the format objects of ``core.formats`` (``loads``,
``X64DBG.loads_modules``) and resolve locations with ``core.resolve``; exports
encode with ``fmt.dumps(...)`` after ``PatchManager.with_base_originals``; and
``reconcile`` asks ``PatchManager.reconcile`` which patches the bytes show.

None of that needs Binary Ninja analysis (no IL, cross-references or
functions), so the tools read files through the secure loader and call the
same core entry points with the same data:

* ``patch-ledger.diff`` -- an original and a patched copy -> the patches
  (``scan_view``), optionally encoded as a patch file;
* ``patch-ledger.parse_patch_file`` -- a patch file -> its patches (import);
* ``patch-ledger.convert_patch_file`` -- a patch file -> another format (import
  then export), never written to disk;
* ``patch-ledger.verify_patches`` -- a patch file and a binary -> which patches
  the binary holds (``reconcile``);
* ``patch-ledger.encode_patches`` -- patches given in the arguments -> a patch
  file (export), requirement ``none``.

The one Binary-Ninja-derived input -- the view's segments, which map virtual
addresses to file offsets -- is an optional plain argument (``segments``):
the adapter never derives a mapping from the bytes itself.

Patch files are untrusted, and several core operations are quadratic in
stacked patches (a 10 MB JSON ledger can stack 200 000 patches on one byte).
The adapter therefore counts overlapping pairs before ``detect_conflicts``
materialises them, refuses overlap clusters above ``MAX_OVERLAP_CLUSTER`` for
layering, hands ``with_base_originals`` whole clusters batch by batch (same
result, cancellable between batches), runs ``reconcile`` once with a
cancellation checkpoint (its flag search shares one budget per call), bounds
the pieces and steps of mapping patches through segments before running it in
cancellable slices, and caps diffs at exactly ``MAX_DIFF_RUNS`` runs.
"""

from __future__ import annotations

import bisect
import hashlib
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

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

PLUGIN_ID = "patch-ledger"
PACKAGE = "patch_ledger"

#: Formats of ``patch_ledger.core.formats.FORMATS`` (the registry keys).
PATCH_FORMATS = ("ips", "ips32", "dif", "json", "x64dbg")
TEXT_FORMATS = ("dif", "json", "x64dbg")
FORMAT_TITLES = {
    "ips": "IPS",
    "ips32": "IPS32",
    "dif": "IDA DIF",
    "json": "Patch Ledger JSON",
    "x64dbg": "x64dbg 1337",
}
#: Most bytes compared per step of a diff (cancellation is checked between steps; bn_adapter scans in 4 MiB).
#: Small enough that one step of alternating bytes cannot overshoot the run cap by much (at most 128 Ki runs).
DIFF_CHUNK = 256 * 1024
#: Most separate difference runs a diff collects (patch_ledger.core.formats.MAX_PATCHES, the readers' own cap).
MAX_DIFF_RUNS = 200_000
#: Most characters of an encoded text patch file returned inline; the size and SHA-256 always cover all of it.
MAX_EXPORT_TEXT = 65_536
#: Most x64dbg module names listed (the core accepts up to 4096 modules per file).
MAX_MODULES_LISTED = 256
#: Most overlapping pairs listed; the total is always reported.
MAX_CONFLICTS_LISTED = 100
#: Most overlapping pairs (an upper bound, counted first in O(n log n)) for which ``core.detect_conflicts`` is
#: run: its time and memory grow with the number of pairs, which is quadratic for stacked patches (200 000
#: patches on one byte are ~2*10**10 pairs).  Above it the count is a lower bound and the list a sample.
MAX_CONFLICT_PAIRS = 100_000
#: Most patches one overlap cluster may hold for layering (``PatchManager.reconcile`` and
#: ``with_base_originals`` cost grows with the square of a cluster, and one cluster cannot be interrupted).
MAX_OVERLAP_CLUSTER = 512
#: Work units (see ``_cluster_work``) handed to one ``PatchManager`` between cancellation checks.
LAYER_BATCH_WORK = 200_000
#: Piece x segment steps of one ``core.resolve`` / ``resolve_from_file`` call between cancellation checks.
RESOLVE_BATCH_WORK = 262_144
#: Most patch x segment (and piece x segment) steps of mapping one call's patches (the core scans the segments
#: for every piece; Binary Ninja views have tens of segments, so this only stops pathological inputs, quickly).
MAX_RESOLVE_WORK = 64_000_000
#: Most pieces mapping one call's patches may produce (the core splits a patch at every segment edge inside
#: it); patch_ledger.core.formats.MAX_PATCHES, the readers' own cap.
MAX_RESOLVED_PATCHES = 200_000
#: Patches per cancellation check in plain per-patch loops.
CHECK_EVERY = 4096
#: Most segments a caller may supply (Binary Ninja views have tens).
MAX_SEGMENTS = 4096
#: Most patches ``encode_patches`` takes, and the largest one.
MAX_INPUT_PATCHES = 10_000
MAX_INPUT_PATCH_BYTES = 65_536
#: Bytes inspected to recognise a patch file format (after a BOM and leading white space).
SNIFF_BYTES = 64
#: Most leading white space skipped before a text patch file's first token.
SNIFF_WHITESPACE = 4096
#: patch_ledger.core.models: limits of a patch's group and note.
MAX_GROUP_LENGTH = 256
MAX_NOTE_LENGTH = 4096
MAX_SAFE_INTEGER = (1 << 53) - 1

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
NULLABLE_INT = {"type": ["integer", "null"], "minimum": 0}
SHA256 = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
PREVIEW = {
    "type": "object",
    "required": ["hex", "size", "truncated"],
    "properties": {
        "hex": {"type": "string", "pattern": "^[0-9a-f]*$"},  # bytes.hex(): always pairs; no repeated group
        "size": {"type": "integer", "minimum": 0},
        "truncated": {"type": "boolean"},
    },
}
NULLABLE_PREVIEW = {"anyOf": [{"type": "null"}, PREVIEW]}
FILE_INFO = {
    "type": "object",
    "required": ["name", "size", "sha256", "format"],
    "properties": {
        "name": {"type": "string"},
        "size": {"type": "integer", "minimum": 0},
        "sha256": SHA256,
        "format": {"type": "string"},
    },
}
PATCH_ITEM = {
    "type": "object",
    "required": ["index", "address", "file_offset", "size", "original", "patched", "enabled", "group", "note"],
    "properties": {
        "index": {"type": "integer", "minimum": 0},
        "address": NULLABLE_HEX,
        "file_offset": NULLABLE_INT,
        "size": {"type": "integer", "minimum": 1},
        "original": NULLABLE_PREVIEW,
        "patched": PREVIEW,
        "enabled": {"type": "boolean"},
        "group": {"type": ["string", "null"]},
        "note": {"type": ["string", "null"]},
    },
}
VERIFIED_ITEM = {
    "type": "object",
    "required": PATCH_ITEM["required"] + ["state", "current"],
    "properties": dict(
        PATCH_ITEM["properties"],
        state={"enum": ["applied", "original", "modified", "unreadable"]},
        current=NULLABLE_PREVIEW,
    ),
}


def _page_schema(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {"items": {"type": "array", "items": item}, "total": {"type": "integer", "minimum": 0}},
    }


EXPORT = {
    "type": "object",
    "required": ["format", "title", "extension", "patches", "size", "sha256", "text", "text_truncated", "preview"],
    "properties": {
        "format": {"enum": list(PATCH_FORMATS)},
        "title": {"type": "string"},
        "extension": {"type": "string"},
        "patches": {"type": "integer", "minimum": 0},
        "size": {"type": "integer", "minimum": 0},
        "sha256": SHA256,
        "text": {"type": ["string", "null"]},
        "text_truncated": {"type": "boolean"},
        "preview": NULLABLE_PREVIEW,
    },
}
SKIPPED = {
    "type": "object",
    "required": ["disabled", "no_file_offset", "no_address", "no_original"],
    "properties": {name: {"type": "integer", "minimum": 0} for name in ("disabled", "no_file_offset", "no_address",
                                                                        "no_original")},
}
CONFLICTS = {
    "type": "object",
    "required": ["total", "exact", "pairs"],
    "properties": {
        "total": {"type": "integer", "minimum": 0},
        "exact": {"type": "boolean"},
        "pairs": {
            "type": "array",
            "maxItems": MAX_CONFLICTS_LISTED,
            "items": {
                "type": "object",
                "required": ["first", "second"],
                "properties": {"first": {"type": "integer", "minimum": 0}, "second": {"type": "integer", "minimum": 0}},
            },
        },
    },
}
SOURCE = {
    "type": "object",
    "required": ["format", "title", "detected", "modules", "module", "image_base"],
    "properties": {
        "format": {"enum": list(PATCH_FORMATS)},
        "title": {"type": "string"},
        "detected": {"type": "boolean"},
        "modules": {
            "type": "array",
            "maxItems": MAX_MODULES_LISTED,
            "items": {
                "type": "object",
                "required": ["name", "patches"],
                "properties": {"name": {"type": "string"}, "patches": {"type": "integer", "minimum": 0}},
            },
        },
        "module": {"type": ["string", "null"]},
        "image_base": NULLABLE_HEX,
    },
}
SUMMARY = {
    "type": "object",
    "required": ["patches", "patched_bytes", "with_address", "with_file_offset", "with_original", "enabled",
                 "disabled", "groups"],
    "properties": {
        name: {"type": "integer", "minimum": 0}
        for name in ("patches", "patched_bytes", "with_address", "with_file_offset", "with_original", "enabled",
                     "disabled", "groups")
    },
}

# ---------------------------------------------------------------------------
# argument schemas
# ---------------------------------------------------------------------------

SEGMENTS_SCHEMA = {
    "type": "array",
    "maxItems": MAX_SEGMENTS,
    "description": (
        "Optional file-backed segments mapping virtual addresses to file offsets, as Binary Ninja's view has them "
        "(list_segments: start -> address, data offset -> file_offset, min(data length, length) -> size; zero-fill "
        "parts are left out). For a PE the section table gives the same: ImageBase+VirtualAddress, "
        "PointerToRawData, min(SizeOfRawData, VirtualSize), plus the headers at ImageBase/0. Without segments, "
        "patches keep only the locations their source has. When segments overlap, the first that maps a location "
        "wins."
    ),
    "items": object_schema(
        {
            "address": address_schema("Virtual address the segment starts at."),
            "file_offset": {"type": "integer", "minimum": 0, "maximum": SAFE_INTEGER,
                            "description": "File offset of the segment's first byte."},
            "size": {"type": "integer", "minimum": 0, "maximum": SAFE_INTEGER,
                     "description": "Number of file-backed bytes."},
        },
        ["address", "file_offset", "size"],
    ),
}
SOURCE_FORMAT_SCHEMA = {
    "enum": ["auto"] + list(PATCH_FORMATS),
    "default": "auto",
    "description": (
        "Format of the patch file: ips, ips32, dif (IDA DIF), json (Patch Ledger JSON) or x64dbg (.1337); default "
        "auto recognises it from its header."
    ),
}
MODULE_SCHEMA = {
    "type": "string",
    "minLength": 1,
    "maxLength": 4095,
    "description": "x64dbg files only: the module ('>name' section) to read; required when the file has several.",
}
IMAGE_BASE_SCHEMA = address_schema(
    "Image base of the module: added to the RVAs of an x64dbg patch file, and subtracted for x64dbg output. "
    "Default: x64dbg input stays at RVAs (0)."
)
TARGET_FORMAT_SCHEMA = {
    "enum": list(PATCH_FORMATS),
    "description": (
        "Patch file format to encode: ips or ips32 (by file offset), dif (by file offset, needs original bytes), "
        "x64dbg (by RVA, needs addresses, original bytes and image_base) or json (lossless)."
    ),
}
RLE_SCHEMA = {"type": "boolean", "default": True,
              "description": "IPS/IPS32 output: use RLE records for runs of 16 or more equal bytes (default true)."}
MODULE_NAME_SCHEMA = {
    "type": "string",
    "minLength": 1,
    "maxLength": 1024,
    "description": "Name written as the DIF file-name line or the x64dbg '>module' line; default: the binary's name.",
}
def _offset(description: str) -> Dict[str, Any]:
    """A paging offset that the result can echo as a JSON-safe integer."""
    return dict(offset_schema(description), maximum=MAX_SAFE_INTEGER)


INCLUDE_DISABLED_SCHEMA = {
    "type": "boolean",
    "default": False,
    "description": "Also export patches marked disabled (as the plugin, only JSON output keeps them by default).",
}


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

def _core(ctx: CallContext) -> Any:
    return ctx.import_core(PLUGIN_ID, PACKAGE)


def _file_info(binary: Any) -> Dict[str, Any]:
    return {"name": binary.name, "size": binary.size, "sha256": binary.sha256, "format": binary.format}


def _file_offset(value: int, unmapped: int) -> Optional[int]:
    if value == unmapped:
        return None
    if value > MAX_SAFE_INTEGER:
        raise LimitExceededError(
            f"a patch lies at file offset {value:#x}, beyond 2**53-1, which this server cannot report as a number",
            details={"file_offset": hex_address(value)},
        )
    return value


def _patch_item(core: Any, index: int, patch: Any) -> Dict[str, Any]:
    return {
        "index": index,
        "address": None if patch.addr == core.UNMAPPED else hex_address(patch.addr),
        "file_offset": _file_offset(patch.file_offset, core.UNMAPPED),
        "size": patch.size,
        "original": bytes_preview(patch.original) if patch.original else None,
        "patched": bytes_preview(patch.patched),
        "enabled": patch.enabled,
        "group": patch.group or None,
        "note": patch.note or None,
    }


def _patch_page(ctx: CallContext, core: Any, patches: Sequence[Any], args: Dict[str, Any]) -> Dict[str, Any]:
    """One page of ``patches``; only the patches on the page are converted (lists can hold 200 000)."""
    result = ctx.page(patches, args["offset"], args["limit"])
    result["items"] = [_patch_item(core, args["offset"] + number, patch) for number, patch in enumerate(result["items"])]
    return result


def _summary(core: Any, patches: Sequence[Any]) -> Dict[str, Any]:
    enabled = sum(1 for patch in patches if patch.enabled)
    return {
        "patches": len(patches),
        "patched_bytes": sum(patch.size for patch in patches),
        "with_address": sum(1 for patch in patches if patch.addr != core.UNMAPPED),
        "with_file_offset": sum(1 for patch in patches if patch.file_offset != core.UNMAPPED),
        "with_original": sum(1 for patch in patches if patch.original),
        "enabled": enabled,
        "disabled": len(patches) - enabled,
        "groups": len({patch.group for patch in patches if patch.group}),
    }


def _spans(core: Any, patches: Sequence[Any], attribute: str) -> List[Tuple[int, int, int]]:
    """``(start, end, index)`` of the patches that have ``attribute`` (addr / file_offset), sorted."""
    spans = []
    for index, patch in enumerate(patches):
        start = getattr(patch, attribute)
        if start != core.UNMAPPED:
            spans.append((start, start + patch.size, index))
    spans.sort()
    return spans


def _count_overlaps(spans: Sequence[Tuple[int, int, int]]) -> int:
    """Pairs of ``spans`` that overlap (as ``core.detect_conflicts`` pairs them in one space), in O(n log n)."""
    starts = [span[0] for span in spans]
    return sum(bisect.bisect_left(starts, end, position + 1) - (position + 1)
               for position, (_start, end, _index) in enumerate(spans))


def _sample_overlaps(spans: Sequence[Tuple[int, int, int]], limit: int) -> List[Tuple[int, int]]:
    """Up to ``limit`` overlapping index pairs of ``spans`` (a bounded sweep, sorted)."""
    starts = [span[0] for span in spans]
    pairs: List[Tuple[int, int]] = []
    for position, (_start, end, index) in enumerate(spans):
        for other in range(position + 1, bisect.bisect_left(starts, end, position + 1)):
            pairs.append((min(index, spans[other][2]), max(index, spans[other][2])))
            if len(pairs) >= limit:
                return sorted(pairs)
    return sorted(pairs)


def _conflicts(core: Any, patches: Sequence[Any], ctx: CallContext) -> Dict[str, Any]:
    """Overlapping pairs (``core.detect_conflicts``) as indexes into ``patches``.

    The pairs are counted first; when there could be more than :data:`MAX_CONFLICT_PAIRS`, the core (which
    materialises every pair) is not run: the pairs are then a sample, and ``total`` is a lower bound
    (``exact`` false) when patches overlap both by address and by file offset.
    """
    by_address = _spans(core, patches, "addr")
    by_offset = _spans(core, patches, "file_offset")
    ctx.check()
    in_address, in_offset = _count_overlaps(by_address), _count_overlaps(by_offset)
    if in_address + in_offset <= MAX_CONFLICT_PAIRS:
        position = {id(patch): index for index, patch in enumerate(patches)}
        found = [(position[id(first)], position[id(second)]) for first, second in core.detect_conflicts(patches)]
        total, exact, sampled = len(found), True, False
    else:
        # pairs overlapping in both spaces are counted once by the core: with both spaces in use, the larger
        # count is only a lower bound; with one, it is exact
        exact = not (in_address and in_offset)
        total = in_address + in_offset if exact else max(in_address, in_offset)
        found = _sample_overlaps(by_address if in_address >= in_offset else by_offset, MAX_CONFLICTS_LISTED)
        sampled = True
    pairs = [{"first": first, "second": second} for first, second in found[:MAX_CONFLICTS_LISTED]]
    if total:
        amount = str(total) if exact else f"at least {total}"
        ctx.warn(f"{amount} pair(s) of patches overlap; later patches are layered over earlier ones")
    if sampled:
        ctx.mark_truncated(f"there are too many overlapping pairs to list them all; only a sample of {len(pairs)} "
                           "pair(s) is listed" + ("" if exact else " and total is a lower bound"))
    elif total > MAX_CONFLICTS_LISTED:
        ctx.mark_truncated(f"only the first {MAX_CONFLICTS_LISTED} of {total} overlapping pairs are listed")
    return {"total": total, "exact": exact, "pairs": pairs}


def _cluster_work(size: int) -> int:
    """Cost estimate of layering one overlap cluster: pairwise layers plus reconcile's bounded flag search."""
    if size == 1:
        return 1
    searched = min(size, 10)
    return size * size + (1 << searched) * searched * size


def _layer_batches(core: Any, patches: Sequence[Any]) -> List[List[int]]:
    """Indexes of ``patches`` in batches of whole overlap clusters, each batch in input order.

    Clusters are formed as ``PatchManager._clusters`` forms them (by file offset when known, else by
    address; touching patches do not overlap).  ``PatchManager`` resolves each cluster on its own, so
    running it batch by batch gives the same result while the call can be cancelled between batches.
    Raises ``limit_exceeded`` for a cluster larger than :data:`MAX_OVERLAP_CLUSTER`.
    """
    spaces: Dict[str, List[Tuple[int, int, int]]] = {}
    for index, patch in enumerate(patches):
        if patch.file_offset != core.UNMAPPED:
            key, start = "file", patch.file_offset
        else:
            key, start = "va", patch.addr
        spaces.setdefault(key, []).append((start, start + patch.size, index))
    clusters: List[List[int]] = []
    for entries in spaces.values():
        entries.sort()
        cluster: List[int] = []
        reach = 0
        for start, end, index in entries:
            if cluster and start < reach:
                cluster.append(index)
                reach = max(reach, end)
            else:
                if cluster:
                    clusters.append(cluster)
                cluster, reach = [index], end
        if cluster:
            clusters.append(cluster)
    largest = max((len(cluster) for cluster in clusters), default=0)
    if largest > MAX_OVERLAP_CLUSTER:
        raise LimitExceededError(
            f"{largest} patches overlap one another in one place; layering is done for at most "
            f"{MAX_OVERLAP_CLUSTER} stacked patches",
            details={"max_stacked_patches": MAX_OVERLAP_CLUSTER, "stacked_patches": largest},
        )
    clusters.sort(key=min)
    batches: List[List[int]] = []
    batch: List[int] = []
    work = 0
    for cluster in clusters:
        batch.extend(cluster)
        work += _cluster_work(len(cluster))
        if work >= LAYER_BATCH_WORK:
            batches.append(sorted(batch))
            batch, work = [], 0
    if batch:
        batches.append(sorted(batch))
    return batches


def _boundaries(segments: Sequence[Any], from_file: bool) -> List[int]:
    """Sorted distinct segment edges in one location space (the only places the core cuts a patch)."""
    if from_file:
        edges = {edge for segment in segments if segment.size for edge in (segment.file_offset, segment.file_end)}
    else:
        edges = {edge for segment in segments if segment.size for edge in (segment.vaddr, segment.vend)}
    return sorted(edges)


def _resolve(ctx: CallContext, function: Callable[..., List[Any]], patches: Sequence[Any],
             segments: Sequence[Any], *, from_file: bool = False) -> List[Any]:
    """``function(patches, segments)`` (``core.resolve`` / ``resolve_from_file``) in cancellable slices.

    Both handle every patch on its own, so slicing changes nothing but the ids of split-off pieces (random).
    ``from_file`` says that ``function`` maps every patch by its file offset (``resolve_from_file``); else a
    complete patch is kept and the others are mapped from the location they have (``resolve``).

    The core splits a patch at every segment edge inside it and scans the segments for every piece, so the
    pieces (an upper bound, counted with a binary search per patch) are bounded by
    :data:`MAX_RESOLVED_PATCHES` and pieces x segments by :data:`MAX_RESOLVE_WORK` before the core runs.
    """
    work = len(patches) * len(segments)
    if work > MAX_RESOLVE_WORK:
        raise LimitExceededError(
            f"mapping {len(patches)} patches through {len(segments)} segments is too much work for one call "
            f"(at most {MAX_RESOLVE_WORK} patch x segment steps); pass only the segments that hold the patches",
            details={"patches": len(patches), "segments": len(segments), "max_steps": MAX_RESOLVE_WORK},
        )
    by_file = _boundaries(segments, True)
    by_address = by_file if from_file else _boundaries(segments, False)
    per_piece = len(segments) + 1
    costs: List[int] = []
    pieces = 0
    for number, patch in enumerate(patches):
        if number % CHECK_EVERY == 0:
            ctx.check()
        if not from_file and patch.has_addr and patch.has_file_offset:
            count = 1  # kept as it is
        else:
            on_file = from_file or not patch.has_addr
            start, edges = (patch.file_offset, by_file) if on_file else (patch.addr, by_address)
            count = bisect.bisect_left(edges, start + patch.size) - bisect.bisect_right(edges, start) + 1
        pieces += count
        costs.append(count * per_piece)
    if pieces > MAX_RESOLVED_PATCHES:
        raise LimitExceededError(
            f"mapping {len(patches)} patches through {len(segments)} segments could split them into {pieces} "
            f"pieces (at most {MAX_RESOLVED_PATCHES}); pass only the segments that hold the patches",
            details={"patches": len(patches), "segments": len(segments), "pieces": pieces,
                     "max_pieces": MAX_RESOLVED_PATCHES},
        )
    steps = sum(costs)
    if steps > MAX_RESOLVE_WORK:
        raise LimitExceededError(
            f"mapping {len(patches)} patches through {len(segments)} segments is too much work for one call "
            f"({steps} piece x segment steps, at most {MAX_RESOLVE_WORK}); pass only the segments that hold the "
            "patches",
            details={"patches": len(patches), "segments": len(segments), "steps": steps,
                     "max_steps": MAX_RESOLVE_WORK},
        )
    result: List[Any] = []
    start = 0
    while start < len(patches):
        ctx.check()
        stop, batch = start + 1, costs[start]
        while stop < len(patches) and batch + costs[stop] <= RESOLVE_BATCH_WORK:
            batch += costs[stop]
            stop += 1
        result.extend(function(patches[start:stop], segments))
        start = stop
    return result


def _segments(core: Any, args: Dict[str, Any]) -> Optional[List[Any]]:
    """The ``segments`` argument as core ``Segment`` objects (None when not given)."""
    if "segments" not in args:
        return None
    result = []
    for index, item in enumerate(args["segments"]):
        address = parse_address(item["address"], f"segments[{index}].address")
        try:
            result.append(core.Segment(address, item["file_offset"], item["size"]))
        except (TypeError, ValueError) as exc:
            raise InputError(f"segments[{index}] is not a valid segment: {exc}",
                             details={"path": f"$.segments[{index}]"}) from None
    return result


def _detect(data: bytes) -> Optional[str]:
    """The patch file format recognised from the first bytes (the headers the core's readers require)."""
    if data.startswith(b"IPS32"):
        return "ips32"
    if data.startswith(b"PATCH"):
        return "ips"
    head = data[:3 + SNIFF_WHITESPACE + SNIFF_BYTES]
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:]
    head = head.lstrip(b" \t\r\n")[:SNIFF_BYTES]
    if head[:20].lower() == b"this difference file":
        return "dif"
    if head.startswith(b"{"):
        return "json"
    if head.startswith(b">"):
        return "x64dbg"
    return None


class _Parsed:
    """A parsed patch file: its format, its patches and (x64dbg) its modules."""

    def __init__(self, fmt: Any, detected: bool, patches: List[Any], modules: List[Dict[str, Any]],
                 module: Optional[str], image_base: Optional[int]) -> None:
        self.fmt = fmt
        self.detected = detected
        self.patches = patches
        self.modules = modules
        self.module = module
        self.image_base = image_base

    def source(self) -> Dict[str, Any]:
        return {
            "format": self.fmt.name,
            "title": self.fmt.title,
            "detected": self.detected,
            "modules": self.modules,
            "module": self.module,
            "image_base": None if self.image_base is None else hex_address(self.image_base),
        }


def _parse_patch_file(ctx: CallContext, core: Any, binary: Any, args: Dict[str, Any]) -> _Parsed:
    """Parse a loaded patch file as the plugin's import does (``fmt.loads`` / ``X64DBG.loads_modules``)."""
    formats = ctx.import_core(PLUGIN_ID, PACKAGE, "formats")
    data = binary.data
    if not data:
        raise UnsupportedBinaryError(f"{binary.name} is empty; it holds no patch data", details={"format": "empty"})
    if len(data) > formats.MAX_INPUT_SIZE:
        raise LimitExceededError(
            f"{binary.name} has {len(data)} bytes; patch files are read up to {formats.MAX_INPUT_SIZE} bytes",
            details={"max_bytes": formats.MAX_INPUT_SIZE},
        )
    # a Patch Ledger JSON file of nested brackets takes about 30 times its size once parsed
    ctx.require_document(binary, "patch files")
    sniffed = _detect(data)
    requested = args.get("format", "auto")
    if requested == "auto":
        if sniffed is None:
            raise UnsupportedBinaryError(
                f"{binary.name} is not a patch file in a supported format (IPS, IPS32, IDA DIF, Patch Ledger JSON, "
                f"x64dbg 1337); the loader sees {binary.format!r} data",
                details={"format": binary.format, "supported": list(PATCH_FORMATS)},
            )
        name = sniffed
    else:
        name = requested
    fmt = core.get_format(name)

    def rejected(exc: Exception) -> Exception:
        if sniffed == name:
            return AnalysisError(f"{binary.name} looks like {fmt.title} data but cannot be read as such: {exc}")
        looks = f"it looks like {FORMAT_TITLES[sniffed]}" if sniffed else "its header is not recognised"
        return UnsupportedBinaryError(
            f"{binary.name} is not {fmt.title} data ({looks}): {exc}",
            details={"format": binary.format, "requested": name, "recognised": sniffed},
        )

    module = args.get("module")
    image_base = parse_address(args["image_base"], "image_base") if "image_base" in args else None
    if name != "x64dbg":
        if module is not None:
            ctx.warn("module only applies to x64dbg patch files and was ignored")
        if image_base is not None:
            ctx.warn("image_base only applies to x64dbg patch files and was ignored for the input")
        try:
            patches = fmt.loads(data)
        except core.ParseError as exc:
            raise rejected(exc) from None
        return _Parsed(fmt, requested == "auto", patches, [], None, None)

    try:
        sections = fmt.loads_modules(data)
    except core.ParseError as exc:
        raise rejected(exc) from None
    modules = [{"name": key, "patches": len(value)} for key, value in sections.items()]
    if len(modules) > MAX_MODULES_LISTED:
        ctx.mark_truncated(f"only the first {MAX_MODULES_LISTED} of {len(modules)} x64dbg modules are listed")
    modules = modules[:MAX_MODULES_LISTED]
    if module is None and len(sections) > 1:
        raise InputError(
            f"{binary.name} has patches for {len(sections)} modules; pass module to choose one of: "
            + ", ".join(sorted(sections)[:MAX_MODULES_LISTED]),
            details={"modules": len(sections)},
        )
    try:
        chosen = formats.select_module(sections, module)
    except core.ParseError as exc:  # the module is absent or ambiguous: the caller picks another
        raise InputError(str(exc)) from None
    if module is None:
        selected = next(iter(sections), None)
    elif module in sections:
        selected = module
    else:  # select_module accepted a unique case-insensitive match
        selected = next(key for key in sections if key.lower() == module.lower())
    if not chosen:
        ctx.warn(f"{binary.name} holds no patch records")
    if image_base:
        try:
            chosen = fmt.loads(data, image_base=image_base, module=module)
        except core.ParseError as exc:  # the data parsed above, so only the rebase can fail here
            raise InputError(f"image_base {hex_address(image_base)} does not fit these RVAs: {exc}") from None
    else:
        ctx.warn("x64dbg addresses are RVAs; pass image_base to get virtual addresses")
    return _Parsed(fmt, requested == "auto", chosen, modules, selected, image_base or 0)


def _usable(ctx: CallContext, core: Any, patches: Sequence[Any], target: str,
            include_disabled: bool) -> Tuple[List[Any], Dict[str, int]]:
    """The patches a target format can hold, as ``bn_adapter.export_patches`` selects them."""
    skipped = {"disabled": 0, "no_file_offset": 0, "no_address": 0, "no_original": 0}
    if target == "json":
        return list(patches), skipped
    chosen: Set[int] = set()
    for index, patch in enumerate(patches):
        if not patch.enabled and not include_disabled:
            skipped["disabled"] += 1
        elif target == "x64dbg" and patch.addr == core.UNMAPPED:
            skipped["no_address"] += 1
        elif target != "x64dbg" and patch.file_offset == core.UNMAPPED:
            skipped["no_file_offset"] += 1
        else:
            chosen.add(index)
    if target not in ("dif", "x64dbg"):
        return [patch for index, patch in enumerate(patches) if index in chosen], skipped
    # the original bytes the ledger would restore (oldest layer first), as the plugin's export uses them:
    # PatchManager(all patches).with_base_originals(selected), one batch of whole overlap clusters at a time
    based: List[Tuple[int, Any]] = []
    for batch in _layer_batches(core, patches):
        ctx.check()
        wanted = [index for index in batch if index in chosen]
        if wanted:
            manager = core.PatchManager([patches[index] for index in batch])
            based.extend(zip(wanted, manager.with_base_originals([patches[index] for index in wanted])))
    based.sort(key=lambda item: item[0])
    selected = [patch for _index, patch in based if patch.original]
    skipped["no_original"] = len(based) - len(selected)
    return selected, skipped


def _encode(
    ctx: CallContext,
    core: Any,
    patches: Sequence[Any],
    target: str,
    args: Dict[str, Any],
    *,
    default_name: str,
    default_image_base: Optional[int],
    read_byte: Any = None,
    renumber: bool = False,
) -> Dict[str, Any]:
    """Encode ``patches`` with ``fmt.dumps`` and the options ``bn_adapter.export_options`` derives."""
    fmt = core.get_format(target)
    options: Dict[str, Any] = {}
    name = args.get("module_name", default_name)
    if target in ("ips", "ips32"):
        options = {"rle": args.get("rle", True), "read_byte": read_byte}
    elif target == "dif":
        options = {"filename": name}
    elif target == "x64dbg":
        if "image_base" in args:
            image_base = parse_address(args["image_base"], "image_base")
        elif default_image_base is not None:
            image_base = default_image_base
        else:
            raise InputError("x64dbg output is relative to the module's image base; pass image_base")
        options = {"module": name, "image_base": image_base}
    elif renumber:
        # JSON keeps patch ids; the core makes random ones, so number them for a reproducible document
        patches = [patch.copy(patch_id=f"patch-{index + 1}") for index, patch in enumerate(patches)]
    try:
        encoded = fmt.dumps(patches, **options)
    except core.FormatError as exc:  # the caller can pick another format or supply what is missing
        raise InputError(f"the patches cannot be written as {fmt.title}: {exc}") from None
    ctx.check()
    text = None
    text_truncated = False
    preview = None
    if target in TEXT_FORMATS:
        text = encoded.decode("utf-8")
        if len(text) > MAX_EXPORT_TEXT:
            text = text[:MAX_EXPORT_TEXT]
            text_truncated = True
            ctx.mark_truncated(
                f"the encoded {fmt.title} text has {len(encoded)} bytes; only the first {MAX_EXPORT_TEXT} characters "
                "are returned (size and sha256 cover all of it)"
            )
    else:
        preview = bytes_preview(encoded)
    if not patches:
        ctx.warn(f"no patch could be written as {fmt.title}; the encoded file is empty of records")
    return {
        "format": fmt.name,
        "title": fmt.title,
        "extension": fmt.extension,
        "patches": len(patches),
        "size": len(encoded),
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "text": text,
        "text_truncated": text_truncated,
        "preview": preview,
    }


def _byte_reader(data: bytes) -> Any:
    """``read_byte(offset)`` for the IPS writer: the byte of ``data`` at a file offset, or None."""

    def read_byte(offset: int) -> Optional[int]:
        return data[offset] if 0 <= offset < len(data) else None

    return read_byte


# ---------------------------------------------------------------------------
# patch-ledger.diff
# ---------------------------------------------------------------------------

def _diff(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx)
    original = ctx.binary
    patched = ctx.load(args["patched_path"])
    segments = _segments(core, args)
    if original.size != patched.size:
        raise InputError(
            f"{original.name} has {original.size} bytes but {patched.name} has {patched.size}; a diff needs the "
            "unmodified original and a patched copy of the same size",
            details={"original_size": original.size, "patched_size": patched.size},
        )
    old, new = original.data, patched.data
    found: List[Any] = []
    position = 0
    while position < len(old):
        ctx.check()
        end = min(position + DIFF_CHUNK, len(old))
        if old[position:end] != new[position:end]:
            found.extend(core.diff_bytes(old[position:end], new[position:end], core.UNMAPPED, base_offset=position))
        position = end
        if len(found) > MAX_DIFF_RUNS:
            del found[MAX_DIFF_RUNS:]
            stop = found[-1].file_offset + found[-1].size
            ctx.mark_truncated(
                f"the files differ in more than {MAX_DIFF_RUNS} separate runs; only the first {MAX_DIFF_RUNS} are "
                f"reported and the comparison stopped at file offset {stop:#x}"
            )
            break
    patches = core.coalesce(found)  # runs split at chunk boundaries are joined again, as in bn_adapter.scan_view
    if segments is not None:
        patches = _resolve(ctx, core.resolve_from_file, patches, segments, from_file=True)
    if not old:
        ctx.warn("both files are empty")
    elif not patches:
        ctx.warn("the files are identical")
    elif segments is None:
        ctx.warn("no segments were supplied, so the differences have file offsets but no virtual addresses")
    elif any(patch.addr == core.UNMAPPED for patch in patches):
        ctx.warn("some differences lie outside every supplied segment (headers, overlay or padding)")
    export = None
    if "target_format" in args:
        usable, skipped = _usable(ctx, core, patches, args["target_format"], True)
        export = _encode(ctx, core, usable, args["target_format"], args, default_name=original.name,
                         default_image_base=None, read_byte=_byte_reader(new), renumber=True)
        if skipped["no_address"]:
            ctx.warn(f"{skipped['no_address']} difference(s) have no virtual address and were left out of the "
                     f"{export['title']} output; supply segments that map them")
    return {
        "original": _file_info(original),
        "patched": _file_info(patched),
        "identical": not patches,
        "segments": None if segments is None else len(segments),
        "summary": _summary(core, patches),
        "patches": _patch_page(ctx, core, patches, args),
        "export": export,
    }


DIFF_DATA_SCHEMA = {
    "type": "object",
    "required": ["original", "patched", "identical", "segments", "summary", "patches", "export"],
    "properties": {
        "original": FILE_INFO,
        "patched": FILE_INFO,
        "identical": {"type": "boolean"},
        "segments": NULLABLE_INT,
        "summary": SUMMARY,
        "patches": _page_schema(PATCH_ITEM),
        "export": {"anyOf": [{"type": "null"}, EXPORT]},
    },
}

# ---------------------------------------------------------------------------
# patch-ledger.parse_patch_file
# ---------------------------------------------------------------------------


def _parse(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx)
    binary = ctx.binary
    parsed = _parse_patch_file(ctx, core, binary, args)
    patches = parsed.patches
    if not patches:
        ctx.warn(f"{binary.name} holds no patches")
    return {
        "file": _file_info(binary),
        "source": parsed.source(),
        "summary": _summary(core, patches),
        "conflicts": _conflicts(core, patches, ctx),
        "patches": _patch_page(ctx, core, patches, args),
    }


PARSE_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "source", "summary", "conflicts", "patches"],
    "properties": {
        "file": FILE_INFO,
        "source": SOURCE,
        "summary": SUMMARY,
        "conflicts": CONFLICTS,
        "patches": _page_schema(PATCH_ITEM),
    },
}

# ---------------------------------------------------------------------------
# patch-ledger.convert_patch_file
# ---------------------------------------------------------------------------


def _fill_originals(core: Any, patches: List[Any], data: bytes, ctx: CallContext) -> Tuple[List[Any], int, int]:
    """Missing original bytes read from the unmodified binary, as the plugin's import reads them from the view."""
    filled = mismatched = 0
    result = []
    for number, patch in enumerate(patches):
        if number % CHECK_EVERY == 0:
            ctx.check()
        start = patch.file_offset
        if start != core.UNMAPPED and start + patch.size <= len(data):
            current = data[start:start + patch.size]
            if not patch.original:
                patch = patch.copy(original=current)
                filled += 1
            elif current != patch.original and current != patch.patched:
                mismatched += 1
        result.append(patch)
    if mismatched:
        ctx.warn(f"{mismatched} patch(es) record original bytes that the supplied original file does not hold")
    return result, filled, mismatched


def _convert(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx)
    binary = ctx.binary
    parsed = _parse_patch_file(ctx, core, binary, args)
    patches = list(parsed.patches)
    segments = _segments(core, args)
    if segments is not None:
        patches = _resolve(ctx, core.resolve, patches, segments)
    original = ctx.load(args["original_path"]) if "original_path" in args else None
    filled = mismatched = 0
    if original is not None:
        patches, filled, mismatched = _fill_originals(core, patches, original.data, ctx)
    target = args["target_format"]
    usable, skipped = _usable(ctx, core, patches, target, args["include_disabled"])
    if any(skipped.values()):
        ctx.warn(
            f"{sum(skipped.values())} of {len(patches)} patch(es) were left out of the {FORMAT_TITLES[target]} output "
            "(see skipped); segments add missing locations and original_path adds missing original bytes"
        )
    default_name = original.name if original is not None else (parsed.module or "input")
    export = _encode(
        ctx, core, usable, target, args,
        default_name=default_name,
        default_image_base=0 if parsed.fmt.name == "x64dbg" else None,
        read_byte=_byte_reader(original.data) if original is not None else None,
        renumber=parsed.fmt.name != "json",
    )
    return {
        "file": _file_info(binary),
        "source": parsed.source(),
        "original": None if original is None else _file_info(original),
        "segments": None if segments is None else len(segments),
        "patches": len(patches),
        "originals_filled": filled,
        "originals_mismatched": mismatched,
        "skipped": skipped,
        "export": export,
    }


CONVERT_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "source", "original", "segments", "patches", "originals_filled", "originals_mismatched",
                 "skipped", "export"],
    "properties": {
        "file": FILE_INFO,
        "source": SOURCE,
        "original": {"anyOf": [{"type": "null"}, FILE_INFO]},
        "segments": NULLABLE_INT,
        "patches": {"type": "integer", "minimum": 0},
        "originals_filled": {"type": "integer", "minimum": 0},
        "originals_mismatched": {"type": "integer", "minimum": 0},
        "skipped": SKIPPED,
        "export": EXPORT,
    },
}

# ---------------------------------------------------------------------------
# patch-ledger.verify_patches
# ---------------------------------------------------------------------------

_STATES = {"enabled": "applied", "disabled": "original", "modified": "modified", "unreadable": "unreadable"}


def _verify(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx)
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    target = ctx.binary
    patch_file = ctx.load(args["patch_path"])
    parsed = _parse_patch_file(ctx, core, patch_file, args)
    patches = list(parsed.patches)
    segments = _segments(core, args)
    if segments is not None:
        patches = _resolve(ctx, core.resolve, patches, segments)
    data = target.data

    def read(patch: Any) -> Optional[bytes]:  # bn_adapter.read_patch, by file offset (the file has no view)
        start = patch.file_offset
        if start == core.UNMAPPED or start + patch.size > len(data):
            return None
        return data[start:start + patch.size]

    flags = [patch.enabled for patch in patches]
    # PatchManager(patches).reconcile(read) in one call, as the plugin runs it: the flag search of overlap
    # clusters shares one budget across the whole call, so batching would change the result.  Oversized
    # clusters are refused first; the checkpoint keeps the call cancellable.  It sets each patch's flag to
    # what the bytes show.
    _layer_batches(core, patches)
    result = core.PatchManager(patches).reconcile(read, checkpoint=ctx.check)
    drifted: Set[str] = set(result.drifted)
    unreadable: Set[str] = set(result.unreadable)
    states = [_STATES[report.patch_state(patch, drifted, unreadable)] for patch in patches]
    counts = {name: states.count(name) for name in ("applied", "original", "modified", "unreadable")}
    page = ctx.page(patches, args["offset"], args["limit"])
    items = []
    for number, patch in enumerate(page["items"]):
        index = args["offset"] + number
        current = read(patch)
        item = _patch_item(core, index, patch)
        item.update(enabled=flags[index], state=states[index],
                    current=None if current is None else bytes_preview(current))
        items.append(item)
    page["items"] = items
    if counts["unreadable"]:
        reason = ("x64dbg patches carry RVAs only; pass segments (and image_base) to map them to file offsets"
                  if parsed.fmt.name == "x64dbg" and segments is None else
                  "they have no file offset or lie past the end of the binary")
        ctx.warn(f"{counts['unreadable']} patch(es) could not be checked: {reason}")
    if counts["modified"]:
        ctx.warn(f"{counts['modified']} patch(es) match neither their patched bytes nor known original bytes")
    if not patches:
        ctx.warn(f"{patch_file.name} holds no patches")
    return {
        "binary": _file_info(target),
        "patch_file": _file_info(patch_file),
        "source": parsed.source(),
        "segments": None if segments is None else len(segments),
        "counts": counts,
        "fully_applied": bool(patches) and counts["applied"] == len(patches),
        "conflicts": _conflicts(core, patches, ctx),
        "patches": page,
    }


VERIFY_DATA_SCHEMA = {
    "type": "object",
    "required": ["binary", "patch_file", "source", "segments", "counts", "fully_applied", "conflicts", "patches"],
    "properties": {
        "binary": FILE_INFO,
        "patch_file": FILE_INFO,
        "source": SOURCE,
        "segments": NULLABLE_INT,
        "counts": {
            "type": "object",
            "required": ["applied", "original", "modified", "unreadable"],
            "properties": {name: {"type": "integer", "minimum": 0}
                           for name in ("applied", "original", "modified", "unreadable")},
        },
        "fully_applied": {"type": "boolean"},
        "conflicts": CONFLICTS,
        "patches": _page_schema(VERIFIED_ITEM),
    },
}

# ---------------------------------------------------------------------------
# patch-ledger.encode_patches
# ---------------------------------------------------------------------------


def _encode_patches(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx)
    patches = []
    for index, item in enumerate(args["patches"]):
        where = f"patches[{index}]"
        if "address" not in item and "file_offset" not in item:
            raise InputError(f"{where} needs an address or a file_offset", details={"path": f"$.{where}"})
        try:
            patches.append(core.Patch(
                addr=parse_address(item["address"], f"{where}.address") if "address" in item else core.UNMAPPED,
                file_offset=item.get("file_offset", core.UNMAPPED),
                original=parse_hex_bytes(item.get("original_hex", ""), f"{where}.original_hex"),
                patched=parse_hex_bytes(item["patched_hex"], f"{where}.patched_hex"),
                group=item.get("group", ""),
                note=item.get("note", ""),
                enabled=item.get("enabled", True),
                patch_id=f"patch-{index + 1}",
            ))
        except (TypeError, ValueError) as exc:
            raise InputError(f"{where} is not a valid patch: {exc}", details={"path": f"$.{where}"}) from None
    target = args["target_format"]
    usable, skipped = _usable(ctx, core, patches, target, args["include_disabled"])
    if any(skipped.values()):
        ctx.warn(f"{sum(skipped.values())} of {len(patches)} patch(es) were left out of the "
                 f"{FORMAT_TITLES[target]} output (see skipped)")
    export = _encode(ctx, core, usable, target, args, default_name="input", default_image_base=None)
    return {
        "patches": len(patches),
        "skipped": skipped,
        "conflicts": _conflicts(core, patches, ctx),
        "export": export,
    }


ENCODE_DATA_SCHEMA = {
    "type": "object",
    "required": ["patches", "skipped", "conflicts", "export"],
    "properties": {
        "patches": {"type": "integer", "minimum": 0},
        "skipped": SKIPPED,
        "conflicts": CONFLICTS,
        "export": EXPORT,
    },
}

INPUT_PATCH_SCHEMA = object_schema(
    {
        "address": address_schema("Virtual address of the first patched byte (x64dbg output needs it)."),
        "file_offset": {"type": "integer", "minimum": 0, "maximum": SAFE_INTEGER,
                        "description": "File offset of the first patched byte (IPS, IPS32 and DIF output need it)."},
        "original_hex": hex_bytes_schema(
            "Bytes before the patch (DIF and x64dbg output need them), as many as patched_hex.", MAX_INPUT_PATCH_BYTES),
        "patched_hex": dict(hex_bytes_schema("Replacement bytes (at least one).", MAX_INPUT_PATCH_BYTES),
                            minLength=2),
        "group": {"type": "string", "maxLength": MAX_GROUP_LENGTH, "description": "Optional group name (JSON output)."},
        "note": {"type": "string", "maxLength": MAX_NOTE_LENGTH, "description": "Optional note (JSON output)."},
        "enabled": {"type": "boolean", "description": "False marks the patch disabled (default true)."},
    },
    ["patched_hex"],
)

# ---------------------------------------------------------------------------
# the tools
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="patch-ledger.diff",
        title="Diff an original and a patched file",
        description=(
            "Compare an unmodified file with a patched copy of the same size byte by byte and report every run of "
            "changed bytes as a patch: file offset, virtual address (when segments are given), size, and previews "
            "of the original and patched bytes. Optionally encode the differences as an IPS, IPS32, IDA DIF, "
            "x64dbg 1337 or Patch Ledger JSON patch file (returned as text or a preview with size and SHA-256; "
            "nothing is written to disk)."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA, description="Absolute path of the unmodified original file. "
                             + PATH_SCHEMA["description"]),
                "patched_path": dict(PATH_SCHEMA, description="Absolute path of the patched copy (same size). "
                                     + PATH_SCHEMA["description"]),
                "segments": SEGMENTS_SCHEMA,
                "target_format": dict(TARGET_FORMAT_SCHEMA, description="Optional: also encode the differences in "
                                      "this patch file format. " + TARGET_FORMAT_SCHEMA["description"]),
                "rle": RLE_SCHEMA,
                "module_name": MODULE_NAME_SCHEMA,
                "image_base": address_schema("x64dbg output only: the module's image base the RVAs are relative to."),
                "offset": _offset("Index of the first patch to return."),
                "limit": limit_schema(100, 1000, "Most patches to return (default 100)."),
            },
            ["path", "patched_path"],
        ),
        impl=_diff,
        data_schema=DIFF_DATA_SCHEMA,
    ),
    define_tool(
        name="patch-ledger.parse_patch_file",
        title="Parse a patch file",
        description=(
            "Read an IPS, IPS32, IDA DIF, Patch Ledger JSON or x64dbg 1337 patch file (recognised from its header "
            "unless format is given) and list its patches: file offset or virtual address, size, original and "
            "patched byte previews, group, note and enabled flag; with totals, the x64dbg modules, and overlapping "
            "patch pairs. A file that is not a patch file is refused as unsupported."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA, description="Absolute path of the patch file. " + PATH_SCHEMA["description"]),
                "format": SOURCE_FORMAT_SCHEMA,
                "module": MODULE_SCHEMA,
                "image_base": IMAGE_BASE_SCHEMA,
                "offset": _offset("Index of the first patch to return."),
                "limit": limit_schema(100, 1000, "Most patches to return (default 100)."),
            },
            ["path"],
        ),
        impl=_parse,
        data_schema=PARSE_DATA_SCHEMA,
    ),
    define_tool(
        name="patch-ledger.convert_patch_file",
        title="Convert a patch file to another format",
        description=(
            "Convert a patch file (IPS, IPS32, IDA DIF, Patch Ledger JSON or x64dbg 1337) to another of these "
            "formats in memory. segments supply missing addresses or file offsets; original_path (the unmodified "
            "binary) supplies original bytes that IPS files lack, which DIF and x64dbg output need. Returns the "
            "encoded file (text for text formats, a preview for IPS) with size and SHA-256, and how many patches "
            "were left out and why."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA, description="Absolute path of the patch file to convert. "
                             + PATH_SCHEMA["description"]),
                "format": SOURCE_FORMAT_SCHEMA,
                "target_format": TARGET_FORMAT_SCHEMA,
                "module": MODULE_SCHEMA,
                "image_base": IMAGE_BASE_SCHEMA,
                "segments": SEGMENTS_SCHEMA,
                "original_path": dict(PATH_SCHEMA, description="Optional absolute path of the unmodified binary the "
                                      "patches apply to (read for missing original bytes). "
                                      + PATH_SCHEMA["description"]),
                "include_disabled": INCLUDE_DISABLED_SCHEMA,
                "rle": RLE_SCHEMA,
                "module_name": MODULE_NAME_SCHEMA,
            },
            ["path", "target_format"],
        ),
        impl=_convert,
        data_schema=CONVERT_DATA_SCHEMA,
    ),
    define_tool(
        name="patch-ledger.verify_patches",
        title="Verify which patches a binary holds",
        description=(
            "Check a binary against a patch file (IPS, IPS32, IDA DIF, Patch Ledger JSON or x64dbg 1337): for each "
            "patch, whether the binary holds its patched bytes (applied), its recorded original bytes (original), "
            "neither (modified), or cannot be checked (unreadable: no file offset or past the end). Overlapping "
            "patches are resolved as layers, as the plugin does after an undo. Patches are located by file offset; "
            "segments map address-only patches (x64dbg) to file offsets."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA, description="Absolute path of the binary to check. "
                             + PATH_SCHEMA["description"]),
                "patch_path": dict(PATH_SCHEMA, description="Absolute path of the patch file. "
                                   + PATH_SCHEMA["description"]),
                "format": SOURCE_FORMAT_SCHEMA,
                "module": MODULE_SCHEMA,
                "image_base": IMAGE_BASE_SCHEMA,
                "segments": SEGMENTS_SCHEMA,
                "offset": _offset("Index of the first patch to return."),
                "limit": limit_schema(100, 1000, "Most patches to return (default 100)."),
            },
            ["path", "patch_path"],
        ),
        impl=_verify,
        data_schema=VERIFY_DATA_SCHEMA,
    ),
    define_tool(
        name="patch-ledger.encode_patches",
        title="Encode byte patches as a patch file",
        description=(
            "Encode byte patches given in the arguments (for example the patches made in a Binary Ninja session) as "
            "an IPS, IPS32, IDA DIF, x64dbg 1337 or Patch Ledger JSON patch file in memory. Overlapping patches are "
            "applied in order. Returns the encoded file (text for text formats, a preview for IPS) with size and "
            "SHA-256, the patches that the format could not hold, and overlapping pairs."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "patches": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_INPUT_PATCHES,
                    "description": "The patches, in application order: each needs patched_hex and an address or a "
                    "file_offset.",
                    "items": INPUT_PATCH_SCHEMA,
                },
                "target_format": TARGET_FORMAT_SCHEMA,
                "include_disabled": INCLUDE_DISABLED_SCHEMA,
                "rle": RLE_SCHEMA,
                "module_name": dict(MODULE_NAME_SCHEMA, description="Name written as the DIF file-name line or the "
                                    "x64dbg '>module' line; default 'input'."),
                "image_base": address_schema("x64dbg output only: the module's image base the RVAs are relative to."),
            },
            ["patches", "target_format"],
        ),
        impl=_encode_patches,
        data_schema=ENCODE_DATA_SCHEMA,
    ),
]
