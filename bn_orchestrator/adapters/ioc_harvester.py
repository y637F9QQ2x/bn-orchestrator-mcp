"""Adapter for the ioc-harvester plugin (IOC Harvester).

Four tools, one per way the plugin gets its text:

* ``ioc-harvester.scan`` (raw_bytes) -- the plugin's "Harvest IOCs from selection" command applied to a window
  of a file: the bytes are viewed as ASCII and as UTF-16LE at both alignments (non-ASCII replaced by NUL) and
  harvested with ``harvest.harvest``.  Positions are file offsets.
* ``ioc-harvester.scan_strings`` (bn_analysis) -- the plugin's "Harvest IOCs from strings" command: Binary
  Ninja's string table, supplied by the caller, is turned back into the bytes the plugin reads, decoded with
  ``harvest.blob_from_bytes`` and harvested.  Positions are virtual addresses.
* ``ioc-harvester.find_iocs`` (none) -- the same extraction over caller-supplied text (optionally refanged).
* ``ioc-harvester.decode_ipv4`` (none) -- the "Decode IPv4 and port" commands: a 32-bit constant or 4 bytes
  rendered as IPv4 addresses in both byte orders, with the plausibility heuristic and the port reading.

Every tool resolves its options through ``config.options_from_values``, the function the plugin builds its
``HarvestOptions`` with from its settings, so defaults (minimum confidence 0.4, public IPs only, deduplication)
are the plugin's own.
"""

from __future__ import annotations

import dataclasses
import heapq
import json
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..errors import AnalysisError, InputError
from .base import (
    BN_ANALYSIS,
    MAX_ADDRESS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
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

PLUGIN_ID = "ioc-harvester"
PACKAGE = "ioc_harvester"

#: ioc_harvester.core.models.IOC_TYPES, in report order (a test checks they agree with the core).
IOC_TYPES: Tuple[str, ...] = (
    "url",
    "domain",
    "ipv4",
    "ipv6",
    "email",
    "btc_address",
    "md5",
    "sha1",
    "sha256",
    "registry_key",
    "file_path",
)
#: ioc_harvester.bn_adapter.MAX_RANGE_BYTES: the largest selection the plugin scans in one go.
MAX_SCAN_BYTES = 16 << 20
#: Overlap in bytes between consecutive scan windows; longer than the byte span of the longest text an extractor
#: reads for one IOC in the widest view.  A URL body is capped at 2048 characters and the extractor reads one more
#: to reject a longer one, so ``https://`` plus 2049 characters is 2057 characters: 4114 bytes in UTF-16LE, plus
#: one byte for the odd alignment.  A path or registry key is capped at 1024 characters.
SCAN_OVERLAP = 4608
#: The byte views of ``bn_adapter.range_blobs``.
SCAN_VIEWS = ("ascii", "utf-16-le")
#: Longest supplied text for find_iocs (the core accepts 32 Mi characters; a model cannot relay that much).
MAX_TEXT_CHARS = 4 << 20
MAX_STRINGS = 20_000
MAX_STRING_CHARS = 65_536
MAX_REFS = 64
#: Largest integer a JSON client using IEEE doubles reads exactly; paging offsets above it cannot round-trip.
MAX_SAFE_INTEGER = (1 << 53) - 1
#: ioc_harvester.core.defang.MAX_DEFANG_LENGTH: the longest text the core refangs in one call.  Longer texts are
#: refanged piece by piece, cut after whitespace (no defanging token or scheme spans whitespace).
REFANG_CHUNK_CHARS = 1 << 20
#: Share of the server's response limit the IOC items of one page may fill; the page is shortened to fit, so a
#: page of long URLs or heavily referenced strings is cut (with next_offset) instead of failing as oversized.
_PAGE_BUDGET_SHARE = 0.75

#: Accepted string encodings -> the core's encoding names.  Binary Ninja's StringType names are accepted as is;
#: the byte order of a decoded UTF-16/32 value does not change its byte length, so the plain names mean LE.
STRING_ENCODINGS: Dict[str, str] = {
    "ascii": "latin-1",
    "latin-1": "latin-1",
    "AsciiString": "latin-1",
    "utf-8": "utf-8",
    "Utf8String": "utf-8",
    "utf-16": "utf-16-le",
    "utf-16-le": "utf-16-le",
    "utf-16-be": "utf-16-be",
    "Utf16String": "utf-16-le",
    "utf-32": "utf-32-le",
    "utf-32-le": "utf-32-le",
    "utf-32-be": "utf-32-be",
    "Utf32String": "utf-32-le",
}

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
PAGE_KEYS = ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]
#: The output form of a short byte string (base.bytes_preview): a lowercase-hex prefix, the full byte count,
#: and whether more bytes exist than are shown.  decode_ipv4 previews only the first 4 bytes.
PREVIEW = object_schema(
    {
        "hex": {"type": "string", "pattern": "^[0-9a-f]*$",
                "description": "The previewed bytes as lowercase hex (here the first 4 bytes of the input)."},
        "size": {"type": "integer", "minimum": 0, "description": "Number of bytes in the preview."},
        "truncated": {"type": "boolean",
                      "description": "True when more bytes exist than are shown in hex (never set here: only the "
                      "first 4 bytes are previewed)."},
    },
    ["hex", "size", "truncated"],
)


# ---------------------------------------------------------------------------
# shared schema fragments
# ---------------------------------------------------------------------------

def _option_properties() -> Dict[str, Any]:
    return {
        "types": {
            "type": "array",
            "items": {"enum": list(IOC_TYPES)},
            "minItems": 1,
            "maxItems": len(IOC_TYPES),
            "uniqueItems": True,
            "description": "IOC types to report (default: all): " + ", ".join(IOC_TYPES) + ".",
        },
        "min_confidence": {
            "type": "number",
            "minimum": 0,
            "maximum": 1,
            "description": "Drop IOCs whose heuristic confidence (0.0-1.0) is lower; default 0.4, the plugin's.",
        },
        "include_non_public": {
            "type": "boolean",
            "description": "Also report private, loopback, link-local, documentation, multicast and reserved IP "
            "addresses (default false).",
        },
        "dedupe": {
            "type": "boolean",
            "description": "Report each (type, value) once, at its lowest position, with its highest confidence "
            "(default true).",
        },
        "offset": dict(offset_schema("Index of the first IOC to return (paging; default 0)."), maximum=MAX_SAFE_INTEGER),
        "limit": limit_schema(100, 1000, "Most IOCs to return (paging; default 100, at most 1000)."),
    }


OPTIONS_SCHEMA = {
    "type": "object",
    "required": ["types", "min_confidence", "include_non_public", "dedupe"],
    "properties": {
        "types": {"type": "array", "items": {"enum": list(IOC_TYPES)}, "maxItems": len(IOC_TYPES)},
        "min_confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "include_non_public": {"type": "boolean"},
        "dedupe": {"type": "boolean"},
    },
}
COUNTS_SCHEMA = {
    "type": "object",
    "required": list(IOC_TYPES),
    "properties": {name: {"type": "integer", "minimum": 0} for name in IOC_TYPES},
}


def _page_schema(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": PAGE_KEYS,
        "properties": {"items": {"type": "array", "maxItems": 1000, "items": item}},
    }


def _ioc_item(position: str, position_schema: Dict[str, Any], extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    properties: Dict[str, Any] = {
        "type": {"enum": list(IOC_TYPES)},
        "value": {"type": "string", "minLength": 1},
        "defanged": {"type": "string"},
        position: position_schema,
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "raw": {"type": "string"},
    }
    properties.update(extra or {})
    return {"type": "object", "required": list(properties), "properties": properties}


# ---------------------------------------------------------------------------
# shared implementation helpers
# ---------------------------------------------------------------------------

def _core(ctx: CallContext) -> SimpleNamespace:
    """The core modules the tools use, imported lazily (a missing plugin answers plugin_unavailable)."""
    return SimpleNamespace(
        harvest=ctx.import_core(PLUGIN_ID, PACKAGE, "harvest"),
        config=ctx.import_core(PLUGIN_ID, PACKAGE, "config"),
        defang=ctx.import_core(PLUGIN_ID, PACKAGE, "defang"),
        errors=ctx.import_core(PLUGIN_ID, PACKAGE, "errors"),
    )


def _options(core: SimpleNamespace, args: Dict[str, Any], ctx: CallContext) -> Any:
    """``HarvestOptions`` through the plugin's own settings conversion; only given values are passed."""
    values: Dict[str, Any] = {}
    for argument in ("min_confidence", "types", "include_non_public", "dedupe"):
        if argument in args:
            values[argument] = args[argument]
    try:
        options, problems = core.config.options_from_values(**values)
    except core.errors.ParseError as exc:  # pragma: no cover - the schema admits only values the core accepts
        raise InputError(f"the harvest options are invalid: {exc}") from None
    for problem in problems:
        ctx.warn(problem)
    return options


def _describe_options(options: Any) -> Dict[str, Any]:
    return {
        "types": [name for name in IOC_TYPES if name in options.types],
        "min_confidence": options.min_confidence,
        "include_non_public": not options.public_only,
        "dedupe": options.dedupe,
    }


def _run_harvest(core: SimpleNamespace, blobs: Sequence[Any], options: Any, ctx: CallContext, what: str,
                 error_class: type) -> Any:
    """``harvest.harvest`` with cooperative cancellation and the core's limits surfaced."""
    try:
        result = core.harvest.harvest(blobs, options, should_cancel=ctx.should_stop)
    except core.errors.ParseError as exc:
        raise error_class(f"the IOC harvest of {what} failed: {exc}") from None
    if result.cancelled:
        ctx.check()  # timeout or cancelled
        ctx.mark_truncated(f"the harvest stopped early after {result.blobs_scanned} of {len(blobs)} text views")
    if result.truncated:
        ctx.mark_truncated(
            f"the plugin's result limit ({options.max_results} distinct IOCs, or its per-text extraction cap) was "
            "reached; the IOC list is incomplete"
        )
    return result


def _counts(iocs: Sequence[Any]) -> Dict[str, int]:
    counts = {name: 0 for name in IOC_TYPES}
    for ioc in iocs:
        counts[ioc.type] = counts.get(ioc.type, 0) + 1
    return counts


def _json_size(item: Any) -> int:
    """Bytes of ``item`` in the envelope's JSON form (lone surrogates count as the 3 bytes they become)."""
    text = json.dumps(item, ensure_ascii=False, separators=(",", ":"))
    return len(text.encode("utf-8", "surrogatepass"))


def _page_iocs(ctx: CallContext, items: List[Dict[str, Any]], offset: int, limit: int) -> Dict[str, Any]:
    """``ctx.page`` shortened so the IOC items stay within a share of the server's response limit.

    Without this, a page of long URLs or paths (or of IOCs in heavily referenced strings) fails as a whole with
    ``limit_exceeded``.  A shortened page keeps its requested ``limit`` and reports the next page in
    ``next_offset``; it always holds at least one item.
    """
    page = ctx.page(items, offset, limit)
    budget = int(ctx.config.limits().max_response_bytes * _PAGE_BUDGET_SHARE)
    used = 0
    for count, item in enumerate(page["items"]):
        used += _json_size(item) + 1
        if used > budget and count:
            end = offset + count
            page.update(items=page["items"][:count], returned=count, truncated=True, next_offset=end)
            ctx.mark_truncated(
                f"the page was shortened to {count} IOC(s) to stay within the server's response size limit; call "
                f"again with offset={end} for the next IOCs"
            )
            break
    return page


def _ioc_fields(core: SimpleNamespace, ioc: Any) -> Dict[str, Any]:
    return {
        "type": ioc.type,
        "value": ioc.value,
        "defanged": core.defang.defang(ioc.value, ioc.type),
        "confidence": ioc.confidence,
        "raw": ioc.raw,
    }


# ---------------------------------------------------------------------------
# ioc-harvester.scan (raw_bytes)
# ---------------------------------------------------------------------------

SCAN_IOC = _ioc_item("file_offset", {"type": "integer", "minimum": 0})
SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["window", "views", "options", "counts", "total", "complete", "iocs"],
    "properties": {
        "window": {
            "type": "object",
            "required": ["file_offset", "size", "file_size", "end_of_file", "next_file_offset"],
            "properties": {
                "file_offset": {"type": "integer", "minimum": 0},
                "size": {"type": "integer", "minimum": 0, "maximum": MAX_SCAN_BYTES},
                "file_size": {"type": "integer", "minimum": 0},
                "end_of_file": {"type": "boolean"},
                "next_file_offset": {"type": ["integer", "null"], "minimum": 0},
            },
        },
        "views": {
            "type": "array",
            "maxItems": 3,
            "items": {
                "type": "object",
                "required": ["encoding", "file_offset"],
                "properties": {"encoding": {"enum": list(SCAN_VIEWS)}, "file_offset": {"type": "integer"}},
            },
        },
        "options": OPTIONS_SCHEMA,
        "counts": COUNTS_SCHEMA,
        "total": {"type": "integer", "minimum": 0},
        "complete": {"type": "boolean"},
        "iocs": _page_schema(SCAN_IOC),
    },
}


def _view_blobs(core: SimpleNamespace, name: str, start: int, data: Any,
                encodings: Sequence[str]) -> Tuple[List[Any], List[Dict[str, Any]]]:
    """The views of ``ioc_harvester.bn_adapter.range_blobs`` over ``data`` (the bytes at file offset ``start``)."""
    blobs: List[Any] = []
    views: List[Dict[str, Any]] = []
    try:
        if data and "ascii" in encodings:
            blobs.append(core.harvest.blob_from_bytes(start, data, "latin-1", ascii_only=True))
            views.append({"encoding": "ascii", "file_offset": start})
        if "utf-16-le" in encodings:
            if len(data) >= 2:
                blobs.append(core.harvest.blob_from_bytes(start, data, "utf-16-le", ascii_only=True))
                views.append({"encoding": "utf-16-le", "file_offset": start})
            if len(data) >= 3:
                blobs.append(core.harvest.blob_from_bytes(start + 1, data[1:], "utf-16-le", ascii_only=True))
                views.append({"encoding": "utf-16-le", "file_offset": start + 1})
    except core.errors.ParseError as exc:
        raise AnalysisError(f"the bytes of {name} could not be decoded for scanning: {exc}") from None
    return blobs, views


def _rescan_window_start(core: SimpleNamespace, binary: Any, start: int, end: int, encodings: Sequence[str],
                         options: Any, ctx: CallContext, iocs: List[Any]) -> List[Any]:
    """``iocs`` with those of the window's first SCAN_OVERLAP bytes taken from a harvest that sees the text before.

    A window that starts inside an IOC (the previous window, which overlaps it, reports that IOC whole) sees
    only its tail, which can read as an IOC of its own: the last 40 digits of a SHA-256 as a SHA-1, the end of
    an e-mail address or of a URL host.  It also misses an IOC the core derives from one that starts before it,
    such as the host of a URL.  So the IOCs at offsets in ``[start, start + SCAN_OVERLAP)`` come from a second
    harvest of those bytes with SCAN_OVERLAP bytes of the text before them (and as much after them as the
    longest IOC needs): the IOCs a scan of the whole file finds there.
    """
    edge = start + SCAN_OVERLAP
    lead = max(0, start - SCAN_OVERLAP)
    stop = min(end, edge + SCAN_OVERLAP)
    blobs, _ = _view_blobs(core, binary.name, lead, binary.data[lead:stop], encodings)
    # Every sighting counts here: deduplication would fold one in this window into an earlier one before it.
    every = dataclasses.replace(options, dedupe=False)
    try:
        check = core.harvest.harvest(blobs, every, should_cancel=ctx.should_stop)
    except core.errors.ParseError as exc:  # pragma: no cover - the same bytes already decoded for the window
        raise AnalysisError(f"the IOC harvest of {binary.name} failed: {exc}") from None
    if check.cancelled:
        ctx.check()  # timeout or cancelled
    if check.cancelled or check.truncated:  # pragma: no cover - a few KiB cannot reach the core's result limit
        return iocs
    merged: Dict[Tuple[Any, ...], Any] = {}
    # The window's own IOCs past the edge, then the second harvest's within it, merged as harvest.harvest merges:
    # with deduplication one per (type, value) at its lowest offset with the highest confidence seen.
    for ioc in [ioc for ioc in iocs if ioc.offset >= edge] + [ioc for ioc in check.iocs if start <= ioc.offset < edge]:
        key: Tuple[Any, ...] = (ioc.type, ioc.value) if options.dedupe else (ioc.type, ioc.value, ioc.offset)
        current = merged.get(key)
        if current is None:
            merged[key] = ioc
            continue
        confidence = max(current.confidence, ioc.confidence)
        kept = ioc if ioc.offset < current.offset else current
        merged[key] = kept if kept.confidence == confidence else dataclasses.replace(kept, confidence=confidence)
    return core.harvest.sort_iocs(merged.values())


def _scan(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary  # any format: IOCs are harvested from the bytes as text, like the plugin's selection scan
    core = _core(ctx)
    options = _options(core, args, ctx)
    size = binary.size
    start = args["file_offset"]
    if size == 0:
        if start:
            raise InputError(f"file_offset {start} is beyond the end of {binary.name}, which is empty")
        ctx.warn(f"{binary.name} is empty; there is nothing to scan")
    elif start >= size:
        raise InputError(f"file_offset {start} is beyond the end of {binary.name} ({size} bytes)")
    end = min(size, start + args["max_bytes"])
    data = binary.data[start:end]
    encodings = args["encodings"]
    blobs, views = _view_blobs(core, binary.name, start, data, encodings)
    ctx.check()
    result = _run_harvest(core, blobs, options, ctx, binary.name, AnalysisError)
    end_of_file = end >= size
    next_offset: Optional[int] = None
    reported = result.iocs
    if start and not result.cancelled:
        # The window starts inside the file, possibly inside an IOC the previous window reported whole.
        reported = _rescan_window_start(core, binary, start, end, encodings, options, ctx, reported)
    if not end_of_file:
        # Overlap by SCAN_OVERLAP, or by half of a smaller window (so the next window still moves forward).
        overlap = min(SCAN_OVERLAP, (end - start) // 2)
        next_offset = end - overlap
        # The next window scans [next_offset, end) again and finds those IOCs whole; reporting them here too would
        # list an IOC cut at this window's end as a truncated value, and every other one twice.
        reported = [ioc for ioc in reported if ioc.offset < next_offset]
        if overlap >= SCAN_OVERLAP:
            overlap_note = f"the windows overlap by {overlap} bytes so an IOC cut at this window's end is found whole"
        elif overlap:
            overlap_note = (f"this window is small, so the windows overlap by only {overlap} bytes and an IOC longer "
                            "than that cut at this window's end may be reported truncated or missed; use a larger "
                            "max_bytes")
        else:
            overlap_note = ("this window is too small to overlap the next one, so an IOC cut at this window's end may "
                            "be reported truncated or missed; use a larger max_bytes")
        ctx.mark_truncated(
            f"only bytes {start}..{end} of {size} were scanned; call again with file_offset={next_offset} for "
            f"the rest, which reports the IOCs starting at or after that offset ({overlap_note})"
        )
    if size and not result.iocs and not result.cancelled:
        ctx.warn("no IOC was found in the scanned bytes with these options; text that is compressed, encrypted "
                 "or built at run time is not visible to a byte scan")
    iocs = []
    for ioc in reported:
        item = _ioc_fields(core, ioc)
        item["file_offset"] = ioc.offset
        iocs.append(item)
    return {
        "window": {
            "file_offset": start,
            "size": len(data),
            "file_size": size,
            "end_of_file": end_of_file,
            "next_file_offset": next_offset,
        },
        "views": views,
        "options": _describe_options(options),
        "counts": _counts(reported),
        "total": len(iocs),
        "complete": end_of_file and not result.truncated and not result.cancelled,
        "iocs": _page_iocs(ctx, iocs, args["offset"], args["limit"]),
    }


SCAN_INPUT_SCHEMA = object_schema(
    {
        "path": dict(PATH_SCHEMA),
        "file_offset": {
            "type": "integer",
            "minimum": 0,
            "maximum": MAX_SAFE_INTEGER,
            "default": 0,
            "description": "File offset at which the scanned window starts (default 0).",
        },
        "max_bytes": {
            "type": "integer",
            "minimum": 1,
            "maximum": MAX_SCAN_BYTES,
            "default": MAX_SCAN_BYTES,
            "description": "Size of the scanned window in bytes (default and maximum 16 MiB, the plugin's "
            "selection limit). Larger files are scanned window by window with file_offset.",
        },
        "encodings": {
            "type": "array",
            "items": {"enum": list(SCAN_VIEWS)},
            "minItems": 1,
            "maxItems": len(SCAN_VIEWS),
            "uniqueItems": True,
            "default": list(SCAN_VIEWS),
            "description": "Byte views to scan: 'ascii' (one byte per character) and 'utf-16-le' (at both byte "
            "alignments); default both. Non-ASCII characters are replaced by NUL in every view.",
        },
        **_option_properties(),
    },
    ["path"],
)


# ---------------------------------------------------------------------------
# ioc-harvester.scan_strings (bn_analysis)
# ---------------------------------------------------------------------------

STRING_REF = {
    "type": "object",
    "required": ["from", "function"],
    "properties": {"from": HEX, "function": {"anyOf": [HEX, {"type": "null"}]}},
}
STRINGS_IOC = _ioc_item(
    "address",
    HEX,
    {
        "string_address": {"anyOf": [HEX, {"type": "null"}]},
        "refs": {"type": "array", "maxItems": MAX_REFS, "items": STRING_REF},
    },
)
STRINGS_DATA_SCHEMA = {
    "type": "object",
    "required": ["strings", "options", "counts", "total", "complete", "iocs"],
    "properties": {
        "strings": {
            "type": "object",
            "required": ["supplied", "scanned", "skipped_empty", "not_latin1"],
            "properties": {
                "supplied": {"type": "integer", "minimum": 0},
                "scanned": {"type": "integer", "minimum": 0},
                "skipped_empty": {"type": "integer", "minimum": 0},
                "not_latin1": {"type": "integer", "minimum": 0},
            },
        },
        "options": OPTIONS_SCHEMA,
        "counts": COUNTS_SCHEMA,
        "total": {"type": "integer", "minimum": 0},
        "complete": {"type": "boolean"},
        "iocs": _page_schema(STRINGS_IOC),
    },
}

STRINGS_ANALYSIS_SCHEMA = object_schema(
    {
        "strings": {
            "type": "array",
            "maxItems": MAX_STRINGS,
            "description": "Binary Ninja's string table: one {address, value, encoding, refs} per row of bn_strings "
            "(or list_strings / list_all_strings / list_strings_filter): address = the string's start address, "
            "value = its text exactly as listed, encoding = its string type, refs = the referencing code sites "
            "bn_strings lists for it. Strings built by code at run time are not in this table.",
            "items": object_schema(
                {
                    "address": address_schema("Start address of the string."),
                    "value": {
                        "type": "string",
                        "maxLength": MAX_STRING_CHARS,
                        "description": "The decoded text of the string, unescaped, exactly as Binary Ninja lists it.",
                    },
                    "encoding": {
                        "enum": sorted(STRING_ENCODINGS),
                        "description": "The string's type (AsciiString, Utf8String, Utf16String, Utf32String, or an "
                        "encoding name); default AsciiString. It decides how character positions map to bytes.",
                    },
                    "refs": {
                        "type": "array",
                        "maxItems": MAX_REFS,
                        "description": "Optional code sites that reference the string (bn_strings lists them per "
                        "row): {from: the referencing instruction address, function: the start of its function}.",
                        "items": object_schema(
                            {
                                "from": address_schema("Address of the referencing instruction."),
                                "function": address_schema("Start address of the function containing it."),
                            },
                            ["from"],
                        ),
                    },
                },
                ["address", "value"],
            ),
        },
    },
    ["strings"],
    description="String data obtained from Binary Ninja.",
)


def _string_bytes(value: str, encoding: str) -> Optional[bytes]:
    """The bytes Binary Ninja read for a string of ``encoding`` whose decoded text is ``value``.

    ``None`` when a Latin-1 (ASCII) string holds characters beyond U+00FF, which no byte decodes to.
    """
    if encoding == "latin-1":
        try:
            return value.encode("latin-1")
        except UnicodeEncodeError:
            return None
    if encoding == "utf-8":
        try:
            return value.encode("utf-8", "surrogateescape")  # undecodable bytes the plugin keeps as escapes
        except UnicodeEncodeError:
            return value.encode("utf-8", "surrogatepass")
    return value.encode(encoding, "surrogatepass")


def _containing_strings(spans: Sequence[Tuple[int, int, int]], addresses: Sequence[int]) -> List[Optional[int]]:
    """For each address, the index of a supplied string whose bytes ``[begin, end)`` contain it, else ``None``.

    ``spans`` are ``(begin, end, index)``.  Among overlapping strings the innermost wins: the one starting last,
    then the shortest, then the earliest supplied.  One sweep over both lists sorted by address: exact for any overlap, and
    O((strings + addresses) log strings) however the strings nest.
    """
    owners: List[Optional[int]] = [None] * len(addresses)
    ordered_spans = sorted(spans)
    active: List[Tuple[int, int, int]] = []  # heap of (-begin, end, index)
    next_span = 0
    for position in sorted(range(len(addresses)), key=addresses.__getitem__):
        address = addresses[position]
        while next_span < len(ordered_spans) and ordered_spans[next_span][0] <= address:
            begin, end, index = ordered_spans[next_span]
            heapq.heappush(active, (-begin, end, index))
            next_span += 1
        while active and active[0][1] <= address:  # ended before this address (addresses only grow)
            heapq.heappop(active)
        if active:
            owners[position] = active[0][2]
    return owners


def _scan_strings(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx)
    options = _options(core, args, ctx)
    supplied = args["analysis"]["strings"]
    blobs: List[Any] = []
    spans: List[Tuple[int, int, int]] = []
    refs_by_string: Dict[int, List[Dict[str, Any]]] = {}
    string_starts: Dict[int, int] = {}
    skipped = not_latin1 = 0
    for index, item in enumerate(supplied):
        where = f"$.analysis.strings[{index}]"
        address = parse_address(item["address"], f"{where}.address")
        encoding = STRING_ENCODINGS[item.get("encoding", "AsciiString")]
        raw = _string_bytes(item["value"], encoding)
        if raw is None:  # characters no Latin-1 byte decodes to: read it as UTF-8 instead
            not_latin1 += 1
            encoding = "utf-8"
            raw = _string_bytes(item["value"], encoding)
        if not raw:  # the plugin skips strings without bytes
            skipped += 1
            continue
        if address + len(raw) - 1 > MAX_ADDRESS:
            raise InputError(f"{where} runs past the end of the 64-bit address space ({len(raw)} bytes at "
                             f"{hex_address(address)})")
        try:
            blobs.append(core.harvest.blob_from_bytes(address, raw, encoding))
        except core.errors.ParseError as exc:
            raise InputError(f"{where} cannot be decoded as {encoding}: {exc}") from None
        spans.append((address, address + len(raw), index))
        string_starts[index] = address
        refs_by_string[index] = [
            {
                "from": hex_address(parse_address(ref["from"], f"{where}.refs[{number}].from")),
                "function": hex_address(parse_address(ref["function"], f"{where}.refs[{number}].function"))
                if "function" in ref else None,
            }
            for number, ref in enumerate(item.get("refs", []))
        ]
    ctx.check()
    if not_latin1:
        ctx.warn(f"{not_latin1} string(s) declared as ASCII hold characters beyond U+00FF and were read as UTF-8; "
                 "addresses inside them may be off if that is not how the binary stores them")
    if not supplied:
        ctx.warn("no strings were supplied, so no IOC can be found; pass Binary Ninja's string table "
                 "(bn_strings) in analysis.strings")
    result = _run_harvest(core, blobs, options, ctx, "the supplied strings", InputError)
    if blobs and not result.iocs and not result.cancelled:
        ctx.warn("no IOC was found in the supplied strings with these options; strings Binary Ninja did not list "
                 "(built at run time, encrypted, or not supplied) are not covered")
    owners = _containing_strings(spans, [ioc.offset for ioc in result.iocs])
    iocs = []
    for ioc, owner in zip(result.iocs, owners):
        item = _ioc_fields(core, ioc)
        item["address"] = hex_address(ioc.offset)
        item["string_address"] = hex_address(string_starts[owner]) if owner is not None else None
        item["refs"] = refs_by_string[owner] if owner is not None else []
        iocs.append(item)
    return {
        "strings": {
            "supplied": len(supplied),
            "scanned": result.blobs_scanned,
            "skipped_empty": skipped,
            "not_latin1": not_latin1,
        },
        "options": _describe_options(options),
        "counts": _counts(result.iocs),
        "total": len(iocs),
        "complete": not result.truncated and not result.cancelled,
        "iocs": _page_iocs(ctx, iocs, args["offset"], args["limit"]),
    }


# ---------------------------------------------------------------------------
# ioc-harvester.find_iocs (none)
# ---------------------------------------------------------------------------

TEXT_IOC = _ioc_item("offset", {"type": "integer", "minimum": 0})
TEXT_DATA_SCHEMA = {
    "type": "object",
    "required": ["text_length", "refanged", "options", "counts", "total", "complete", "iocs"],
    "properties": {
        "text_length": {"type": "integer", "minimum": 0},
        "refanged": {"type": "boolean"},
        "options": OPTIONS_SCHEMA,
        "counts": COUNTS_SCHEMA,
        "total": {"type": "integer", "minimum": 0},
        "complete": {"type": "boolean"},
        "iocs": _page_schema(TEXT_IOC),
    },
}


_WHITESPACE = " \t\n\r\f\v"


def _refang(core: SimpleNamespace, text: str, ctx: CallContext) -> str:
    """``defang.refang`` over a text of any length the schema admits.

    The core refangs at most :data:`REFANG_CHUNK_CHARS` characters per call, so a longer text is refanged piece by
    piece, each piece ending in whitespace.  No refang token or ``hxxp://`` scheme contains whitespace and the
    scheme's look-behind treats a piece start like the whitespace before it, so the result equals refanging the
    whole text at once.
    """
    pieces: List[str] = []
    position = 0
    while position < len(text):
        end = position + REFANG_CHUNK_CHARS
        if end < len(text):
            window = text[position:end]
            cut = max(window.rfind(char) for char in _WHITESPACE)
            if cut < 0:
                raise InputError(
                    f"the text cannot be refanged: characters {position}..{end} hold no whitespace, and the plugin "
                    f"refangs at most {REFANG_CHUNK_CHARS} characters at a time; split the text or pass refang=false"
                )
            end = position + cut + 1
        try:
            pieces.append(core.defang.refang(text[position:end]))
        except core.errors.ParseError as exc:  # pragma: no cover - every piece is within the core's limit
            raise InputError(f"the text could not be refanged: {exc}") from None
        position = end
        ctx.check()
    return "".join(pieces)


def _find_iocs(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx)
    options = _options(core, args, ctx)
    text = args["text"]
    if args["refang"]:
        text = _refang(core, text, ctx)
    try:
        # Latin-1 is fixed-width, so the offsets the core maps back are character indexes into the text.
        blob = core.harvest.StringBlob(0, text, "latin-1")
    except core.errors.ParseError as exc:  # pragma: no cover - the schema bounds the text below the core's cap
        raise InputError(f"the text cannot be scanned: {exc}") from None
    result = _run_harvest(core, [blob], options, ctx, "the supplied text", InputError)
    if text and not result.iocs and not result.cancelled:
        ctx.warn("no IOC was found in the text with these options")
    iocs = []
    for ioc in result.iocs:
        item = _ioc_fields(core, ioc)
        item["offset"] = ioc.offset
        iocs.append(item)
    return {
        "text_length": len(text),
        "refanged": args["refang"],
        "options": _describe_options(options),
        "counts": _counts(result.iocs),
        "total": len(iocs),
        "complete": not result.truncated and not result.cancelled,
        "iocs": _page_iocs(ctx, iocs, args["offset"], args["limit"]),
    }


TEXT_INPUT_SCHEMA = object_schema(
    {
        "text": {
            "type": "string",
            "maxLength": MAX_TEXT_CHARS,
            "description": "The text to search (a report, a decoded string, a log excerpt); at most 4 Mi characters.",
        },
        "refang": {
            "type": "boolean",
            "default": False,
            "description": "Undo defanging (hxxp, [.], [at], ...) before searching (default false); offsets then "
            "refer to the refanged text. A text over 1 Mi characters is refanged in pieces cut at whitespace, so it "
            "needs whitespace at least once per 1 Mi characters.",
        },
        **_option_properties(),
    },
    ["text"],
)


# ---------------------------------------------------------------------------
# ioc-harvester.decode_ipv4 (none)
# ---------------------------------------------------------------------------

INTERPRETATION = {
    "type": "object",
    "required": ["byte_order", "ipv4", "plausible"],
    "properties": {
        "byte_order": {"enum": ["network", "little_endian"]},
        "ipv4": {"type": "string", "pattern": r"^\d{1,3}(\.\d{1,3}){3}$"},
        "plausible": {"type": "boolean"},
    },
}
IPV4_DATA_SCHEMA = {
    "type": "object",
    "required": ["input", "interpretations", "port", "lines"],
    "properties": {
        "input": {
            "type": "object",
            "required": ["kind", "value", "bytes", "address"],
            "properties": {
                "kind": {"enum": ["value", "bytes"],
                         "description": "'value' when the input was a 32-bit constant, 'bytes' when it was raw bytes."},
                "value": {"anyOf": [HEX, {"type": "null"}],
                          "description": "The 32-bit constant as a 0x hex string when kind is 'value', else null."},
                "bytes": {"anyOf": [PREVIEW, {"type": "null"}],
                          "description": "A preview of the first 4 input bytes when kind is 'bytes', else null."},
                "address": {"anyOf": [HEX, {"type": "null"}],
                            "description": "The address the bytes were read from as a 0x hex string, or null."},
            },
        },
        "interpretations": {"type": "array", "minItems": 2, "maxItems": 2, "items": INTERPRETATION},
        "port": {
            "anyOf": [
                {
                    "type": "object",
                    "required": ["value", "swapped"],
                    "properties": {
                        "value": {"type": "integer", "minimum": 0, "maximum": 0xFFFF},
                        "swapped": {"type": "integer", "minimum": 0, "maximum": 0xFFFF},
                    },
                },
                {"type": "null"},
            ]
        },
        "lines": {"type": "array", "maxItems": 8, "items": {"type": "string"}},
    },
}


def _decode_ipv4(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    has_value, has_bytes = "value" in args, "data_hex" in args
    if has_value == has_bytes:
        raise InputError("pass exactly one of value (a 32-bit constant) and data_hex (bytes as stored in memory)")
    if "address" in args and not has_bytes:
        raise InputError("address labels data_hex; it cannot be used with value")
    ip_render = ctx.import_core(PLUGIN_ID, PACKAGE, "ip_render")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    try:
        if has_value:
            value = parse_address(args["value"], "value")
            if value > 0xFFFFFFFF:
                raise InputError(f"value {hex_address(value)} does not fit in 32 bits")
            number = value
            port = {"value": value, "swapped": ip_render.htons(value)} if value <= 0xFFFF else None
            lines = ip_render.describe_ipv4_value(value)
            source = {"kind": "value", "value": hex_address(value), "bytes": None, "address": None}
        else:
            data = parse_hex_bytes(args["data_hex"], "data_hex")
            address = parse_address(args["address"], "address") if "address" in args else None
            lines = ip_render.describe_ipv4_bytes(data, address)  # rejects fewer than 4 bytes
            number = int.from_bytes(data[:4], "big")  # in_addr is stored in network byte order
            first_two = int.from_bytes(data[:2], "big")
            port = {"value": first_two, "swapped": ip_render.htons(first_two)}
            source = {
                "kind": "bytes",
                "value": None,
                "bytes": bytes_preview(data[:4]),
                "address": hex_address(address) if address is not None else None,
            }
            if len(data) > 4:
                ctx.warn(f"only the first 4 of the {len(data)} bytes were interpreted")
        swapped = ip_render.bswap32(number)
        interpretations = [
            {"byte_order": "network", "ipv4": ip_render.int_to_ipv4(number),
             "plausible": ip_render.is_plausible_ip(number)},
            {"byte_order": "little_endian", "ipv4": ip_render.int_to_ipv4(number, little_endian=True),
             "plausible": ip_render.is_plausible_ip(swapped)},
        ]
    except errors.ParseError as exc:
        raise InputError(f"the input cannot be decoded as an IPv4 address: {exc}") from None
    return {"input": source, "interpretations": interpretations, "port": port, "lines": list(lines)}


IPV4_INPUT_SCHEMA = object_schema(
    {
        "value": {
            "type": ["integer", "string"],
            "minimum": 0,
            "maximum": 0xFFFFFFFF,
            "pattern": r"^(0[xX][0-9a-fA-F]{1,8}|[0-9]{1,10})$",
            "description": "A 32-bit constant (for example an immediate operand), as an integer or a 0x hex string.",
        },
        "data_hex": hex_bytes_schema(
            "Bytes as stored in memory (for example a struct in_addr / sockaddr_in field), two hex digits per byte; "
            "at least 4, only the first 4 are interpreted.",
            16,
        ),
        "address": address_schema("Optional address the data_hex bytes were read from (shown in the lines)."),
    },
    [],
)


# ---------------------------------------------------------------------------
# the tools
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="ioc-harvester.scan",
        title="Scan a file for indicators of compromise",
        description=(
            "Harvest indicators of compromise (URLs, domains, IPv4/IPv6 addresses, e-mail addresses, Bitcoin "
            "addresses, MD5/SHA-1/SHA-256 hashes, registry keys, file paths) from the bytes of a file of any "
            "format, viewed as ASCII and UTF-16LE text exactly like the plugin's selection scan. Returns each IOC "
            "with its normalized and defanged value, file offset, heuristic confidence and matched text, per-type "
            "counts, and the scanned window (files over 16 MiB are scanned window by window)."
        ),
        requirement=RAW_BYTES,
        input_schema=SCAN_INPUT_SCHEMA,
        impl=_scan,
        data_schema=SCAN_DATA_SCHEMA,
    ),
    define_tool(
        name="ioc-harvester.scan_strings",
        title="Scan Binary Ninja strings for indicators of compromise",
        description=(
            "Harvest indicators of compromise from Binary Ninja's string table, exactly like the plugin's "
            "\"Harvest IOCs from strings\" command. Returns each IOC with its normalized and defanged value, "
            "virtual address, confidence and matched text, the string containing it and that string's supplied "
            "referencing code sites, plus per-type counts."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_strings", "list_strings", "list_all_strings", "list_strings_filter"],
        input_schema=object_schema({"analysis": STRINGS_ANALYSIS_SCHEMA, **_option_properties()}, ["analysis"]),
        impl=_scan_strings,
        data_schema=STRINGS_DATA_SCHEMA,
    ),
    define_tool(
        name="ioc-harvester.find_iocs",
        title="Find indicators of compromise in text",
        description=(
            "Find indicators of compromise in supplied text (optionally refanging hxxp/[.]-style defanged "
            "indicators first) with the plugin's validated extractors. Returns each IOC with its normalized and "
            "defanged value, character offset, confidence and matched text, plus per-type counts."
        ),
        requirement=NONE,
        input_schema=TEXT_INPUT_SCHEMA,
        impl=_find_iocs,
        data_schema=TEXT_DATA_SCHEMA,
    ),
    define_tool(
        name="ioc-harvester.decode_ipv4",
        title="Decode a constant or bytes as an IPv4 address",
        description=(
            "Interpret a 32-bit constant, or 4 bytes as stored in memory, as an IPv4 address in network and in "
            "little-endian byte order, with the plugin's plausibility check and the 16-bit port reading. Returns "
            "both interpretations, the port, and the plugin's report lines."
        ),
        requirement=NONE,
        input_schema=IPV4_INPUT_SCHEMA,
        impl=_decode_ipv4,
        data_schema=IPV4_DATA_SCHEMA,
    ),
]
