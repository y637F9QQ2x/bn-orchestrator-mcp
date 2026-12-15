"""Adapter for the log-timeline plugin (Log Timeline): raw_bytes tools for timeline exports and log files.

Log Timeline records the messages Binary Ninja logs and saves them as JSON, JSON Lines, CSV or text
(exports, and the plugin's rotating log file).  Its core reads those files back from bytes and filters
the entries; that is exactly what the plugin's "Open Saved Timeline..." command does (``load_file`` with
``keep_newest=True``, then ``LogFilter.resolved(...).apply(...)``).  ``load_file`` takes a path, so the
adapter calls its byte-level counterparts (``detect_format`` and ``read_json`` / ``read_jsonl`` /
``read_csv`` / ``read_text``) with the same options on the bytes the secure loader read.

A timeline file holds log messages, not Binary Ninja analysis (no IL, cross-references or functions), so
both tools are ``raw_bytes``.  Live capture (the log listener, the ring buffer, the file sink) only exists
inside a running Binary Ninja and is not exposed.
"""

from __future__ import annotations

import dataclasses
import json
import math
import re
from typing import Any, Callable, Dict, List, Optional, Sequence

from ..errors import AnalysisError, InputError, LimitExceededError, UnsupportedBinaryError
from .base import (
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
)
from .deep_search import exponential_regex, regex_line_limit

PLUGIN_ID = "log-timeline"
PACKAGE = "log_timeline"

MAX_ENTRIES = 1_000_000  # log_timeline.core.importers.MAX_ENTRIES: the most entries one read keeps
MAX_MESSAGE_CHARS = 65_536  # log_timeline.core.models.MAX_MESSAGE_CHARS: the core never keeps longer text
MAX_UTC_OFFSET_MINUTES = 1439  # log_timeline.core.formatter.MAX_UTC_OFFSET (86340 s) in minutes
MAX_TOP = 50  # most loggers / sessions listed by count (the distinct total is always reported)
MAX_SAFE_INTEGER = (1 << 53) - 1
PAGE_BUDGET_SHARE = 0.75  # share of the server's response limit one page of entries may use
REGEX_APPLY_CHUNK = 16  # entries one regex filter call covers, so the stop callback runs between short calls
LEVELS = ("debug", "info", "warning", "error", "alert")  # log_timeline.core.models.LEVELS, lower case
FORMATS = ("json", "jsonl", "csv", "text")  # log_timeline.core.importers.FORMATS
FORMAT_LABELS = {"json": "JSON", "jsonl": "JSON Lines", "csv": "CSV", "text": "text"}  # as the plugin names them
LENIENT_FORMATS = frozenset({"jsonl", "csv", "text"})  # log_timeline.plugin.LENIENT_FORMATS: JSON is always strict
TIMELINE_FORMATS = ("raw", "empty")  # loader sniff results a timeline file can have (never an executable)

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
TIME = {
    "type": ["object", "null"],
    "required": ["timestamp", "time"],
    "properties": {
        "timestamp": {"type": "integer", "description": "Unix seconds (rounded down)."},
        "time": {"type": "string", "description": "ISO 8601 UTC time with microseconds."},
    },
}
ENTRY = {
    "type": "object",
    "required": [
        "index", "timestamp", "time", "level", "logger", "session", "thread", "sequence", "message",
        "stack_trace", "clipped", "text",
    ],
    "properties": {
        "index": {
            "type": "integer",
            "minimum": 0,
            "description": "Position among the loaded entries (file order, after any oldest entries left out).",
        },
        "timestamp": {"type": "integer"},
        "time": {"type": "string"},
        "level": {"enum": list(LEVELS)},
        "logger": {"type": ["string", "null"]},
        "session": {"type": ["string", "null"]},
        "thread": {"anyOf": [HEX, {"type": "null"}]},
        "sequence": {"type": ["integer", "null"], "minimum": 0},
        "message": {"type": "string"},
        "stack_trace": {"type": ["string", "null"]},
        "clipped": {"type": "boolean"},
        "text": {"type": ["string", "null"]},
    },
}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": ENTRY}},
}
LEVEL_COUNTS = {
    "type": "object",
    "required": list(LEVELS),
    "properties": {level: {"type": "integer", "minimum": 0} for level in LEVELS},
    "additionalProperties": False,
}
TOP = {
    "type": "object",
    "required": ["items", "distinct"],
    "properties": {
        "items": {
            "type": "array",
            "maxItems": MAX_TOP,
            "items": {
                "type": "object",
                "required": ["name", "count"],
                "properties": {"name": {"type": ["string", "null"]}, "count": {"type": "integer", "minimum": 1}},
            },
        },
        "distinct": {"type": "integer", "minimum": 0},
    },
}
TIMELINE = {
    "type": "object",
    "required": [
        "format", "entries", "chars", "skipped", "first_problem", "incomplete_tail", "dropped", "dropped_reason",
        "origin", "earliest", "latest", "duration_s", "chronological",
    ],
    "properties": {
        "format": {"enum": list(FORMATS)},
        "entries": {"type": "integer", "minimum": 0, "maximum": MAX_ENTRIES},
        "chars": {"type": "integer", "minimum": 0},
        "skipped": {"type": "integer", "minimum": 0},
        "first_problem": {"type": ["string", "null"]},
        "incomplete_tail": {"type": "boolean"},
        "dropped": {"type": "integer", "minimum": 0},
        "dropped_reason": {"type": ["string", "null"]},
        "origin": TIME,
        "earliest": TIME,
        "latest": TIME,
        "duration_s": {"type": ["number", "null"], "minimum": 0},
        "chronological": {"type": "boolean"},
    },
}
PARSE_DATA_SCHEMA = {
    "type": "object",
    "required": ["timeline", "levels", "loggers", "sessions", "threads", "order", "entries"],
    "properties": {
        "timeline": TIMELINE,
        "levels": LEVEL_COUNTS,
        "loggers": TOP,
        "sessions": TOP,
        "threads": {"type": "object", "required": ["distinct"], "properties": {"distinct": {"type": "integer"}}},
        "order": {"enum": ["oldest_first", "newest_first"]},
        "entries": PAGE,
    },
}
FIND_DATA_SCHEMA = {
    "type": "object",
    "required": ["timeline", "filter", "matched", "levels", "order", "entries"],
    "properties": {
        "timeline": TIMELINE,
        "filter": {
            "type": "object",
            "required": ["description", "empty", "since", "until", "utc_offset_minutes", "now", "origin"],
            "properties": {
                "description": {"type": "string"},
                "empty": {"type": "boolean"},
                "since": TIME,
                "until": TIME,
                "utc_offset_minutes": {"type": "integer"},
                "now": TIME,
                "origin": TIME,
            },
        },
        "matched": {"type": "integer", "minimum": 0},
        "levels": LEVEL_COUNTS,
        "order": {"enum": ["oldest_first", "newest_first"]},
        "entries": PAGE,
    },
}


class _Core:
    """The core modules one call uses, imported lazily through ``ctx.import_core``."""

    __slots__ = ("errors", "filters", "formatter", "importers")

    def __init__(self, ctx: CallContext) -> None:
        self.importers = ctx.import_core(PLUGIN_ID, PACKAGE, "importers")
        self.errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
        self.filters = ctx.import_core(PLUGIN_ID, PACKAGE, "filters")
        self.formatter = ctx.import_core(PLUGIN_ID, PACKAGE, "formatter")


def _stopper(ctx: CallContext, cancelled: Callable[[str], BaseException]) -> Callable[[int, int], None]:
    """A core ``progress(done, total)`` callback that stops the core once the call must stop."""

    def progress(done: int, total: int) -> None:
        if ctx.should_stop():
            raise cancelled("stopped by the orchestrator")

    return progress


def _cancelled(ctx: CallContext) -> None:
    """The core raised ``Cancelled``: report the precise reason (only the stop callback raises it)."""
    ctx.check()


# ---------------------------------------------------------------------------
# reading
# ---------------------------------------------------------------------------

def _read(args: Dict[str, Any], ctx: CallContext, core: _Core) -> Any:
    """The core's ``ReadResult`` for the loaded file, read as the plugin opens a saved timeline."""
    binary = ctx.binary
    if binary.format not in TIMELINE_FORMATS:
        raise UnsupportedBinaryError(
            f"{binary.name} is {binary.format!r} data (an executable), not a Log Timeline export or log file "
            "(JSON, JSON Lines, CSV or text)",
            details={"format": binary.format, "supported": list(TIMELINE_FORMATS)},
        )
    importers, errors = core.importers, core.errors
    # JSON Lines, CSV and text are read line by line, as the plugin streams them from a file: the loader's file
    # size limit (BN_ORCH_MAX_FILE_BYTES) already bounds them.  A JSON document is parsed whole (the plugin streams
    # only documents larger than MAX_INPUT_BYTES, which ``read_json`` cannot), so it stays within MAX_INPUT_BYTES.
    json_max_bytes = importers.MAX_INPUT_BYTES
    max_bytes = max(binary.size, json_max_bytes)
    fmt = args["format"]
    if fmt == "auto":
        try:  # by extension (.json, .jsonl, .ndjson, .csv), else by content, as load_file decides
            fmt = importers.detect_format(binary.data, binary.name, max_bytes=max_bytes)
        except errors.ParseError as exc:
            raise UnsupportedBinaryError(
                f"{binary.name} is not a Log Timeline export or log file: {exc}", details={"format": binary.format}
            ) from None
    if fmt in ("json", "jsonl"):
        # a record may nest objects and arrays freely, and the reader keeps up to max_entries of them: parsed,
        # such a file takes up to about 50 times its size (text and CSV lines stay well below that)
        ctx.require_document(binary, "JSON and JSON Lines timelines")
    if fmt == "json" and binary.size > json_max_bytes:
        raise LimitExceededError(
            f"{binary.name} is {binary.size} bytes long; the Log Timeline reader takes JSON documents of at most "
            f"{json_max_bytes} bytes (JSON Lines, CSV and text files are read line by line and may be larger)",
            details={"size": binary.size, "max_bytes": json_max_bytes, "format": "json"},
        )
    lenient = args["lenient"]
    if lenient and fmt not in LENIENT_FORMATS:
        ctx.warn("JSON documents are always read strictly; lenient applies only to JSON Lines, CSV and text.")
    options: Dict[str, Any] = {
        "max_entries": args["max_entries"],
        "max_bytes": max_bytes,
        "progress": _stopper(ctx, errors.Cancelled),
        "keep_newest": True,  # as the plugin opens saved timelines: the newest entries that fit are kept
    }
    try:
        if fmt == "json":
            result = importers.read_json(binary.data, **dict(options, max_bytes=json_max_bytes))
        else:
            reader = {"jsonl": importers.read_jsonl, "csv": importers.read_csv, "text": importers.read_text}[fmt]
            result = reader(binary.data, lenient=lenient, allow_incomplete_tail=True, **options)
    except errors.Cancelled:
        _cancelled(ctx)
        raise
    except errors.LimitError as exc:
        raise LimitExceededError(f"{binary.name} exceeds a limit of the Log Timeline reader: {exc}") from None
    except errors.ParseError as exc:
        hint = ""
        if fmt in LENIENT_FORMATS and not lenient:
            hint = "; pass lenient=true to skip the records that cannot be read"
        elif args["format"] != "auto":
            hint = "; omit format to detect it from the file"
        raise AnalysisError(
            f"{binary.name} cannot be read as {FORMAT_LABELS[fmt]}: {exc}{hint}",
            details={"format": fmt, "line": exc.line, "offset": exc.offset},
        ) from None
    _report_read(result, ctx)
    return result


def _count(number: int, singular: str, plural: Optional[str] = None) -> str:
    return f"{number:,} {singular if number == 1 else (plural or singular + 's')}"


def _report_read(result: Any, ctx: CallContext) -> None:
    """The plugin's notes about a read (``Controller._read_notes``), as warnings."""
    if result.skipped:
        ctx.warn(
            f"Skipped {_count(result.skipped, 'record')} that could not be read (first problem: {result.first_problem})."
        )
    if result.incomplete_tail:
        ctx.warn("Ignored an incomplete last record (the file was still being written or the writer stopped).")
    if result.dropped:
        ctx.mark_truncated(
            f"Loaded only the newest {_count(len(result.entries), 'entry', 'entries')}: the file holds "
            f"{result.dropped_reason}, so the {_count(result.dropped, 'oldest entry', 'oldest entries')} "
            f"{'was' if result.dropped == 1 else 'were'} left out."
        )
    if result.format == "text":
        ctx.warn("Text files keep the times with the precision they were written with.")
    if not result.entries:
        ctx.warn("The file holds no log entries.")


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------

def _time(core: _Core, value: Optional[float]) -> Optional[Dict[str, Any]]:
    if value is None:
        return None
    return {"timestamp": math.floor(value), "time": core.formatter.format_absolute(value, 0, precision=6)}


def _timeline(core: _Core, result: Any) -> Dict[str, Any]:
    stamps = [entry.timestamp for entry in result.entries]
    earliest = min(stamps) if stamps else None
    latest = max(stamps) if stamps else None
    return {
        "format": result.format,
        "entries": len(stamps),
        "chars": result.chars,
        "skipped": result.skipped,
        "first_problem": result.first_problem,
        "incomplete_tail": result.incomplete_tail,
        "dropped": result.dropped,
        "dropped_reason": result.dropped_reason,
        "origin": _time(core, result.origin),
        "earliest": _time(core, earliest),
        "latest": _time(core, latest),
        "duration_s": None if earliest is None or latest is None else latest - earliest,
        "chronological": all(before <= after for before, after in zip(stamps, stamps[1:])),
    }


def _level_counts(entries: Sequence[Any]) -> Dict[str, int]:
    counts = dict.fromkeys(LEVELS, 0)
    for entry in entries:
        counts[entry.level.lower()] += 1
    return counts


def _top(values: Sequence[str]) -> Dict[str, Any]:
    counts: Dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return {"items": [{"name": name or None, "count": count} for name, count in ranked[:MAX_TOP]], "distinct": len(counts)}


def _json_size(item: Any) -> int:
    """Bytes of ``item`` in the envelope's JSON form (lone surrogates count as the 3 bytes they become)."""
    return len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "surrogatepass"))


def _clip(text: str, limit: int) -> tuple:
    return (text, False) if len(text) <= limit else (text[:limit], True)


class _EntryWriter:
    """Curated JSON for entries: clipped text, hex thread ids, optional rendering by the core's formatter."""

    def __init__(self, core: _Core, ctx: CallContext, args: Dict[str, Any]) -> None:
        self._core = core
        self._ctx = ctx
        self._limit = args["max_message_chars"]
        self._render = args["render_text"]
        self._offset = args["utc_offset_minutes"] * 60
        self.clipped = 0

    def __call__(self, index: int, entry: Any, limit: Optional[int] = None) -> Dict[str, Any]:
        limit = self._limit if limit is None else limit
        message, cut_message = _clip(entry.message, limit)
        trace, cut_trace = _clip(entry.stack_trace, limit)
        clipped = cut_message or cut_trace
        self.clipped += clipped
        text = None
        if self._render:
            shown = dataclasses.replace(entry, message=message, stack_trace=trace) if clipped else entry
            text = self._core.formatter.format_entry(shown, utc_offset=self._offset, show_thread=True)
        sequence = entry.sequence
        if sequence is not None and sequence > MAX_SAFE_INTEGER:
            self._ctx.warn("A sequence number above 2**53-1 cannot be represented in JSON and is reported as null.")
            sequence = None
        return {
            "index": index,
            "timestamp": math.floor(entry.timestamp),
            "time": self._core.formatter.format_absolute(entry.timestamp, 0, precision=6),
            "level": entry.level.lower(),
            "logger": entry.logger or None,
            "session": entry.session or None,
            "thread": None if entry.thread is None else f"0x{entry.thread:x}",
            "sequence": sequence,
            "message": message,
            "stack_trace": trace or None,
            "clipped": clipped,
            "text": text,
        }

    def fitted(self, index: int, entry: Any, item: Dict[str, Any], budget: int) -> tuple:
        """``(item, limit)``: ``item`` re-clipped to the longest text that keeps it within ``budget`` bytes of
        JSON (``limit`` is ``None`` when it already fits).  Halving the limit takes at most 17 renderings."""
        limit = self._limit
        size = _json_size(item) + 1
        if size <= budget:
            return item, None
        while size > budget and limit > 1:
            limit = max(1, min(limit // 2, limit * budget // size))
            item = self(index, entry, limit)
            size = _json_size(item) + 1
        return item, limit

    def finish(self) -> None:
        if self.clipped:
            self._ctx.mark_truncated(
                f"{_count(self.clipped, 'entry', 'entries')} on this page had a message or stack trace longer than "
                f"max_message_chars ({self._limit}) and {'was' if self.clipped == 1 else 'were'} cut (clipped: true)."
            )


def _entries_page(
    ctx: CallContext, args: Dict[str, Any], writer: _EntryWriter, chosen: List[Any], all_entries: List[Any],
    rest: Dict[str, Any],
) -> Dict[str, Any]:
    """One page of ``chosen`` (a subsequence of ``all_entries``) in the requested order, as entry objects.

    ``rest`` is the result without its page: the page gets its share of what that leaves of the response limit.
    """
    positions = list(range(len(chosen)))
    if args["order"] == "newest_first":
        positions.reverse()
    result = ctx.page(positions, args["offset"], args["limit"])
    wanted = {id(chosen[position]) for position in result["items"]}
    index_of: Dict[int, int] = {}
    if chosen is all_entries:
        index_of = {id(chosen[position]): position for position in result["items"]}
    else:  # the original index of each entry on the page, found in one pass
        for index, entry in enumerate(all_entries):
            if id(entry) in wanted:
                index_of[id(entry)] = index
    # Without a budget a page of long messages (up to 1000 entries of max_message_chars, twice with render_text)
    # fails as a whole with limit_exceeded; a shortened page keeps its limit and points at the rest instead.
    # The rest of the result (the top loggers and sessions, the filter, the timeline) counts against the same
    # limit, so the page shares only what it leaves.
    budget = int(max(0, ctx.config.limits().max_response_bytes - _json_size(rest)) * PAGE_BUDGET_SHARE)
    items: List[Dict[str, Any]] = []
    used = 0
    refitted = first_cut = 0
    for position in result["items"]:
        entry = chosen[position]
        index = index_of[id(entry)]
        item = writer(index, entry)
        if not items:
            # the first entry is always returned (a page must make progress): cut its text further when it
            # alone does not fit, rather than fail the whole call
            cut = int(item["clipped"])
            item, limit = writer.fitted(index, entry, item, budget)
            if limit is not None:
                refitted, first_cut = 1, cut
                ctx.mark_truncated(
                    f"The entry at index {index} was cut to {limit} characters of message and stack trace "
                    f"(clipped: true) to stay within the server's response size limit."
                )
        used += _json_size(item) + 1
        if used > budget and items:
            end = result["offset"] + len(items)
            result.update(truncated=True, next_offset=end)
            ctx.mark_truncated(
                f"The page was shortened to {_count(len(items), 'entry', 'entries')} to stay within the server's "
                f"response size limit; call again with offset={end} for the next entries (or lower "
                "max_message_chars)."
            )
            break
        items.append(item)
    result["items"] = items
    result["returned"] = len(items)
    # only the entries the page returns that max_message_chars cut (a refitted entry counts when it alone would be)
    writer.clipped = sum(item["clipped"] for item in items[refitted:]) + first_cut
    writer.finish()
    return result


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

def _parse_timeline(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    result = _read(args, ctx, core)
    entries = result.entries
    ctx.check()
    writer = _EntryWriter(core, ctx, args)
    data: Dict[str, Any] = {
        "timeline": _timeline(core, result),
        "levels": _level_counts(entries),
        "loggers": _top([entry.logger for entry in entries]),
        "sessions": _top([entry.session for entry in entries]),
        "threads": {"distinct": len({entry.thread for entry in entries if entry.thread is not None})},
        "order": args["order"],
    }
    data["entries"] = _entries_page(ctx, args, writer, entries, entries, data)
    return data


def _text_or_none(args: Dict[str, Any], name: str) -> Optional[str]:
    value = args.get(name)
    return value if value else None


def _build_filter(args: Dict[str, Any], core: _Core, offset: int) -> Any:
    """The plugin's filter from the dialog fields (``Controller.edit_filter``), from the arguments."""
    filters = core.filters
    try:
        return filters.LogFilter(
            filters.parse_levels(args.get("levels", "")),
            _text_or_none(args, "logger_pattern"),
            _text_or_none(args, "message_regex"),
            sessions=filters.parse_sessions(args.get("sessions", "")),
            ignore_case=args["ignore_case"],
            exclude_loggers=_text_or_none(args, "exclude_loggers"),
            invert_message=args["invert_message"],
            search_traces=args["search_traces"],
            threads=filters.parse_threads(args.get("threads", "")),
            since=filters.parse_time_bound(args.get("since", ""), utc_offset=offset),
            until=filters.parse_time_bound(args.get("until", ""), utc_offset=offset),
        )
    except core.errors.FilterError as exc:
        raise InputError(f"the filter is invalid: {exc}") from None


_REGEX_ADVICE = (
    "Python's regex engine cannot be interrupted, so one search could hold the server for minutes. Make the "
    "repeats unambiguous and bound them ({8,256} instead of + or *), or use an atomic group (?>...) or a "
    "possessive repeat such as a++ (Python 3.11+)"
)


def _regex_flags(args: Dict[str, Any]) -> int:
    return re.IGNORECASE if args["ignore_case"] else 0  # as log_timeline.core.filters compiles message_regex


def _refuse_exponential_regex(args: Dict[str, Any]) -> None:
    """Refuse a message regex with an ambiguous repeat inside a repeat (exponential backtracking)."""
    source = _text_or_none(args, "message_regex")
    if source is not None and exponential_regex(source, _regex_flags(args)):
        raise InputError(
            "the filter is invalid: the message regex has a repeat inside a repeat that can split the same "
            "characters in many ways (such as (a+)+ or (a|aa)*), which takes exponential time on a message that "
            "almost matches. " + _REGEX_ADVICE
        )


def _refuse_costly_regex(args: Dict[str, Any], ctx: CallContext, entries: Sequence[Any]) -> None:
    """Refuse a message regex whose search of the longest searched text would exceed the regex step budget."""
    source = _text_or_none(args, "message_regex")
    if source is None or not entries:
        return
    longest = max(len(entry.message) for entry in entries)
    if args["search_traces"]:
        longest = max(longest, max(len(entry.stack_trace) for entry in entries))
    try:
        fits = regex_line_limit(source, _regex_flags(args), longest) >= longest
    except InputError:
        fits = False
    if not fits:
        raise InputError(
            f"the filter cannot be applied to {ctx.binary.name}: the message regex is too costly to search its "
            f"longest {'message or stack trace' if args['search_traces'] else 'message'} ({longest:,} characters): "
            "a repeat followed by more pattern makes the regex engine rescan the text from every start position. "
            + _REGEX_ADVICE,
            details={"longest_chars": longest},
        )


def _bound(core: _Core, bound: Any) -> Optional[Dict[str, Any]]:
    return _time(core, bound.value) if bound is not None and bound.is_absolute else None


def _find_entries(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    offset = args["utc_offset_minutes"] * 60
    chosen_filter = _build_filter(args, core, offset)  # an invalid filter fails before the file is parsed
    _refuse_exponential_regex(args)
    result = _read(args, ctx, core)
    entries = result.entries
    ctx.check()
    _refuse_costly_regex(args, ctx, entries)
    now: Optional[float] = None
    origin: Optional[float] = None
    active = chosen_filter
    matching: List[Any] = []
    if entries:
        # As the plugin applies a filter to an opened timeline: "now" is the newest entry and relative times
        # count from the file's time origin, else from its first entry.  No wall-clock time is involved.
        now = entries[-1].timestamp
        origin = result.origin if result.origin is not None else entries[0].timestamp
        try:
            active = chosen_filter.resolved(now=now, origin=origin, utc_offset=offset)
            progress = _stopper(ctx, core.errors.Cancelled)
            if _text_or_none(args, "message_regex") is None:
                matching = active.apply(entries, progress=progress)
            else:  # the core polls the stop callback every 1000 entries; a few regex searches apart instead
                for start in range(0, len(entries), REGEX_APPLY_CHUNK):
                    matching.extend(active.apply(entries[start:start + REGEX_APPLY_CHUNK], progress=progress))
        except core.errors.Cancelled:
            _cancelled(ctx)
            raise
        except core.errors.FilterError as exc:
            raise InputError(f"the filter cannot be applied to {ctx.binary.name}: {exc}") from None
        if not matching:
            ctx.warn(f"No entry of the {_count(len(entries), 'entry', 'entries')} matches the filter.")
    writer = _EntryWriter(core, ctx, args)
    data: Dict[str, Any] = {
        "timeline": _timeline(core, result),
        "filter": {
            "description": active.describe(offset),
            "empty": active.is_empty,
            "since": _bound(core, active.since),
            "until": _bound(core, active.until),
            "utc_offset_minutes": args["utc_offset_minutes"],
            "now": _time(core, now),
            "origin": _time(core, origin),
        },
        "matched": len(matching),
        "levels": _level_counts(matching),
        "order": args["order"],
    }
    data["entries"] = _entries_page(ctx, args, writer, matching, entries, data)
    return data


def _read_properties() -> Dict[str, Dict[str, Any]]:
    """Arguments shared by both tools: the file, how to read it, and how to show and page the entries."""
    return {
        "path": dict(PATH_SCHEMA),
        "format": {
            "type": "string",
            "enum": ["auto", *FORMATS],
            "default": "auto",
            "description": "Timeline format: auto (default; from the extension .json/.jsonl/.ndjson/.csv, else "
            "from the content), json, jsonl, csv or text.",
        },
        "lenient": {
            "type": "boolean",
            "default": False,
            "description": "Skip records that cannot be read (JSON Lines, CSV and text) instead of failing; the "
            "number skipped and the first problem are reported. Default false.",
        },
        "max_entries": {
            "type": "integer",
            "minimum": 1,
            "maximum": MAX_ENTRIES,
            "default": MAX_ENTRIES,
            "description": f"Most entries to load; when the file holds more, only the newest are kept and the "
            f"result says how many were left out (default {MAX_ENTRIES:,}).",
        },
        "order": {
            "type": "string",
            "enum": ["oldest_first", "newest_first"],
            "default": "oldest_first",
            "description": "Order of the returned entries: oldest_first (file order, default) or newest_first.",
        },
        "render_text": {
            "type": "boolean",
            "default": False,
            "description": "Also return each entry as the plugin's one-record text form (time, level, session, "
            "thread, logger, message, stack trace). Default false.",
        },
        "max_message_chars": {
            "type": "integer",
            "minimum": 1,
            "maximum": MAX_MESSAGE_CHARS,
            "default": 2000,
            "description": "Longest message or stack trace returned per entry; longer ones are cut and marked "
            "clipped (default 2000).",
        },
        "utc_offset_minutes": {
            "type": "integer",
            "minimum": -MAX_UTC_OFFSET_MINUTES,
            "maximum": MAX_UTC_OFFSET_MINUTES,
            "default": 0,
            "description": "Local time zone as minutes east of UTC, used for rendered text (and for times of day "
            "and dates without a zone in filters). Default 0 (UTC).",
        },
        "offset": offset_schema("Index of the first entry to return (paging; default 0)."),
        "limit": limit_schema(50, 1000, "Most entries to return (paging; default 50, at most 1000)."),
    }


def _filter_properties() -> Dict[str, Dict[str, Any]]:
    """The fields of the plugin's filter dialog, in the same text forms."""
    return {
        "levels": {
            "type": "string",
            "maxLength": 1024,
            "description": "Levels, e.g. 'warning+' (that level and above) or 'info, error'; levels are debug, "
            "info, warning, error, alert. Empty: every level.",
        },
        "logger_pattern": {
            "type": "string",
            "maxLength": 512,
            "description": "Logger name globs, comma-separated (* and ? wildcards, whole name); any match passes. "
            "Empty: any logger.",
        },
        "exclude_loggers": {
            "type": "string",
            "maxLength": 512,
            "description": "Logger name globs to leave out, comma-separated. Empty: none.",
        },
        "message_regex": {
            "type": "string",
            "maxLength": 1024,
            "description": "Python regular expression searched for in the message (and, with search_traces, the "
            "stack trace). Empty: any message.",
        },
        "invert_message": {
            "type": "boolean",
            "default": False,
            "description": "Keep the entries whose message does NOT match message_regex. Default false.",
        },
        "search_traces": {
            "type": "boolean",
            "default": True,
            "description": "message_regex also searches stack traces. Default true.",
        },
        "ignore_case": {
            "type": "boolean",
            "default": True,
            "description": "Case-insensitive logger and message matching. Default true.",
        },
        "sessions": {
            "type": "string",
            "maxLength": 1024,
            "description": "Binary Ninja log sessions, e.g. '0, 3' (0 is the global session). Empty: every session.",
        },
        "threads": {
            "type": "string",
            "maxLength": 1024,
            "description": "Thread ids, decimal or 0x hex, e.g. '1234, 0x4d2'. Empty: every thread.",
        },
        "since": {
            "type": "string",
            "maxLength": 64,
            "description": "Earliest time (inclusive): '-5m' (before the newest entry), '+12.5s' (after the time "
            "origin or the first entry), '18:20' (time of day), '2026-11-29 18:20' or '2026-11-29T18:20:00Z'. "
            "Empty: from the start.",
        },
        "until": {
            "type": "string",
            "maxLength": 64,
            "description": "Latest time (inclusive), in the same forms as since. Empty: up to the newest entry.",
        },
    }


TOOLS = [
    define_tool(
        name="log-timeline.parse_timeline",
        title="Parse a Log Timeline file",
        description=(
            "Read a Log Timeline export or log file (JSON, JSON Lines, CSV or text, as the Binary Ninja Log "
            "Timeline plugin writes them) the way the plugin opens a saved timeline. Returns what was read "
            "(format, entry count, skipped records, an incomplete last record, entries left out by the entry "
            "limit, time span), counts per level, the most frequent loggers and sessions, and one page of the "
            "entries (time, level, logger, session, thread, sequence, message, stack trace)."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(_read_properties(), ["path"]),
        impl=_parse_timeline,
        data_schema=PARSE_DATA_SCHEMA,
    ),
    define_tool(
        name="log-timeline.find_entries",
        title="Find entries in a Log Timeline file",
        description=(
            "Read a Log Timeline export or log file and return the entries that match a filter, with the "
            "plugin's filter semantics: levels, logger globs (include and exclude), a message regular "
            "expression (optionally inverted, optionally searching stack traces), sessions, thread ids and a "
            "time range. Relative times count back from the newest entry, or forward from the file's time "
            "origin (else its first entry). Returns the filter as the plugin describes it, the resolved time "
            "bounds, the number of matches with counts per level, and one page of the matching entries."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema({**_read_properties(), **_filter_properties()}, ["path"]),
        impl=_find_entries,
        data_schema=FIND_DATA_SCHEMA,
    ),
]
