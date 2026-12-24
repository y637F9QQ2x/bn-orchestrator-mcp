"""Adapter for the container-pack plugin (Container Formats Pack): three raw_bytes tools.

The plugin's core parses container formats (7-Zip, Microsoft Cabinet, OLE2 compound files / MSI, ISO 9660 /
UDF, SquashFS, Electron ASAR, PyInstaller, UF2, Android boot / vendor boot / sparse images) from the bytes of
a file.  Nothing it does needs Binary Ninja analysis, so every tool here reads the file through the secure
loader:

* ``container-pack.identify`` -- ``registry.detect`` plus the matched format's header rows (``Format.info``);
  a file that is no supported container is a negative answer (``ok``), not an error.
* ``container-pack.list_entries`` -- ``registry.analyze`` (tolerant, as the plugin's *Identify Container*
  command runs it) and ``registry.nested``: every member with size, file offset, SHA-256 and status, paged
  (a page is also shortened to a share of the response limit, with ``next_offset``, so hostile member names
  cannot turn the call into limit_exceeded; sizes JSON cannot carry exactly are reported as null).
  Members are reported by digest and a short preview only; nothing is ever written to disk.
* ``container-pack.scan`` -- ``registry.scan``: containers embedded anywhere in the file (firmware blobs,
  self-extracting archives), each validated by its format's own detector.

Core API used (``container_pack.core``): ``registry.detect/analyze/scan/nested/get/names/no_format_message``
and ``MAX_SCAN_HITS``, ``Format.info``, ``limits.cancellation/shared_budget``, ``report.describe_entry``,
and the exceptions ``errors.ParseError/LimitError/PasswordRequired/Cancelled``.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..errors import AnalysisError, InputError, LimitExceededError, UnsupportedBinaryError
from .base import (
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    bytes_preview,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
)

PLUGIN_ID = "container-pack"
PACKAGE = "container_pack"

#: The format names of container_pack.core.registry.FORMATS (release 1.0.0), in detection order.  Checked
#: again against the core at call time, so a core with fewer formats answers invalid_input, not a crash.
FORMAT_NAMES = (
    "uf2", "android-sparse", "android-boot", "android-vendor-boot", "7z", "cab", "cfb", "asar", "squashfs",
    "iso9660", "pyinstaller",
)
MAX_FORMATS = 32  # room for formats a later core adds; the schema enum keeps callers to the known ones
MAX_SCAN_HITS = 64  # container_pack.core.registry.MAX_SCAN_HITS: the core never reports more
MAX_HEADER_ROWS = 256  # header rows the tools return (the cores produce a few dozen at most)
MAX_TEXT = 1024  # characters kept of a member name, header value, note or error (untrusted container text)
PREVIEW_BYTES = 32  # bytes of each member shown as hex
MIB = 1024 * 1024
DEFAULT_MAX_DECOMP_MIB = 256  # container_pack.core.limits.DEFAULT_MAX_DECOMP
MAX_DECOMP_MIB = 2048
MAX_SAFE_INT = 2 ** 53 - 1
#: Shares of the server's response limit (``Config.max_response_bytes``) the header rows and one page of
#: entries may use as JSON; a page of long or control-character member names is shortened (with next_offset)
#: instead of failing the whole call with limit_exceeded.
HEADER_BUDGET_SHARE = 0.2
PAGE_BUDGET_SHARE = 0.5
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_SETTING_HINT = "; some formats are disabled"  # the plugin's pointer to its Binary Ninja setting

# -- shared schema fragments -----------------------------------------------------------------------------

FORMATS_ARGUMENT = {
    "type": "array",
    "minItems": 1,
    "maxItems": len(FORMAT_NAMES),
    "uniqueItems": True,
    "items": {"type": "string", "enum": list(FORMAT_NAMES)},
    "description": "Only try these container formats (default: all). Names: " + ", ".join(FORMAT_NAMES) + ".",
}
FILE_OFFSET_ARGUMENT = {
    "type": "integer",
    "minimum": 0,
    "maximum": MAX_SAFE_INT,
    "default": 0,
    "description": "File offset where the container starts (default 0, the whole file). Use the file_offset "
    "of a container-pack.scan hit to examine an embedded container.",
}
PASSWORD_ARGUMENT = {
    "type": "string",
    "minLength": 1,
    "maxLength": 256,
    "description": "Password for an encrypted 7-Zip archive (other formats ignore it). Never echoed back.",
}

NULLABLE_TEXT = {"type": ["string", "null"], "maxLength": MAX_TEXT}
#: A container format id: always one of the core's FORMAT_NAMES (the same closed set the 'formats' argument uses).
FORMAT_NAME_SCHEMA = {
    "type": "string",
    "enum": list(FORMAT_NAMES),
    "description": "Container format id, one of: " + ", ".join(FORMAT_NAMES) + ".",
}
FORMAT_OBJECT = {
    "type": "object",
    "required": ["name", "title", "accepts_password"],
    "properties": {
        "name": FORMAT_NAME_SCHEMA,
        "title": {"type": "string", "description": "Human-readable name of the format (for example '7-Zip')."},
        "accepts_password": {"type": "boolean", "description": "True when the format can take a password (only 7-Zip does)."},
    },
}
FORMAT_REF = {
    "type": "object",
    "required": ["name", "title"],
    "properties": {"name": FORMAT_NAME_SCHEMA, "title": {"type": "string", "description": "Human-readable name of the format."}},
}
HEADER_ROWS = {
    "type": "array",
    "maxItems": MAX_HEADER_ROWS,
    "items": {
        "type": "object",
        "required": ["property", "value"],
        "properties": {"property": {"type": "string"}, "value": {"type": "string"}},
    },
}
PAGE_KEYS = ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]

IDENTIFY_DATA_SCHEMA = {
    "type": "object",
    "required": ["file_offset", "size", "detected", "format", "also_matches", "header", "header_error",
                 "formats_tried", "message"],
    "properties": {
        "file_offset": {"type": "integer", "minimum": 0},
        "size": {"type": "integer", "minimum": 0},
        "detected": {"type": "boolean"},
        "format": {"oneOf": [FORMAT_OBJECT, {"type": "null"}]},
        "also_matches": {"type": "array", "maxItems": MAX_FORMATS, "items": FORMAT_REF},
        "header": HEADER_ROWS,
        "header_error": NULLABLE_TEXT,
        "formats_tried": {"type": "array", "maxItems": MAX_FORMATS, "items": FORMAT_NAME_SCHEMA,
                          "description": "The container format ids that were tried on the data."},
        "message": {"type": ["string", "null"]},
    },
}

ENTRY_SCHEMA = {
    "type": "object",
    "required": ["index", "name", "size", "declared_size", "file_offset", "sha256", "preview", "status", "note",
                 "error", "needs_password", "mtime", "mtime_utc", "mode", "nested_format"],
    "properties": {
        "index": {"type": "integer", "minimum": 0},
        "name": {"type": "string"},
        "size": {"type": ["integer", "null"], "minimum": 0},
        "declared_size": {"type": ["integer", "null"], "minimum": 0},
        "file_offset": {"type": ["integer", "null"], "minimum": 0},
        "sha256": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"},
        "preview": {
            "oneOf": [
                {"type": "object", "required": ["hex", "size", "truncated"],
                 "properties": {
                     "hex": {"type": "string", "pattern": "^[0-9a-f]*$",
                             "description": f"First {PREVIEW_BYTES} bytes of the member as lower-case hex, two digits per byte."},
                     "size": {"type": "integer", "minimum": 0, "description": "Total size of the member's data in bytes."},
                     "truncated": {"type": "boolean", "description": "True when the member is longer than the preview."},
                 }},
                {"type": "null"},
            ],
            "description": "A short byte preview of the member's data; null for an unreadable member.",
        },
        "status": {"type": "string", "description": "One-line status of the entry: 'ok', the entry's own note "
                   "(for example a directory or symlink marker), or 'not readable: <reason>' when the member "
                   "could not be extracted. Free text, not a closed set."},
        "note": NULLABLE_TEXT,
        "error": NULLABLE_TEXT,
        "needs_password": {"type": "boolean"},
        "mtime": {"type": ["integer", "null"]},
        "mtime_utc": {"type": ["string", "null"]},
        "mode": {"type": ["string", "null"], "pattern": "^0o[0-7]+$"},
        "nested_format": {"oneOf": [FORMAT_REF, {"type": "null"}]},
    },
}

LIST_DATA_SCHEMA = {
    "type": "object",
    "required": ["file_offset", "format", "also_matches", "header", "summary", "problem", "password_required",
                 "password_supplied", "max_decomp", "entries"],
    "properties": {
        "file_offset": {"type": "integer", "minimum": 0},
        "format": FORMAT_OBJECT,
        "also_matches": {"type": "array", "maxItems": MAX_FORMATS, "items": FORMAT_REF},
        "header": HEADER_ROWS,
        "summary": {
            "type": "object",
            "required": ["entries", "readable", "unreadable", "needing_password", "readable_bytes",
                         "decompressed_bytes", "directories"],
            "properties": {
                "entries": {"type": "integer", "minimum": 0},
                "readable": {"type": "integer", "minimum": 0},
                "unreadable": {"type": "integer", "minimum": 0},
                "needing_password": {"type": "integer", "minimum": 0},
                "readable_bytes": {"type": "integer", "minimum": 0},
                "decompressed_bytes": {"type": "integer", "minimum": 0},
                "directories": {"type": "integer", "minimum": 0},
            },
        },
        "problem": NULLABLE_TEXT,
        "password_required": {"type": "boolean"},
        "password_supplied": {"type": "boolean"},
        "max_decomp": {"type": "integer", "minimum": 1},
        "entries": {
            "type": "object",
            "required": PAGE_KEYS,
            "properties": {"items": {"type": "array", "items": ENTRY_SCHEMA}},
        },
    },
}

SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["size", "hits", "max_results", "formats_tried"],
    "properties": {
        "size": {"type": "integer", "minimum": 0},
        "hits": {
            "type": "array",
            "maxItems": MAX_SCAN_HITS,
            "items": {
                "type": "object",
                "required": ["file_offset", "format", "title", "whole_file"],
                "properties": {
                    "file_offset": {"type": "integer", "minimum": 0,
                                    "description": "Offset in the file where the embedded container starts."},
                    "format": FORMAT_NAME_SCHEMA,
                    "title": {"type": "string", "description": "Human-readable name of the format."},
                    "whole_file": {"type": "boolean", "description": "True when the container starts at offset 0 "
                                   "(the whole file is this container)."},
                },
            },
        },
        "max_results": {"type": "integer", "minimum": 1, "maximum": MAX_SCAN_HITS},
        "formats_tried": {"type": "array", "maxItems": MAX_FORMATS, "items": FORMAT_NAME_SCHEMA,
                          "description": "The container format ids the scan looked for."},
    },
}


# -- helpers -----------------------------------------------------------------------------------------------

def _text(value: Any, limit: int = MAX_TEXT) -> str:
    """Untrusted container text as a short, valid-UTF-8 string (lone surrogates escaped, length clipped)."""
    text = str(value)
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def _optional_text(value: Any) -> Optional[str]:
    return _text(value) if value else None


def _format_object(fmt: Any) -> Dict[str, Any]:
    return {"name": fmt.name, "title": fmt.title, "accepts_password": bool(fmt.accepts_password)}


def _format_ref(fmt: Any) -> Dict[str, Any]:
    return {"name": fmt.name, "title": fmt.title}


def _json_size(value: Any) -> int:
    """Bytes of ``value`` as the server's JSON (control characters escaped, UTF-8)."""
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _budget(ctx: CallContext, share: float) -> int:
    return int(ctx.config.limits().max_response_bytes * share)


def _safe_size(value: Any) -> Optional[int]:
    """A size or offset the container recorded, or ``None`` when JSON cannot carry it exactly (or it is negative)."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_SAFE_INT:
        return None
    return value


def _header_rows(rows: Sequence[Tuple[str, str]], ctx: CallContext) -> List[Dict[str, str]]:
    shown = list(rows[:MAX_HEADER_ROWS])
    out: List[Dict[str, str]] = []
    budget = _budget(ctx, HEADER_BUDGET_SHARE)
    used = 0
    for key, value in shown:
        row = {"property": _text(key), "value": _text(value)}
        used += _json_size(row) + 1
        if used > budget and out:
            break
        out.append(row)
    if len(out) < len(rows):
        ctx.mark_truncated(f"only the first {len(out)} of {len(rows)} header rows are returned"
                           + (" (response size limit)" if len(out) < len(shown) else ""))
    return out


def _core(ctx: CallContext) -> Dict[str, Any]:
    """The core modules this adapter uses, imported lazily (a missing plugin answers plugin_unavailable)."""
    return {
        "registry": ctx.import_core(PLUGIN_ID, PACKAGE, "registry"),
        "limits": ctx.import_core(PLUGIN_ID, PACKAGE, "limits"),
        "errors": ctx.import_core(PLUGIN_ID, PACKAGE, "errors"),
    }


def _enabled(args: Dict[str, Any], registry: Any) -> Optional[Tuple[str, ...]]:
    """The ``formats`` argument checked against the formats the installed core really has."""
    requested = args.get("formats")
    if requested is None:
        return None
    known = set(registry.names())
    unknown = [name for name in requested if name not in known]
    if unknown:
        raise InputError(f"the installed container-pack core does not support the format(s) {', '.join(unknown)}; "
                         f"it supports {', '.join(registry.names())}")
    return tuple(requested)


def _tried(registry: Any, enabled: Optional[Sequence[str]]) -> List[str]:
    return [name for name in registry.names() if enabled is None or name in enabled]


def _no_format(registry: Any, enabled: Optional[Sequence[str]]) -> str:
    """The core's "nothing detected" sentence, without its pointer to a Binary Ninja setting."""
    message = registry.no_format_message(enabled).split(_SETTING_HINT, 1)[0]
    if enabled is not None:
        message += "; only the formats named in 'formats' were tried"
    return message


def _view(args: Dict[str, Any], ctx: CallContext) -> Tuple[bytes, int]:
    """The file's bytes from ``file_offset`` on (the container being examined) and that offset."""
    data = ctx.binary.data
    base = args["file_offset"]
    if base and base >= len(data):
        raise InputError(f"file_offset {base} is not inside the file ({len(data)} bytes)",
                         details={"file_offset": base, "size": len(data)})
    return (data[base:] if base else data), base


def _decompression_limit(args: Dict[str, Any], ctx: CallContext) -> int:
    """Bytes the extraction may decompress (and, separately, return): ``max_decomp_mib``, never more than the
    server's file size limit.

    The extracted members are held in memory like a file read through the loader, so a request cannot make one
    call hold more than the operator allows for a file (the plugin itself accepts up to MAX_DECOMP_MIB).
    """
    return ctx.within_file_limit(args["max_decomp_mib"] * MIB, f"max_decomp_mib={args['max_decomp_mib']}")


def _unix_time(mtime: Any) -> Tuple[Optional[int], Optional[str]]:
    """``(seconds, "YYYY-MM-DD HH:MM:SS UTC")`` of a member's modification time (platform independent)."""
    if mtime is None or isinstance(mtime, bool) or not isinstance(mtime, (int, float)) or not math.isfinite(mtime):
        return None, None
    seconds = int(math.floor(mtime))
    if abs(seconds) > MAX_SAFE_INT:
        return None, None
    try:
        text = (_EPOCH + datetime.timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S UTC")
    except OverflowError:
        text = None
    return seconds, text


def _entry(index: int, entry: Any, nested: Dict[int, Any], report: Any) -> Dict[str, Any]:
    readable = not entry.error
    seconds, when = _unix_time(entry.mtime)
    inner = nested.get(index)
    return {
        "index": index,
        "name": _text(entry.name),
        "size": len(entry.data) if readable else None,
        "declared_size": _safe_size(entry.declared_size) if not readable else None,
        "file_offset": _safe_size(entry.offset),
        "sha256": hashlib.sha256(entry.data).hexdigest() if readable else None,
        "preview": bytes_preview(entry.data, PREVIEW_BYTES) if readable else None,
        "status": _text(report.describe_entry(entry)),
        "note": _optional_text(entry.note),
        "error": _optional_text(entry.error),
        "needs_password": bool(entry.needs_password),
        "mtime": seconds,
        "mtime_utc": when,
        "mode": f"0o{entry.mode:o}" if isinstance(entry.mode, int) and entry.mode >= 0 else None,
        "nested_format": _format_ref(inner) if inner is not None else None,
    }


def _entry_page(entries: Sequence[Any], args: Dict[str, Any], ctx: CallContext, core: Dict[str, Any],
                enabled: Optional[Sequence[str]], report: Any) -> Dict[str, Any]:
    """One page of entries, shortened to a share of the server's response limit (always at least one entry).

    Without the byte budget a page of long or control-character member names (each escaped to six bytes of
    JSON) fails as a whole with limit_exceeded; a shortened page reports the next one in ``next_offset``.
    """
    registry, limits, errors = core["registry"], core["limits"], core["errors"]
    page = ctx.page(list(range(len(entries))), args["offset"], args["limit"])
    indices = page["items"]
    try:
        with limits.cancellation(ctx.should_stop):  # the nested detectors poll the core's cancellation check
            found = registry.nested([entries[i] for i in indices], enabled)
    except errors.Cancelled:
        ctx.check()
        raise
    nested_by_id = {id(entry): inner for entry, inner in found}
    nested = {index: nested_by_id[id(entries[index])] for index in indices if id(entries[index]) in nested_by_id}
    budget = _budget(ctx, PAGE_BUDGET_SHARE)
    used = 0
    items: List[Dict[str, Any]] = []
    for index in indices:
        ctx.check()  # hashing a page of large members takes a while; stop at the deadline
        item = _entry(index, entries[index], nested, report)
        used += _json_size(item) + 1
        if used > budget and items:
            end = index
            page.update(truncated=True, next_offset=end)
            ctx.mark_truncated(f"the page was shortened to {len(items)} entries to stay within the server's "
                               f"response size limit; call again with offset={end} for the next entries")
            break
        items.append(item)
        entry = entries[index]
        if item["declared_size"] is None and entry.error and entry.declared_size is not None:
            ctx.warn("some entries declare a size that is negative or beyond 2**53-1; their declared_size is null "
                     "(the container header is implausible)")
    page.update(items=items, returned=len(items))
    return page


# -- container-pack.identify -------------------------------------------------------------------------------

def _identify(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _core(ctx)
    registry, limits, errors = core["registry"], core["limits"], core["errors"]
    enabled = _enabled(args, registry)
    view, base = _view(args, ctx)
    found = registry.detect(view, enabled)
    data: Dict[str, Any] = {
        "file_offset": base,
        "size": len(view),
        "detected": bool(found),
        "format": None,
        "also_matches": [],
        "header": [],
        "header_error": None,
        "formats_tried": _tried(registry, enabled),
        "message": None,
    }
    warnings: List[str] = []
    if not found:
        data["message"] = _no_format(registry, enabled)
        if not view:
            warnings.append("the file is empty")
        elif base == 0:
            warnings.append("not a container as a whole; containers embedded inside the file (self-extracting "
                            "archives, firmware images) are found by container-pack.scan")
        return ToolResult(data, warnings=warnings)
    fmt = found[0]
    data["format"] = _format_object(fmt)
    data["also_matches"] = [_format_ref(other) for other in found[1:]]
    options: Dict[str, Any] = {"password": args["password"]} if fmt.accepts_password and "password" in args else {}
    if getattr(fmt, "info_accepts_limit", False):
        # a header the core decodes (e.g. a compressed 7-Zip header) stays within the server's file size limit,
        # as list_entries' decompression does, instead of the core's own default
        options["max_decomp"] = min(DEFAULT_MAX_DECOMP_MIB * MIB, ctx.config.max_file_bytes)
    try:
        with limits.cancellation(ctx.should_stop), limits.shared_budget(None):
            rows = list(fmt.info(view, **options))
    except errors.Cancelled:
        ctx.check()
        raise
    except errors.PasswordRequired as exc:
        rows = []
        data["header_error"] = _text(exc)
        warnings.append("the header is encrypted; pass the archive's password to read it")
    except errors.ParseError as exc:  # LimitError included: the header could not be read within the limits
        rows = []
        data["header_error"] = _text(exc)
        warnings.append(f"the data matches the {fmt.title} signature but its header cannot be read; it may be "
                        "truncated or damaged")
    data["header"] = _header_rows(rows, ctx)
    if found[1:]:
        warnings.append(f"several formats match; container-pack.list_entries uses {fmt.name} unless 'format' "
                        "names another")
    return ToolResult(data, warnings=warnings)


# -- container-pack.list_entries ---------------------------------------------------------------------------

def _list_entries(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _core(ctx)
    registry, limits, errors = core["registry"], core["limits"], core["errors"]
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    enabled = _enabled(args, registry)
    if "format" in args and enabled is not None and args["format"] not in enabled:
        raise InputError(f"'format' is {args['format']}, which the 'formats' list excludes; add it to 'formats' "
                         "or leave 'formats' out", details={"format": args["format"], "formats": list(enabled)})
    view, base = _view(args, ctx)
    name = ctx.binary.name
    where = f" at file offset {base}" if base else ""
    found = registry.detect(view, enabled)
    if not found:
        hint = "" if base else "; run container-pack.scan to find containers embedded inside it"
        raise UnsupportedBinaryError(f"{name}{where}: {_no_format(registry, enabled)}{hint}",
                                     details={"file_offset": base, "formats_tried": _tried(registry, enabled)})
    fmt = found[0]
    if "format" in args:
        chosen = [item for item in found if item.name == args["format"]]
        if not chosen:
            detected = ", ".join(item.name for item in found)
            raise UnsupportedBinaryError(f"{name}{where} is not {args['format']} data (detected: {detected})",
                                         details={"file_offset": base, "detected": [item.name for item in found]})
        fmt = chosen[0]
    also = [_format_ref(item) for item in found if item.name != fmt.name]
    max_decomp = _decompression_limit(args, ctx)
    password = args.get("password") if fmt.accepts_password else None
    if "password" in args and not fmt.accepts_password:
        ctx.warn(f"the {fmt.title} parser takes no password; the password was ignored")
    try:
        with limits.cancellation(ctx.should_stop):
            analysis = registry.analyze(view, fmt, max_decomp, enabled, password=password, tolerant=True, base=base)
    except errors.Cancelled:
        ctx.check()
        raise
    if analysis.problem and not analysis.password_required:
        problem = _text(analysis.problem)
        if analysis.limit_hit:
            needed = _safe_size(analysis.needed) or None  # a hostile header may claim more than JSON can carry
            advice = (f"it needs at least {-(-needed // MIB)} MiB" if needed else "it needs more")
            ceiling = min(MAX_DECOMP_MIB * MIB, ctx.config.max_file_bytes)
            raise LimitExceededError(
                f"listing the entries of {name}{where} ({fmt.title}) exceeds the decompression limit of "
                f"{max_decomp} bytes (max_decomp_mib={args['max_decomp_mib']}): {problem}; {advice} (this server "
                f"allows at most {ceiling} bytes: max_decomp_mib up to {MAX_DECOMP_MIB} within its file size limit "
                "BN_ORCH_MAX_FILE_BYTES)",
                details={"max_decomp": max_decomp, "needed": needed},
            )
        raise AnalysisError(f"{name}{where} is {fmt.title} data, but its entries cannot be listed: {problem}",
                            details={"format": fmt.name, "file_offset": base})
    entries = analysis.entries
    page = _entry_page(entries, args, ctx, core, enabled, report)
    readable = sum(1 for entry in entries if not entry.error)
    locked = sum(1 for entry in entries if entry.needs_password)
    if analysis.password_required:
        ctx.mark_truncated("the archive is encrypted, including its list of entries"
                           + ("; the password did not decrypt it" if password else "; pass its password"))
    elif locked:
        ctx.warn(f"{locked} entries are encrypted"
                 + ("; the password did not decrypt them" if password else "; pass the archive's password"))
    if len(entries) - readable - locked > 0:
        ctx.warn(f"{len(entries) - readable - locked} entries cannot be read (see each entry's error)")
    if not entries and not analysis.problem:
        ctx.warn(f"the {fmt.title} holds no entries")
    if also:
        ctx.warn(f"the data also matches {', '.join(item['name'] for item in also)}; pass 'format' to use another")
    data = {
        "file_offset": base,
        "format": _format_object(fmt),
        "also_matches": also,
        "header": _header_rows(analysis.info, ctx),
        "summary": {
            "entries": len(entries),
            "readable": readable,
            "unreadable": len(entries) - readable,
            "needing_password": locked,
            "readable_bytes": analysis.total_size,
            "decompressed_bytes": analysis.inflated,
            "directories": len(analysis.directories),
        },
        "problem": _optional_text(analysis.problem),
        "password_required": bool(analysis.password_required),
        "password_supplied": password is not None,
        "max_decomp": max_decomp,
        "entries": page,
    }
    return ToolResult(data)


# -- container-pack.scan -----------------------------------------------------------------------------------

def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _core(ctx)
    registry, limits, errors = core["registry"], core["limits"], core["errors"]
    enabled = _enabled(args, registry)
    data = ctx.binary.data
    limit = min(args["max_results"], registry.MAX_SCAN_HITS)
    try:
        with limits.cancellation(ctx.should_stop):  # the scan polls the core's cancellation check between windows
            hits = registry.scan(data, enabled, limit)
    except errors.Cancelled:
        ctx.check()
        raise
    ctx.check()  # not every step of the scan polls; do not report a result past the deadline
    warnings: List[str] = []
    if len(hits) >= limit:
        ctx.mark_truncated(f"the scan stopped after {limit} validated containers; more may exist")
    if not hits:
        warnings.append("no embedded container of the tried formats was found")
    return ToolResult(
        {
            "size": len(data),
            "hits": [
                {"file_offset": hit.offset, "format": hit.format.name, "title": hit.format.title,
                 "whole_file": hit.offset == 0}
                for hit in hits
            ],
            "max_results": limit,
            "formats_tried": _tried(registry, enabled),
        },
        warnings=warnings,
    )


TOOLS = [
    define_tool(
        name="container-pack.identify",
        title="Identify a container format",
        description=(
            "Detect which supported container format a file (or the data at file_offset) is: 7-Zip, Microsoft "
            "Cabinet, OLE2 compound file (MSI, legacy Office), ISO 9660 / UDF, SquashFS, Electron ASAR, "
            "PyInstaller, UF2, Android boot / vendor boot / sparse image. Returns the matched format, other "
            "matching formats and the format's header rows; detected=false (with the formats tried) when the "
            "data is none of them. Nothing is extracted."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "file_offset": FILE_OFFSET_ARGUMENT,
                "formats": FORMATS_ARGUMENT,
                "password": PASSWORD_ARGUMENT,
            },
            ["path"],
        ),
        impl=_identify,
        data_schema=IDENTIFY_DATA_SCHEMA,
    ),
    define_tool(
        name="container-pack.list_entries",
        title="List the entries of a container",
        description=(
            "Parse a container (the whole file, or one embedded at file_offset) and list its members in memory: "
            "name, size, file offset when stored uncompressed, SHA-256, a 32-byte hex preview, status, "
            "modification time, permission bits, and the container format detected inside the member, if any. "
            "Also returns the header rows and a summary. Members are never written to disk. Fails with "
            "unsupported_binary when the data is no supported container."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "file_offset": FILE_OFFSET_ARGUMENT,
                "format": {
                    "type": "string",
                    "enum": list(FORMAT_NAMES),
                    "description": "Format to parse the data as when several detectors match (default: the "
                    "first match, as container-pack.identify reports it).",
                },
                "formats": FORMATS_ARGUMENT,
                "password": PASSWORD_ARGUMENT,
                "max_decomp_mib": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_DECOMP_MIB,
                    "default": DEFAULT_MAX_DECOMP_MIB,
                    "description": f"Most MiB the extraction may decompress, and separately return, in memory "
                    f"(default {DEFAULT_MAX_DECOMP_MIB}, the plugin's default). The server never allows more than "
                    "its file size limit (BN_ORCH_MAX_FILE_BYTES): a larger value is lowered, with a warning.",
                },
                "offset": offset_schema("Index of the first entry to return."),
                "limit": limit_schema(100, 1000, "Most entries to return (default 100)."),
            },
            ["path"],
        ),
        impl=_list_entries,
        data_schema=LIST_DATA_SCHEMA,
    ),
    define_tool(
        name="container-pack.scan",
        title="Find embedded containers",
        description=(
            "Scan a whole file for containers embedded anywhere in it (firmware blobs, self-extracting "
            "archives, installers) by their magic numbers, validating every candidate with the format's own "
            "detector; PyInstaller archives are found by their cookie. Returns each container's file offset and "
            "format, in offset order (a container at offset 0 included). Pass a hit's file_offset to "
            "container-pack.list_entries to examine it."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "formats": FORMATS_ARGUMENT,
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_SCAN_HITS,
                    "default": MAX_SCAN_HITS,
                    "description": f"Stop after this many containers (default and maximum {MAX_SCAN_HITS}).",
                },
            },
            ["path"],
        ),
        impl=_scan,
        data_schema=SCAN_DATA_SCHEMA,
    ),
]
