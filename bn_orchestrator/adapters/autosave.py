"""Adapter for the autosave plugin (Autosave): one raw_bytes tool and two tools that need no input file.

Autosave backs up open Binary Ninja databases (``.bndb``, which are SQLite files) while Binary Ninja runs.
What drives that live session -- saving, copying and pruning files -- is not exposed here: since plugin
1.0.1 it lives outside the core, in ``autosave.storage`` (``rotation``, ``sqlite_backup``, ``live_file``,
``session``), because it reads and writes the file system.  Three parts of the core are useful without Binary
Ninja and are pure computations:

* ``autosave.verify_database`` (``raw_bytes``): parse the 100-byte SQLite header of a database or backup with
  ``sqlite_header.parse_header`` and apply the completeness checks of ``sqlite_header.inspect_database_file``
  to the loaded bytes (that function takes a path, so its two size checks are applied here to the length of
  the bytes the loader read, with the core's own messages).
* ``autosave.compute_retention`` (``none``): which backups the plugin keeps and which it prunes, exactly as
  ``storage.rotation.prune_backups`` decides it -- names recognised with ``naming.split_name``,
  ``NamingTemplate.affixes`` and ``naming.match_affixes`` as ``storage.rotation.list_backups`` does, the
  policy built by ``AutosaveConfig.retention_policy`` and evaluated by ``RetentionPolicy.plan`` (with the
  current time when the caller passes ``now``, as the plugin does) -- for a caller-supplied
  list of backup file names and sizes. Nothing is listed or deleted. The kept and deleted lists are paged
  (``offset``/``limit``, ``data.pages``) and at most ``MAX_IGNORED_SHOWN`` unrelated names are echoed back.
* ``autosave.lint_settings`` (``none``): validate ``autosave.*`` settings with ``config.coerce_config``, the
  function the plugin applies to Binary Ninja's settings, and report every correction.

No tool needs Binary Ninja analysis (the plugin never consumes IL, cross-references or functions), so
there is no ``bn_analysis`` tool.
"""

from __future__ import annotations

import json
import posixpath
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from ..errors import AnalysisError, InputError, UnsupportedBinaryError
from .base import (
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    define_tool,
    object_schema,
)

PLUGIN_ID = "autosave"
PACKAGE = "autosave"

#: Most backups one compute_retention call accepts; the plugin's own settings keep at most 1000 newest
#: backups plus 720 hourly and 3650 daily ones, and a model can relay a few thousand items.
MAX_BACKUPS = 5000
MAX_NAME_CHARS = 255  # autosave.core.naming.MAX_NAME_BYTES: no backup name is longer
MAX_TEMPLATE_CHARS = 128  # autosave.core.naming.MAX_TEMPLATE_LENGTH
MAX_SETTINGS = 64  # the plugin has 14 settings; room for unknown keys to be reported
MAX_SETTING_VALUE_CHARS = 8192  # longer than any usable value (backupDirectory: 4096 characters)
MAX_SETTING_FIELDS = 32  # autosave.core.config.SETTING_FIELDS has 14 entries
MAX_SIZE = 9_007_199_254_740_991  # largest JSON-safe integer
SETTINGS_PREFIX = "autosave."
DEFAULT_DATABASE_NAME = "sample.exe.bndb"
MAX_UNIX_SECONDS = 253_402_300_799  # 9999-12-31T23:59:59Z, the last time the core's timestamps can name
#: Default and largest page of kept / deleted backups one compute_retention call returns: 500 items of
#: each list stay far below the default 2 MiB response limit even with 255-character non-ASCII names.
DEFAULT_RETENTION_LIMIT = 500
MAX_RETENTION_LIMIT = MAX_BACKUPS
#: Share of the server's response limit the kept and deleted pages may fill together; a page that would
#: exceed it (a large ``limit``, long non-ASCII names or a low limit) is shortened and points at the rest.
PAGE_BUDGET_SHARE = 0.75
#: Most ignored names echoed back (they are only the caller's own input; ``ignored_count`` has the total).
MAX_IGNORED_SHOWN = 100
_TEXT_ENCODINGS = {1: "utf_8", 2: "utf_16le", 3: "utf_16be"}
_SURROGATE = re.compile("[\ud800-\udfff]")

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
COUNT = {"type": "integer", "minimum": 0}
NULLABLE_COUNT = {"type": ["integer", "null"], "minimum": 0}


# ---------------------------------------------------------------------------
# autosave.verify_database
# ---------------------------------------------------------------------------

HEADER_SCHEMA = {
    "type": "object",
    "required": [
        "page_size", "write_version", "read_version", "journal_mode", "reserved_space", "usable_size",
        "change_counter", "page_count", "page_count_valid", "expected_size", "first_freelist_trunk",
        "freelist_pages", "schema_cookie", "schema_format", "default_cache_size", "largest_root_page",
        "text_encoding", "user_version", "incremental_vacuum", "application_id", "version_valid_for",
        "sqlite_version", "sqlite_version_text",
    ],
    "properties": {
        "page_size": {"type": "integer", "minimum": 512, "maximum": 65536},
        "write_version": {"type": "integer", "minimum": 0, "maximum": 255,
                          "description": "File-format write version: 1 = legacy (rollback journal), 2 = WAL."},
        "read_version": {"type": "integer", "minimum": 0, "maximum": 255,
                         "description": "File-format read version: 1 = legacy, 2 = WAL."},
        "journal_mode": {"enum": ["wal", "rollback"]},
        "reserved_space": {"type": "integer", "minimum": 0, "maximum": 255,
                           "description": "Reserved bytes at the end of each page."},
        "usable_size": {"type": "integer", "minimum": 0,
                        "description": "Usable bytes per page (page_size minus reserved_space)."},
        "change_counter": {"type": "integer", "minimum": 0, "description": "The file change counter."},
        "page_count": {"type": "integer", "minimum": 0,
                       "description": "In-header database size in pages (trusted only when page_count_valid)."},
        "page_count_valid": {"type": "boolean"},
        "expected_size": NULLABLE_COUNT,
        "first_freelist_trunk": {"type": "integer", "minimum": 0,
                                 "description": "Page number of the first freelist trunk page (0 = none)."},
        "freelist_pages": {"type": "integer", "minimum": 0, "description": "Total number of freelist pages."},
        "schema_cookie": {"type": "integer", "minimum": 0, "description": "The schema cookie."},
        "schema_format": {"type": "integer", "minimum": 0, "description": "Schema format number (1 to 4)."},
        "default_cache_size": {"type": "integer", "minimum": 0, "description": "Suggested default page-cache size."},
        "largest_root_page": {"type": "integer", "minimum": 0,
                              "description": "Largest root b-tree page (non-zero only with auto/incremental vacuum)."},
        "text_encoding": {"enum": ["utf_8", "utf_16le", "utf_16be", None]},
        "user_version": {"type": "integer", "minimum": 0,
                         "description": "User version from PRAGMA user_version (stored as an unsigned 32-bit value)."},
        "incremental_vacuum": {"type": "boolean"},
        "application_id": HEX,
        "version_valid_for": {"type": "integer", "minimum": 0,
                              "description": "The change-counter value sqlite_version was valid for."},
        "sqlite_version": {"type": "integer", "minimum": 0,
                           "description": "SQLITE_VERSION_NUMBER of the library that last wrote the file "
                           "(X*1000000 + Y*1000 + Z), 0 when unset."},
        "sqlite_version_text": {"type": ["string", "null"]},
    },
}

VERIFY_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "complete", "problems", "pages", "header"],
    "properties": {
        "file": {
            "type": "object",
            "required": ["name", "size"],
            "properties": {"name": {"type": "string"}, "size": COUNT},
        },
        "complete": {"type": "boolean"},
        "problems": {"type": "array", "maxItems": 2, "items": {"type": "string"}},
        "pages": {
            "type": "object",
            "required": ["whole", "remainder_bytes", "described"],
            "properties": {"whole": COUNT, "remainder_bytes": COUNT, "described": NULLABLE_COUNT},
        },
        "header": HEADER_SCHEMA,
    },
}


def _version_text(value: int) -> Optional[str]:
    """SQLITE_VERSION_NUMBER (``X*1000000 + Y*1000 + Z``) as ``"X.Y.Z"``; ``None`` when unset (0)."""
    if value <= 0:
        return None
    major, rest = divmod(value, 1_000_000)
    minor, patch = divmod(rest, 1000)
    return f"{major}.{minor}.{patch}"


def _verify_database(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    header_module = ctx.import_core(PLUGIN_ID, PACKAGE, "sqlite_header")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    data = binary.data
    magic = header_module.MAGIC
    if not data:
        raise UnsupportedBinaryError(
            f"{binary.name} is empty; an SQLite database (such as a Binary Ninja .bndb) is at least "
            f"{header_module.HEADER_SIZE} bytes long",
            details={"format": binary.format},
        )
    if not header_module.is_sqlite(data[: len(magic)]):
        if len(data) < len(magic) and magic.startswith(data):
            raise AnalysisError(
                f"{binary.name} ends after {len(data)} bytes, inside the SQLite magic string: the file is truncated"
            )
        raise UnsupportedBinaryError(
            f"{binary.name} is not an SQLite database (it does not start with the magic string "
            f"'SQLite format 3'); Binary Ninja databases (.bndb) and Autosave backups are SQLite files",
            details={"format": binary.format},
        )
    try:
        header = header_module.parse_header(data[: header_module.HEADER_SIZE])
    except errors.ParseError as exc:
        raise AnalysisError(f"{binary.name} starts with the SQLite magic string but its header is unusable: {exc}") from None

    # The two checks of sqlite_header.inspect_database_file, applied to the bytes the loader read.
    size = binary.size
    problems: List[str] = []
    if size % header.page_size:
        problems.append(f"its size ({size} bytes) is not a whole number of {header.page_size}-byte pages")
    expected = header.expected_size
    if expected is not None and size < expected:
        problems.append(f"it is {size} bytes long, but its header describes {expected} bytes")

    warnings: List[str] = []
    if expected is None:
        warnings.append(
            "the page count in the header is not valid (zero, or written by a SQLite version that did not keep "
            "it up to date), so the file length could not be checked against it"
        )
    elif size > expected:
        warnings.append(
            f"the file is {size - expected} bytes longer than its header describes; SQLite ignores the extra bytes"
        )
    if header.wal_mode:
        warnings.append(
            "the database uses write-ahead logging: committed changes may still be in a '-wal' file next to it, "
            "which this check does not read"
        )
    if header.freelist_pages and header.page_count_valid and header.freelist_pages >= header.page_count:
        warnings.append("the header claims at least as many free pages as the database has pages")

    result = {
        "file": {"name": binary.name, "size": size},
        "complete": not problems,
        "problems": problems,
        "pages": {
            "whole": size // header.page_size,
            "remainder_bytes": size % header.page_size,
            "described": header.page_count if header.page_count_valid else None,
        },
        "header": {
            "page_size": header.page_size,
            "write_version": header.write_version,
            "read_version": header.read_version,
            "journal_mode": "wal" if header.wal_mode else "rollback",
            "reserved_space": header.reserved_space,
            "usable_size": header.usable_size,
            "change_counter": header.change_counter,
            "page_count": header.page_count,
            "page_count_valid": header.page_count_valid,
            "expected_size": expected,
            "first_freelist_trunk": header.first_freelist_trunk,
            "freelist_pages": header.freelist_pages,
            "schema_cookie": header.schema_cookie,
            "schema_format": header.schema_format,
            "default_cache_size": header.default_cache_size,
            "largest_root_page": header.largest_root_page,
            "text_encoding": _TEXT_ENCODINGS.get(header.text_encoding),
            "user_version": header.user_version,
            "incremental_vacuum": bool(header.incremental_vacuum),
            "application_id": f"0x{header.application_id:x}",
            "version_valid_for": header.version_valid_for,
            "sqlite_version": header.sqlite_version,
            "sqlite_version_text": _version_text(header.sqlite_version),
        },
    }
    return ToolResult(result, warnings=warnings)


# ---------------------------------------------------------------------------
# autosave.compute_retention
# ---------------------------------------------------------------------------

BACKUP_ITEM = {
    "type": "object",
    "required": ["name", "size", "timestamp", "timestamp_ms", "time", "protected"],
    "properties": {
        "name": {"type": "string"},
        "size": COUNT,
        "timestamp": COUNT,
        "timestamp_ms": COUNT,
        "time": {"type": "string"},
        "protected": {"type": "boolean"},
    },
}

PAGE_INFO = {
    "type": "object",
    "required": ["total", "offset", "returned", "next_offset"],
    "properties": {"total": COUNT, "offset": COUNT, "returned": COUNT, "next_offset": NULLABLE_COUNT},
}

RETENTION_DATA_SCHEMA = {
    "type": "object",
    "required": [
        "database_name", "naming", "policy", "history", "matched", "keep", "delete", "pages", "ignored",
        "ignored_count",
    ],
    "properties": {
        "database_name": {"type": "string"},
        "naming": {"type": "string"},
        "policy": {
            "type": "object",
            "required": ["max_backups", "keep_hourly", "keep_daily", "max_total_bytes", "day_offset", "now"],
            "properties": {"max_backups": {"type": "integer", "minimum": 0,
                                           "description": "Newest backups always kept."},
                           "keep_hourly": {"type": "integer", "minimum": 0,
                                           "description": "Hours kept, with one backup each."},
                           "keep_daily": {"type": "integer", "minimum": 0,
                                          "description": "Days kept, with one backup each."},
                           "max_total_bytes": NULLABLE_COUNT, "day_offset": {"type": "integer"},
                           "now": NULLABLE_COUNT},
        },
        "history": {"type": "string"},
        "matched": {
            "type": "object",
            "required": ["count", "total_bytes", "kept", "kept_bytes", "deleted", "deleted_bytes"],
            "properties": {key: COUNT for key in ("count", "total_bytes", "kept", "kept_bytes", "deleted", "deleted_bytes")},
        },
        "keep": {"type": "array", "maxItems": MAX_RETENTION_LIMIT, "items": BACKUP_ITEM},
        "delete": {"type": "array", "maxItems": MAX_RETENTION_LIMIT, "items": BACKUP_ITEM},
        "pages": {
            "type": "object",
            "required": ["keep", "delete"],
            "properties": {"keep": PAGE_INFO, "delete": PAGE_INFO},
        },
        "ignored": {"type": "array", "maxItems": MAX_IGNORED_SHOWN, "items": {"type": "string"}},
        "ignored_count": COUNT,
    },
}


def _check_text(value: str, what: str) -> None:
    """Reject lone surrogates: they are no file name characters and cannot be written as UTF-8 JSON."""
    if _SURROGATE.search(value):
        raise InputError(f"{what} contains an unpaired surrogate code point; pass valid Unicode text")


def _check_database_name(naming: Any, value: str) -> None:
    """``value`` must be one portable file name (as the plugin names the database it backs up)."""
    _check_text(value, "database_name")
    try:
        naming.validate_file_name(value)
    except naming.NamingError as exc:
        raise InputError(f"database_name {value!r} is not a usable file name: {exc}") from None


def _split_database_name(naming: Any, value: str) -> Tuple[str, str]:
    """``(stem, ext)`` of a database file name, as ``naming.split_name`` (the plugin's own split) gives it.

    ``split_name`` takes the basename first, and on Windows ``ntpath`` reads ``a:b.bndb`` as the drive
    ``a:`` plus ``b.bndb``.  ``value`` is already a single file name (no separators), so when the split
    drops part of it the name is split as text instead and the result is the same on every platform.
    """
    stem, ext = naming.split_name(value)
    if stem + ext != value:
        stem, ext = posixpath.splitext(value)
    return stem, ext


def _page_info(total: int, offset: int, returned: int) -> Dict[str, Any]:
    end = offset + returned
    return {"total": total, "offset": offset, "returned": returned, "next_offset": end if end < total else None}


def _json_size(item: Any) -> int:
    """Bytes of ``item`` in the envelope's JSON form (lone surrogates count as the 3 bytes they become)."""
    return len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "surrogatepass"))


def _budgeted_pages(
    keep: List[Any], delete: List[Any], describe: Any, budget: int, ctx: CallContext
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], bool]:
    """``keep`` and ``delete`` described, index by index, until their JSON would exceed ``budget`` bytes.

    The items at one index of both lists are taken together or not at all, so while both lists still
    have items the two pages return the same count and share one ``next_offset`` (the tool takes a single
    ``offset``).  Each non-empty list returns at least one item.  The third value is True when the pages
    were shortened.
    """
    keep_page: List[Dict[str, Any]] = []
    delete_page: List[Dict[str, Any]] = []
    used = 0
    for index in range(max(len(keep), len(delete))):
        if index % 512 == 0:
            ctx.check()
        kept = describe(keep[index]) if index < len(keep) else None
        deleted = describe(delete[index]) if index < len(delete) else None
        size = sum(_json_size(item) + 1 for item in (kept, deleted) if item is not None)
        if index and used + size > budget:
            return keep_page, delete_page, True
        if kept is not None:
            keep_page.append(kept)
        if deleted is not None:
            delete_page.append(deleted)
        used += size
    return keep_page, delete_page, False


def _config_from(args: Dict[str, Any], config_module: Any, errors: Any, keys: Dict[str, str]) -> Any:
    """An AutosaveConfig from the arguments named in ``keys`` (argument -> attribute); unset ones keep defaults."""
    chosen = {attribute: args[argument] for argument, attribute in keys.items() if argument in args}
    try:
        return config_module.AutosaveConfig(**chosen)
    except errors.ConfigError as exc:
        raise InputError(str(exc)) from None


def _compute_retention(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    config_module = ctx.import_core(PLUGIN_ID, PACKAGE, "config")
    naming = ctx.import_core(PLUGIN_ID, PACKAGE, "naming")
    retention = ctx.import_core(PLUGIN_ID, PACKAGE, "retention")
    timestamps = ctx.import_core(PLUGIN_ID, PACKAGE, "timestamps")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    database_name = args["database_name"]
    _check_database_name(naming, database_name)
    config = _config_from(
        args,
        config_module,
        errors,
        {"naming": "naming", "max_backups": "max_backups", "keep_hourly": "keep_hourly",
         "keep_daily": "keep_daily", "max_backup_mib": "max_backup_mib"},
    )
    for index, name in enumerate(args["protect"]):
        _check_text(name, f"protect[{index}]")
    policy = config.retention_policy(args["day_offset"])  # what the plugin passes to prune_backups
    template = config.template()
    stem, ext = _split_database_name(naming, database_name)
    prefix, suffix = template.affixes(stem, ext)

    # storage.rotation.list_backups, for names instead of a folder listing.
    found = []
    millis_of: Dict[str, int] = {}
    ignored: List[str] = []
    for index, item in enumerate(args["backups"]):
        if index % 512 == 0:
            ctx.check()
        name = item["name"]
        millis = naming.match_affixes(name, prefix, suffix)
        if millis is None:
            ignored.append(name)
            continue
        if name in millis_of:
            ctx.warn(f"the backup {name} is listed more than once; the largest size given is used")
        millis_of[name] = millis
        found.append(retention.BackupInfo(name, item["size"], millis / 1000))
    found.sort(key=lambda backup: (backup.timestamp, backup.path))

    protect = set(args["protect"])
    unknown = sorted(protect - set(millis_of))
    if unknown:
        ctx.warn(
            f"{len(unknown)} protected name(s) are not backups of {database_name} in the supplied list and were "
            f"ignored: {', '.join(unknown[:5])}{' ...' if len(unknown) > 5 else ''}"
        )
    if args["protect_newest"] and found:
        protect.add(found[-1].path)  # the plugin protects the backup it has just written
    now = args.get("now")  # the plugin passes the current time; None measures the tiers from the newest backup
    plan = policy.plan(found, sorted(protect & set(millis_of)), now=now)

    def describe(backup: Any) -> Dict[str, Any]:
        millis = millis_of[backup.path]
        return {
            "name": backup.path,
            "size": backup.size,
            "timestamp": millis // 1000,
            "timestamp_ms": millis,
            "time": timestamps.format_millis(millis),
            "protected": backup.path in protect,
        }

    if not found:
        ctx.warn(
            f"none of the supplied names is a backup of {database_name} under the naming template "
            f"{template.text!r}; nothing would be kept or deleted"
        )
    if ignored:
        ctx.warn(
            f"{len(ignored)} supplied name(s) are not backups of {database_name} under the naming template "
            f"{template.text!r}; the plugin never deletes such files"
        )
    deleted_bytes = sum(backup.size for backup in plan.delete)
    total_bytes = plan.kept_bytes + deleted_bytes
    if total_bytes > MAX_SIZE:  # each size is JSON-safe, their sum need not be
        raise InputError(
            f"the backups of {database_name} add up to {total_bytes} bytes, more than {MAX_SIZE} (the largest "
            f"total this tool can report); pass real file sizes"
        )
    offset, limit = args["offset"], args["limit"]
    shown_ignored = ignored[:MAX_IGNORED_SHOWN]
    budget = int(ctx.config.limits().max_response_bytes * PAGE_BUDGET_SHARE) - _json_size(shown_ignored)
    keep_items, delete_items, shortened = _budgeted_pages(
        plan.keep[offset : offset + limit], plan.delete[offset : offset + limit], describe, budget, ctx
    )
    pages = {
        "keep": _page_info(len(plan.keep), offset, len(keep_items)),
        "delete": _page_info(len(plan.delete), offset, len(delete_items)),
    }
    if shortened:
        ctx.mark_truncated(
            "keep and delete were shortened to stay within the server's response size limit; see data.pages "
            "and call again with offset=next_offset (or a lower limit) for the rest"
        )
    elif any(info["returned"] < info["total"] for info in pages.values()):
        ctx.mark_truncated(
            f"keep and delete hold at most {limit} backups of each list from index {offset} (kept newest first, "
            f"deleted oldest first); see data.pages and call again with offset=next_offset for the rest"
        )
    if len(ignored) > MAX_IGNORED_SHOWN:
        ctx.mark_truncated(
            f"data.ignored lists the first {MAX_IGNORED_SHOWN} of {len(ignored)} names that are not backups"
        )
    data = {
        "database_name": database_name,
        "naming": template.text,
        "policy": {
            "max_backups": policy.max_count,
            "keep_hourly": policy.keep_hourly,
            "keep_daily": policy.keep_daily,
            "max_total_bytes": policy.max_total_bytes,
            "day_offset": policy.day_offset,
            "now": now,
        },
        "history": config.history_description,
        "matched": {
            "count": len(millis_of),  # distinct backups (the core merges a name listed twice)
            "total_bytes": total_bytes,
            "kept": len(plan.keep),
            "kept_bytes": plan.kept_bytes,
            "deleted": len(plan.delete),
            "deleted_bytes": deleted_bytes,
        },
        "keep": keep_items,
        "delete": delete_items,
        "pages": pages,
        "ignored": shown_ignored,
        "ignored_count": len(ignored),
    }
    return ToolResult(data)


# ---------------------------------------------------------------------------
# autosave.lint_settings
# ---------------------------------------------------------------------------

FIELD_ITEM = {
    "type": "object",
    "required": ["key", "kind", "minimum", "maximum", "value", "default", "status"],
    "properties": {
        "key": {"type": "string"},
        "kind": {"enum": ["bool", "int", "str", "naming"]},
        "minimum": {"type": ["integer", "null"]},
        "maximum": {"type": ["integer", "null"]},
        "value": {"type": ["boolean", "integer", "string"],
                  "description": "The effective value (a boolean, integer or string, per this setting's kind)."},
        "default": {"type": ["boolean", "integer", "string"],
                    "description": "The plugin's default value for this setting (same type as value)."},
        "status": {"enum": ["default", "supplied", "corrected"]},
    },
}

LINT_DATA_SCHEMA = {
    "type": "object",
    "required": [
        "valid", "settings", "fields", "corrections", "unknown_keys", "history", "max_backup_bytes",
        "example_backup_name", "reference_time",
    ],
    "properties": {
        "valid": {"type": "boolean"},
        "settings": {"type": "object",
                     "additionalProperties": {"type": ["boolean", "integer", "string"]},
                     "description": "Effective settings by key (each key carries the 'autosave.' prefix); every "
                     "value is a boolean, integer or string, per the setting's kind."},
        "fields": {"type": "array", "maxItems": MAX_SETTING_FIELDS, "items": FIELD_ITEM},
        "corrections": {"type": "array", "maxItems": MAX_SETTING_FIELDS, "items": {"type": "string"}},
        "unknown_keys": {"type": "array", "maxItems": MAX_SETTINGS, "items": {"type": "string"}},
        "history": {"type": "string"},
        "max_backup_bytes": NULLABLE_COUNT,
        "example_backup_name": {"type": "string"},
        "reference_time": COUNT,
    },
}


def _lint_settings(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    config_module = ctx.import_core(PLUGIN_ID, PACKAGE, "config")
    naming = ctx.import_core(PLUGIN_ID, PACKAGE, "naming")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    database_name = args["database_name"]
    _check_database_name(naming, database_name)
    known = {item.key for item in config_module.SETTING_FIELDS}
    values: Dict[str, Any] = {}
    unknown: List[str] = []
    for key, value in args["settings"].items():
        short = key[len(SETTINGS_PREFIX):] if key.startswith(SETTINGS_PREFIX) else key
        if short in values:
            raise InputError(f"the setting {short} is given twice (with and without the '{SETTINGS_PREFIX}' prefix)")
        values[short] = value
        if short not in known:
            unknown.append(key)
    config, corrections = config_module.coerce_config(values)  # what the plugin applies to Binary Ninja's settings
    defaults = config_module.AutosaveConfig()

    fields = []
    for item in config_module.SETTING_FIELDS:
        corrected = any(text.startswith((item.key + ":", item.key + " ")) for text in corrections)
        status = "corrected" if corrected else "supplied" if item.key in values else "default"
        numeric = item.kind == "int"
        fields.append({
            "key": SETTINGS_PREFIX + item.key,
            "kind": item.kind,
            "minimum": item.minimum if numeric else None,
            "maximum": item.maximum if numeric else None,
            "value": getattr(config, item.attribute),
            "default": getattr(defaults, item.attribute),
            "status": status,
        })

    now = args.get("now")
    if now is None:
        now = int(time.time())  # wall-clock input: reported back in data.reference_time
    stem, ext = _split_database_name(naming, database_name)
    try:
        example = config.template().render_millis(stem, ext, now * 1000)
    except errors.NamingError as exc:
        raise InputError(f"no backup of {database_name} can be named with {config.naming!r}: {exc}") from None
    if unknown:
        ctx.warn(f"{len(unknown)} setting(s) are not Autosave settings and are ignored by the plugin")
    return {
        "valid": not corrections and not unknown,
        "settings": {SETTINGS_PREFIX + key: value for key, value in config.to_mapping().items()},
        "fields": fields,
        "corrections": list(corrections),
        "unknown_keys": sorted(unknown),
        "history": config.history_description,
        "max_backup_bytes": config.max_backup_bytes,
        "example_backup_name": example,
        "reference_time": now,
    }


# ---------------------------------------------------------------------------
# tool definitions
# ---------------------------------------------------------------------------

DATABASE_NAME_SCHEMA = {
    "type": "string",
    "minLength": 1,
    "maxLength": MAX_NAME_CHARS,
    "description": "File name (no folder) of the database whose backups are named, for example sample.exe.bndb.",
}

TOOLS = [
    define_tool(
        name="autosave.verify_database",
        title="Verify a Binary Ninja database file",
        description=(
            "Check whether a Binary Ninja database (.bndb) or an Autosave backup of one is a complete SQLite "
            "file, with the checks Autosave applies to every backup copy: the 100-byte SQLite header must be "
            "well formed and the file must hold the whole pages its header describes. Returns the verdict, the "
            "problems found and the decoded header fields (page size, page count, journal mode, schema format, "
            "text encoding, SQLite version). The header alone cannot tell a .bndb from another SQLite database."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema({"path": dict(PATH_SCHEMA)}, ["path"]),
        impl=_verify_database,
        data_schema=VERIFY_DATA_SCHEMA,
    ),
    define_tool(
        name="autosave.compute_retention",
        title="Compute which database backups Autosave keeps",
        description=(
            "Compute which backups of a Binary Ninja database Autosave keeps and which it deletes when it "
            "prunes, for a supplied list of backup file names and sizes (for example a folder listing): the "
            "newest max_backups backups, the newest of each of the last keep_hourly hours and keep_daily days, "
            "within max_backup_mib in total. Names the naming template does not produce for the database are "
            "reported as ignored, as the plugin never touches them. Returns the kept backups newest first, the "
            "deleted ones oldest first (both paged with offset/limit), and totals over all backups. Nothing is "
            "read or deleted."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "database_name": dict(DATABASE_NAME_SCHEMA),
                "backups": {
                    "type": "array",
                    "maxItems": MAX_BACKUPS,
                    "description": "The files of the backup folder: one {name, size} per file (size in bytes).",
                    "items": object_schema(
                        {
                            "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS,
                                     "description": "File name, for example sample.exe.20261129T173045.123Z.bndb."},
                            "size": {"type": "integer", "minimum": 0, "maximum": MAX_SIZE,
                                     "description": "File size in bytes."},
                        },
                        ["name", "size"],
                    ),
                },
                "naming": {"type": "string", "minLength": 1, "maxLength": MAX_TEMPLATE_CHARS,
                           "description": "The autosave.backupNaming template, with {stem}, {timestamp} and "
                           "optionally {ext}; default: the plugin's ({stem}.{timestamp}{ext})."},
                "max_backups": {"type": "integer", "minimum": 1, "maximum": 1000,
                                "description": "autosave.maxBackups: newest backups always kept; default: the plugin's (10)."},
                "keep_hourly": {"type": "integer", "minimum": 0, "maximum": 720,
                                "description": "autosave.keepHourly: hours with one kept backup each; default: the plugin's (24)."},
                "keep_daily": {"type": "integer", "minimum": 0, "maximum": 3650,
                               "description": "autosave.keepDaily: days with one kept backup each; default: the plugin's (7)."},
                "max_backup_mib": {"type": "integer", "minimum": 0, "maximum": 1048576,
                                   "description": "autosave.maxBackupSizeMiB: total size limit in MiB, 0 for none; "
                                   "default: the plugin's (2048)."},
                "day_offset": {"type": "integer", "minimum": -86400, "maximum": 86400, "default": 0,
                               "description": "Seconds east of UTC at which days of the daily tier start (the "
                               "plugin uses the local UTC offset); default 0 (UTC days)."},
                "protect": {"type": "array", "maxItems": MAX_BACKUPS, "default": [],
                            "description": "Backup names that are never deleted (the plugin protects the backup "
                            "made before the first autosave); they still count toward the limits.",
                            "items": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS}},
                "protect_newest": {"type": "boolean", "default": True,
                                   "description": "Protect the newest backup, as the plugin does with the backup it "
                                   "has just written (default true)."},
                "now": {"type": "integer", "minimum": 0, "maximum": MAX_UNIX_SECONDS,
                        "description": "Current time (Unix seconds), as the plugin passes it when it prunes: a "
                        "backup named more than an hour after it does not move the hourly and daily tiers into "
                        "the future. Without it the tiers are measured back from the newest backup however far "
                        "ahead it is named."},
                "offset": {"type": "integer", "minimum": 0, "maximum": MAX_BACKUPS, "default": 0,
                           "description": "Index of the first kept and of the first deleted backup to return "
                           "(paging both lists; default 0). Totals always cover every backup."},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_RETENTION_LIMIT,
                          "default": DEFAULT_RETENTION_LIMIT,
                          "description": f"Most kept and most deleted backups to return (default "
                          f"{DEFAULT_RETENTION_LIMIT}, at most {MAX_RETENTION_LIMIT}); data.pages has next_offset."},
            },
            ["database_name", "backups"],
        ),
        impl=_compute_retention,
        data_schema=RETENTION_DATA_SCHEMA,
    ),
    define_tool(
        name="autosave.lint_settings",
        title="Lint Autosave settings",
        description=(
            "Validate autosave.* settings (as in Binary Ninja's settings.json) the way the plugin reads them: "
            "out-of-range numbers are clamped, unusable values fall back to their defaults, unknown keys are "
            "ignored. Returns the effective settings, each setting's range, default and status, every "
            "correction, the unknown keys, a description of the kept backup history and an example backup name."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "settings": {
                    "type": "object",
                    "maxProperties": MAX_SETTINGS,
                    "propertyNames": {"maxLength": 128},
                    "additionalProperties": {"type": ["boolean", "integer", "number", "string", "null"],
                                             "maxLength": MAX_SETTING_VALUE_CHARS},
                    "description": "Setting values by key, with or without the 'autosave.' prefix, for example "
                    "{\"autosave.intervalSeconds\": 300, \"autosave.maxBackups\": 20}.",
                },
                "database_name": dict(DATABASE_NAME_SCHEMA, default=DEFAULT_DATABASE_NAME,
                                      description="Database file name used for the example backup name "
                                      f"(default {DEFAULT_DATABASE_NAME})."),
                "now": {"type": "integer", "minimum": 0, "maximum": MAX_UNIX_SECONDS,
                        "description": "Time (Unix seconds) of the example backup name; default: now. Pin it for "
                        "reproducible results."},
            },
            ["settings"],
        ),
        impl=_lint_settings,
        data_schema=LINT_DATA_SCHEMA,
    ),
]
