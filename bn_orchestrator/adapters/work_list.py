"""Adapter for the work-list plugin (Work List): tools that read, search, merge and tag work lists.

Work List keeps an analyst's TODO items (title, address, function, status, priority,
owner, labels, notes) in the Binary Ninja database and exchanges them as JSON or CSV
documents.  Its pure core reads such documents (every schema, CSV written by the plugin
or by a spreadsheet), searches them, merges three lists and plans the tags the plugin
places.  None of it reads the binary under analysis or consumes Binary Ninja analysis,
so every tool here has the requirement ``none``: the caller passes the document text in
the arguments.  (A work-list file is a plugin export, not the binary, so it is not read
through ``path``; see section 6.1 of the adapter contract.)

Core API used (``work_list.core``): ``exporters.load_json`` / ``exporters.load_csv``
(-> ``store.LoadResult``), ``exporters.to_json``, ``query.parse_query`` (-> ``store.Filter``),
``store.Sort``, ``merge.three_way_merge`` (-> ``MergeResult`` / ``Conflict``),
``models.changed_fields``, ``lineage.revision_of`` / ``choose_base`` / ``BaseSnapshot`` /
``relocate`` / ``complete_partial`` / ``common_shift``, ``tags.plan_tags``; every error the
core raises on purpose derives from ``errors.WorkListError``.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ..envelope import MAX_SAFE_INTEGER
from ..errors import InputError
from .base import NONE, CallContext, ToolResult, define_tool, hex_address, limit_schema, object_schema, offset_schema

PLUGIN_ID = "work-list"
PACKAGE = "work_list"

#: Longest document accepted per argument (characters): far below the core's own 64 MiB input limit
#: (work_list.core.reader.MAX_INPUT_BYTES), and about what a model can relay in one call.
MAX_DOCUMENT_CHARS = 4 * 1024 * 1024
#: work_list.core.store.MAX_SEARCH_LENGTH: the core refuses longer searches.
MAX_QUERY_CHARS = 1024
#: Notes (up to 16384 characters each in the core) are cut to this length in the output.
MAX_NOTES_CHARS = 4096
#: Largest merged document returned inline; it must stay below the server's string limit (256 KiB).
MAX_MERGED_DOCUMENT_CHARS = 200_000
#: Shares of the server's response limit (encoded JSON bytes) that one page of items, entries or tag
#: addresses, and the inline merged document, may use; the rest is left for counts, headers and warnings.
PAGE_SHARE = 0.6
DOCUMENT_SHARE = 0.3
MAX_RESOLUTIONS = 10_000
#: work_list.core.models: id syntax and the item fields, in serialisation order.
ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$"
FIELD_NAMES: Tuple[str, ...] = (
    "id", "title", "addr", "func_addr", "status", "priority", "owner", "labels", "notes", "created", "updated",
)
STATUSES: Tuple[str, ...] = ("todo", "in_progress", "done", "wontfix")  # models.Status values, workflow order
PRIORITIES: Tuple[str, ...] = ("low", "medium", "high", "critical")  # models.Priority values, lowest first
SORT_KEYS: Tuple[str, ...] = ("id", "title", "addr", "func_addr", "status", "priority", "owner", "created", "updated")
#: Fields a merge resolution can name (merge.SCALAR_FIELDS plus labels); addr and func_addr go together.
MERGE_FIELDS: Tuple[str, ...] = ("title", "addr", "func_addr", "status", "priority", "owner", "notes", "labels")
#: The order of the plugin's reports (work_list.plugin.REPORT_ORDER).
DEFAULT_SORT = ["status", "-priority", "addr"]
#: The tag type the plugin places its tags under (work_list.bn_adapter.TAG_TYPE_NAME).
TAG_TYPE_NAME = "Work List"

# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

_FORMAT_HELP = (
    "A Work List document: the JSON the plugin exports (any schema, including the old 'version': 1 "
    "layout) or CSV with a header row (written by the plugin or by a spreadsheet; ',', ';' or tab "
    "separated). Pass the file's text unchanged."
)


def _offset(description: str) -> Dict[str, Any]:
    """A paging offset bounded to integers JSON represents exactly (a larger echo would be unrepresentable)."""
    return dict(offset_schema(description), maximum=MAX_SAFE_INTEGER)


def _document_schema(role: str) -> Dict[str, Any]:
    return {"type": "string", "maxLength": MAX_DOCUMENT_CHARS, "description": f"{role} {_FORMAT_HELP}"}


FORMAT_SCHEMA = {
    "type": "string",
    "enum": ["auto", "json", "csv"],
    "default": "auto",
    "description": "Format of the document: json, csv, or auto (default: JSON when the text starts with '{', "
    "else CSV -- the plugin's own rule).",
}
FORMULA_GUARD_SCHEMA = {
    "type": "boolean",
    "default": True,
    "description": "CSV only: remove the apostrophe the plugin puts before cells a spreadsheet would evaluate "
    "(= + - @ | ...). Default true, as when the plugin reads its own CSV exports.",
}
STRICT_SCHEMA = {
    "type": "boolean",
    "default": False,
    "description": "Reject the whole document at the first invalid item, unknown key or unknown column. Default "
    "false: such entries are skipped and reported in the warnings, as the plugin does when importing.",
}

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
NULLABLE_TEXT = {"type": ["string", "null"]}
REVISION = {"type": ["string", "null"], "pattern": "^[0-9a-f]{8,64}$"}

ITEM = {
    "type": "object",
    "required": [*FIELD_NAMES, "notes_truncated"],
    "properties": {
        "id": {"type": "string"},
        "title": {"type": "string"},
        "addr": NULLABLE_HEX,
        "func_addr": NULLABLE_HEX,
        "status": {"enum": list(STATUSES)},
        "priority": {"enum": list(PRIORITIES)},
        "owner": NULLABLE_TEXT,
        "labels": {"type": "array", "maxItems": 32, "items": {"type": "string"}},  # models.MAX_LABELS
        "notes": NULLABLE_TEXT,
        "notes_truncated": {"type": "boolean"},
        "created": NULLABLE_TEXT,
        "updated": NULLABLE_TEXT,
    },
}
NULLABLE_ITEM = dict(ITEM, type=["object", "null"])


def _page_schema(items: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {"items": {"type": "array", "items": items}, "total": {"type": "integer", "minimum": 0}},
    }


COUNTS = {
    "type": "object",
    "required": ["items", "open", "located", "by_status", "by_priority"],
    "properties": {
        "items": {"type": "integer", "minimum": 0, "description": "Total number of work items."},
        "open": {"type": "integer", "minimum": 0, "description": "Items whose status is todo or in_progress."},
        "located": {"type": "integer", "minimum": 0, "description": "Items that carry an address (addr is not null)."},
        "by_status": {
            "type": "object",
            "required": list(STATUSES),
            "properties": {name: {"type": "integer", "minimum": 0} for name in STATUSES},
            "description": "Item count per status; one key per status (todo, in_progress, done, wontfix).",
        },
        "by_priority": {
            "type": "object",
            "required": list(PRIORITIES),
            "properties": {name: {"type": "integer", "minimum": 0} for name in PRIORITIES},
            "description": "Item count per priority; one key per priority (low, medium, high, critical).",
        },
    },
}

PARSE_DATA_SCHEMA = {
    "type": "object",
    "required": ["format", "schema", "migrated", "header", "revision", "revision_matches", "columns", "skipped",
                 "counts", "items"],
    "properties": {
        "format": {"enum": ["json", "csv"]},
        "schema": {"type": "integer"},
        "migrated": {"type": "boolean"},
        "header": {
            "type": "object",
            "required": ["image_base", "revision", "base_revision"],
            "properties": {"image_base": NULLABLE_HEX, "revision": REVISION, "base_revision": REVISION},
        },
        "revision": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
        "revision_matches": {"type": ["boolean", "null"]},
        "columns": {"type": ["array", "null"], "maxItems": len(FIELD_NAMES), "items": {"enum": list(FIELD_NAMES)}},
        "skipped": {"type": "integer", "minimum": 0},
        "counts": COUNTS,
        "items": _page_schema(ITEM),
    },
}

FIND_DATA_SCHEMA = {
    "type": "object",
    "required": ["query", "criteria", "sort", "searched", "matches"],
    "properties": {
        "query": {"type": "string"},
        "criteria": {
            "type": "object",
            "required": ["statuses", "priorities", "owner", "unassigned", "labels", "words"],
            "properties": {
                "statuses": {"type": ["array", "null"], "maxItems": len(STATUSES), "items": {"enum": list(STATUSES)},
                             "description": "The statuses the query matches, or null when it sets no status criterion."},
                "priorities": {"type": ["array", "null"], "maxItems": len(PRIORITIES), "items": {"enum": list(PRIORITIES)},
                               "description": "The priorities the query matches, or null when it sets no priority criterion."},
                "owner": dict(NULLABLE_TEXT, description="The owner the query matches; '' means unassigned; null when no owner criterion."),
                "unassigned": {"type": "boolean", "description": "True when the owner criterion matches unassigned items (owner:-)."},
                "labels": {"type": ["array", "null"], "maxItems": 64, "items": {"type": "string"},  # store._MAX_FILTER_VALUES
                           "description": "The labels the query requires, or null when it sets no label criterion."},
                "words": {"type": ["array", "null"], "maxItems": MAX_QUERY_CHARS, "items": {"type": "string"},
                          "description": "The free-text words the query requires, or null when it has none."},
            },
        },
        "sort": {"type": "array", "maxItems": len(SORT_KEYS), "items": {"type": "string"}},
        "searched": {"type": "integer", "minimum": 0},
        "matches": _page_schema(ITEM),
    },
}

CONFLICT = {
    "type": ["object", "null"],
    "required": ["kind", "fields", "resolution", "field_resolutions", "base", "remote"],
    "properties": {
        "kind": {"enum": ["add_add", "modify_modify", "modify_delete", "delete_modify"]},
        "fields": {"type": "array", "maxItems": len(FIELD_NAMES), "items": {"type": "string"}},
        "resolution": {"enum": ["local", "remote"]},
        "field_resolutions": {
            "type": "object",
            "additionalProperties": {"enum": ["local", "remote"]},
            "description": "Present when the conflict was resolved field by field: maps each conflicting field "
            "name (title, addr, func_addr, status, priority, owner, notes, labels) to the winning side "
            "('local' or 'remote'). Empty when the whole item was resolved to one side.",
        },
        "base": NULLABLE_ITEM,
        "remote": NULLABLE_ITEM,
    },
}
ENTRY = {
    "type": "object",
    "required": ["id", "change", "fields", "before", "after", "conflict"],
    "properties": {
        "id": {"type": "string"},
        "change": {"enum": ["added", "changed", "removed", "unchanged"]},
        "fields": {"type": "array", "maxItems": len(FIELD_NAMES), "items": {"enum": list(FIELD_NAMES)}},
        "before": NULLABLE_ITEM,
        "after": NULLABLE_ITEM,
        "conflict": CONFLICT,
    },
}
MERGE_DATA_SCHEMA = {
    "type": "object",
    "required": ["summary", "base", "image_base", "merged_revision", "remote_revision", "entries", "merged_document"],
    "properties": {
        "summary": {
            "type": "object",
            "required": ["local_items", "remote_items", "base_items", "merged_items", "added", "changed", "removed",
                         "conflicts", "clean"],
            "properties": {
                "local_items": {"type": "integer", "minimum": 0, "description": "Items in the local list."},
                "remote_items": {"type": "integer", "minimum": 0, "description": "Items in the remote list (after relocation)."},
                "base_items": {"type": ["integer", "null"], "minimum": 0,
                               "description": "Items in the base (ancestor) list; null when no base was supplied."},
                "merged_items": {"type": "integer", "minimum": 0, "description": "Items in the merged result."},
                "added": {"type": "integer", "minimum": 0, "description": "Items added relative to the local list."},
                "changed": {"type": "integer", "minimum": 0, "description": "Items changed relative to the local list."},
                "removed": {"type": "integer", "minimum": 0, "description": "Items removed relative to the local list."},
                "conflicts": {"type": "integer", "minimum": 0, "description": "Conflicts resolved during the merge."},
                "clean": {"type": "boolean", "description": "True when the merge had no conflicts."},
            },
        },
        "base": {
            "type": "object",
            "required": ["supplied", "used", "match", "shift"],
            "properties": {
                "supplied": {"type": "boolean"},
                "used": {"type": "boolean"},
                "match": {"enum": ["revision", "base_revision", "closest", "none", None]},
                "shift": {"type": ["string", "null"], "pattern": "^-?0x[0-9a-f]+$"},
            },
        },
        "image_base": NULLABLE_HEX,
        "merged_revision": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
        "remote_revision": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
        "entries": _page_schema(ENTRY),
        "merged_document": {"type": ["string", "null"], "maxLength": MAX_MERGED_DOCUMENT_CHARS},
    },
}

TAGS_DATA_SCHEMA = {
    "type": "object",
    "required": ["tag_type", "tagged_items", "open_without_address", "addresses"],
    "properties": {
        "tag_type": {"type": "string"},
        "tagged_items": {"type": "integer", "minimum": 0},
        "open_without_address": {"type": "integer", "minimum": 0},
        "addresses": _page_schema({
            "type": "object",
            "required": ["address", "texts"],
            "properties": {"address": HEX, "texts": {"type": "array", "minItems": 1, "items": {"type": "string"}}},
        }),
    },
}

# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------


def _core(ctx: CallContext, module: str) -> Any:
    return ctx.import_core(PLUGIN_ID, PACKAGE, module)


def _detect(text: str, requested: str) -> str:
    """The format to read ``text`` as: the requested one, or the plugin's rule (``bn_adapter.detect_format``)."""
    if requested != "auto":
        return requested
    return "json" if text.lstrip("\ufeff").lstrip().startswith("{") else "csv"


def _load(
    ctx: CallContext, text: str, requested: str, what: str, *, strict: bool = False, formula_guard: bool = True
) -> Tuple[str, Any]:
    """``(format, LoadResult)`` of a caller-supplied document; unreadable input is ``invalid_input``."""
    exporters = _core(ctx, "exporters")
    errors = _core(ctx, "errors")
    kind = _detect(text, requested)
    try:
        if kind == "json":
            result = exporters.load_json(text, strict=strict)
        else:
            # No id_factory: rows without an id are skipped (with a warning), as when the plugin merges a file;
            # inventing random ids would make the output non-deterministic.
            result = exporters.load_csv(text, strict=strict, formula_guard=formula_guard)
    except errors.WorkListError as exc:
        raise InputError(
            f"the {what} is not a readable Work List {kind.upper()} document: {exc}",
            details={"document": what, "format": kind},
        ) from None
    ctx.check()
    for warning in result.warnings:
        ctx.warn(f"{what}: {warning}")
    return kind, result


def _signed_hex(value: int) -> str:
    """``0x``-prefixed lower-case hex text of a signed difference (``-0x40000000``, ``0x0``)."""
    return f"-0x{-value:x}" if value < 0 else f"0x{value:x}"


def _address(value: Optional[int]) -> Optional[str]:
    return None if value is None else hex_address(value)


def _item(item: Any) -> Dict[str, Any]:
    notes = item.notes
    return {
        "id": item.id,
        "title": item.title,
        "addr": _address(item.addr),
        "func_addr": _address(item.func_addr),
        "status": item.status.value,
        "priority": item.priority.value,
        "owner": item.owner or None,
        "labels": list(item.labels),
        "notes": notes[:MAX_NOTES_CHARS] if notes else None,
        "notes_truncated": len(notes) > MAX_NOTES_CHARS,
        "created": item.created or None,
        "updated": item.updated or None,
    }


def _item_or_none(item: Any) -> Optional[Dict[str, Any]]:
    return None if item is None else _item(item)


def _notes_cut(value: Any) -> bool:
    """Whether ``value`` (a rendered item, or an entry holding rendered items) carries cut notes."""
    if not isinstance(value, dict):
        return False
    if value.get("notes_truncated") is True:
        return True
    return any(_notes_cut(child) for child in value.values())


def _json_size(value: Any) -> int:
    """An upper bound of the UTF-8 JSON size of ``value`` (ASCII escapes are never shorter than UTF-8)."""
    return len(json.dumps(value, separators=(",", ":"))) + 1


def _budget(ctx: CallContext, share: float) -> int:
    return max(1024, int(ctx.config.max_response_bytes * share))


#: ``render(entry, first)`` -> ``(rendered, reason)``: ``first`` is true for the first entry of the page (which
#: is kept whatever its size, so it may shrink itself to the budget), ``reason`` a truncation warning or None.
_Render = Callable[[Any, bool], Tuple[Any, Optional[str]]]


def _fit_page(
    ctx: CallContext, entries: Sequence[Any], args: Dict[str, Any], render: _Render, what: str
) -> Dict[str, Any]:
    """``ctx.page`` of ``entries``, rendered, cut short (truncated, next_offset) when its JSON would not fit the
    response; only the rendered entries that are kept can mark the data truncated."""
    selected = ctx.page(list(entries), args["offset"], args["limit"])
    budget = _budget(ctx, PAGE_SHARE)
    kept: List[Any] = []
    reasons: List[str] = []
    used = 0
    for entry in selected["items"]:
        rendered, reason = render(entry, not kept)
        size = _json_size(rendered)
        if kept and used + size > budget:
            break
        kept.append(rendered)
        used += size
        if reason:
            reasons.append(reason)
    if len(kept) < selected["returned"]:
        end = selected["offset"] + len(kept)
        ctx.mark_truncated(
            f"only {len(kept)} of the {selected['returned']} requested {what} fit the response size limit; "
            f"continue with offset={end}"
        )
        selected.update(returned=len(kept), truncated=True, next_offset=end)
    for reason in reasons:
        ctx.mark_truncated(reason)
    if any(_notes_cut(rendered) for rendered in kept):
        ctx.mark_truncated(f"notes longer than {MAX_NOTES_CHARS} characters are cut (see notes_truncated)")
    selected["items"] = kept
    return selected


def _page_items(ctx: CallContext, items: Sequence[Any], args: Dict[str, Any], what: str) -> Dict[str, Any]:
    return _fit_page(ctx, items, args, lambda item, first: (_item_or_none(item), None), what)


def _counts(items: Sequence[Any]) -> Dict[str, Any]:
    by_status = {name: 0 for name in STATUSES}
    by_priority = {name: 0 for name in PRIORITIES}
    for item in items:
        by_status[item.status.value] = by_status.get(item.status.value, 0) + 1
        by_priority[item.priority.value] = by_priority.get(item.priority.value, 0) + 1
    return {
        "items": len(items),
        "open": sum(1 for item in items if item.is_open),
        "located": sum(1 for item in items if item.addr is not None),
        "by_status": by_status,
        "by_priority": by_priority,
    }


def _columns(result: Any) -> Optional[List[str]]:
    if result.columns is None:
        return None
    return [name for name in FIELD_NAMES if name in result.columns]


# ---------------------------------------------------------------------------
# work-list.parse_list
# ---------------------------------------------------------------------------


def _parse_list(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    lineage = _core(ctx, "lineage")
    kind, result = _load(
        ctx, args["document"], args["format"], "document", strict=args["strict"], formula_guard=args["formula_guard"]
    )
    items = result.items
    # The plugin writes revision = revision_of(items, image_base) into its JSON exports, so recomputing it tells
    # whether the list was edited after the export.
    revision = lineage.revision_of(items, result.image_base)
    matches = None if result.revision is None else revision == result.revision
    if matches is False:
        ctx.warn(
            "the document's revision header does not match its items: the list was changed after the plugin "
            "exported it (by hand or by another tool)"
        )
    if result.migrated:
        ctx.warn(f"the document uses the old schema {result.schema}; its items were upgraded to the current schema")
    if not items:
        ctx.warn("the document holds no work items")
    return {
        "format": kind,
        "schema": result.schema,
        "migrated": result.migrated,
        "header": {
            "image_base": _address(result.image_base),
            "revision": result.revision,
            "base_revision": result.base_revision,
        },
        "revision": revision,
        "revision_matches": matches,
        "columns": _columns(result),
        "skipped": result.skipped,
        "counts": _counts(items),
        "items": _page_items(ctx, items, args, "items"),
    }


# ---------------------------------------------------------------------------
# work-list.find_items
# ---------------------------------------------------------------------------


def _find_items(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    query = _core(ctx, "query")
    store = _core(ctx, "store")
    errors = _core(ctx, "errors")
    try:
        criteria = query.parse_query(args["query"])
    except errors.WorkListError as exc:
        raise InputError(f"the query cannot be read: {exc}") from None
    if criteria.function is not None:
        raise InputError(
            "fn:/function: criteria match Binary Ninja function names, which a work-list document does not "
            "contain and this tool does not take; search for the function's address instead (for example "
            "0x401000), which matches the items' func_addr"
        )
    order = store.Sort(tuple(args["sort"]))  # the schema admits only valid sort keys
    _, result = _load(ctx, args["document"], args["format"], "document", formula_guard=args["formula_guard"])
    matches = order.apply(criteria.apply(result.items))
    if not matches:
        ctx.warn("no item of the document matches the query")
    owner = criteria.owner
    return {
        "query": args["query"],
        "criteria": {
            "statuses": None if criteria.status is None else [s.value for s in sorted(criteria.status, key=lambda m: m.rank)],
            "priorities": None if criteria.priority is None else [p.value for p in sorted(criteria.priority, key=lambda m: m.rank)],
            "owner": owner or None,
            "unassigned": owner == "",
            "labels": None if criteria.label is None else sorted(criteria.label),
            "words": None if criteria.search_text is None else list(criteria.search_text),
        },
        "sort": list(order.key),
        "searched": len(result.items),
        "matches": _page_items(ctx, matches, args, "matches"),
    }


# ---------------------------------------------------------------------------
# work-list.merge_lists
# ---------------------------------------------------------------------------

_SIDE = {"type": "string", "enum": ["local", "remote"], "description": "The side that wins."}


def _moved_to(lineage: Any, ctx: CallContext, result: Any, target: Optional[int], what: str) -> List[Any]:
    """The items of ``result`` moved to the image base ``target`` (as the plugin moves a file to the view's base)."""
    stored = result.image_base
    if stored is None or target is None or stored == target:
        return list(result.items)
    ctx.warn(f"the {what}'s addresses were moved from its image base {stored:#x} to the local image base {target:#x}")
    return lineage.relocate(result.items, target - stored)


def _require_complete(result: Any, what: str) -> None:
    if result.skipped:
        raise InputError(
            f"{result.skipped} entries of the {what} could not be read (see the warnings), and a merge would treat "
            f"them as deleted; fix the {what} (CSV rows also need an id to be matched)",
            details={"document": what, "skipped": result.skipped},
        )


def _conflict(conflict: Any) -> Dict[str, Any]:
    return {
        "kind": conflict.kind.value.replace("/", "_"),
        "fields": list(conflict.fields),
        "resolution": conflict.resolution.value,
        "field_resolutions": {name: side.value for name, side in conflict.field_resolutions},
        "base": _item_or_none(conflict.base),
        "remote": _item_or_none(conflict.remote),
    }


def _merge_lists(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    lineage = _core(ctx, "lineage")
    merge = _core(ctx, "merge")
    models = _core(ctx, "models")
    exporters = _core(ctx, "exporters")
    errors = _core(ctx, "errors")
    guard = args["formula_guard"]
    _, local = _load(ctx, args["local_document"], "auto", "local document", formula_guard=guard)
    _, remote = _load(ctx, args["remote_document"], "auto", "remote document", formula_guard=guard)
    _require_complete(local, "local document")
    _require_complete(remote, "remote document")
    target = local.image_base  # the local list plays the part of the open database
    incoming = _moved_to(lineage, ctx, remote, target, "remote document")
    supplied = "base_document" in args
    base_items: List[Any] = []
    match: Optional[str] = None
    shift: Optional[str] = None
    used = False
    if supplied:
        _, base_result = _load(ctx, args["base_document"], "auto", "base document", formula_guard=guard)
        if base_result.skipped:
            ctx.warn("entries of the base document that could not be read are treated as added on both sides")
        recorded = _moved_to(lineage, ctx, base_result, target, "base document")
        snapshot = lineage.BaseSnapshot(
            lineage.revision_of(recorded, target), tuple(recorded), "", "export", base_result.image_base
        )
        # The plugin's own base selection, with the supplied base as the only recorded list.
        choice = lineage.choose_base(
            [snapshot],
            incoming,
            revision=remote.revision,
            base_revision=remote.base_revision,
            image_base=target,
            columns=remote.columns,
            file_has_base=remote.image_base is not None,
        )
        # Signed hex text: a shift between image bases can exceed the integers JSON represents exactly.
        match, shift, used = choice.reason.value, _signed_hex(choice.shift), choice.snapshot is not None
        if choice.snapshot is None:
            ctx.warn(
                "the base document is not an ancestor of the remote document (no shared id, no matching revision); "
                "it was not used, so items missing on one side are kept instead of deleted"
            )
        elif choice.shift:
            ctx.warn(f"the remote document carries no image base; its addresses were moved by {choice.shift:+#x}")
            incoming = lineage.relocate(incoming, choice.shift)
        base_items = choice.items
    else:
        ctx.warn(
            "no base document was supplied: without the common ancestor, items deleted on one side are kept and "
            "items changed on both sides are add/add conflicts"
        )
    ctx.check()
    # A file without some CSV columns means "these fields did not change", not "cleared".
    final_remote = lineage.complete_partial(incoming, remote.columns, base_items, local.items)
    missing = [name for name in FIELD_NAMES if remote.columns is not None and name not in remote.columns]
    if missing:
        ctx.warn(f"the remote document has no {', '.join(missing)} column(s); those fields keep their base or local values")
    references = {item.id: item for item in local.items}
    references.update((item.id, item) for item in base_items)
    moved = sorted(
        item.id
        for item in final_remote
        if item.id in references
        and item.addr != references[item.id].addr
        and item.func_addr == references[item.id].func_addr
    )
    if moved:
        ctx.warn(
            f"{len(moved)} item(s) moved to another address with an unchanged func_addr (for example {moved[0]}); the "
            "plugin would set func_addr to the Binary Ninja function containing the new address, which this tool "
            "cannot do without Binary Ninja data"
        )
    if remote.image_base is None and base_items:
        common = lineage.common_shift(base_items, final_remote)
        if common is not None:
            ctx.warn(
                f"every located item of the remote document is {common:+#x} away from its address in the base; it may "
                "come from a copy loaded at another image base (CSV carries no image base; use JSON between such copies)"
            )
    resolutions = args["resolutions"]
    try:
        result = merge.three_way_merge(base_items, local.items, final_remote, prefer=args["prefer"],
                                       resolutions=resolutions)
    except errors.WorkListError as exc:
        raise InputError(f"the lists cannot be merged: {exc}") from None
    ctx.check()
    conflicts = {conflict.item_id: conflict for conflict in result.conflicts}
    unused = sorted(item_id for item_id in resolutions if item_id not in conflicts)
    if unused:
        ctx.warn(f"resolutions name {len(unused)} id(s) without a conflict, which were ignored: {', '.join(unused[:10])}")
    if result.conflicts:
        ctx.warn(
            f"{len(result.conflicts)} conflict(s) were resolved automatically (prefer={args['prefer']}); review the "
            "entries with a conflict and merge again with 'resolutions' to choose other sides"
        )
    local_map = {item.id: item for item in local.items}
    merged_map = {item.id: item for item in result.merged}
    added, changed, removed = set(result.added), set(result.changed), set(result.removed)
    remote_ids = [item.id for item in final_remote if item.id not in local_map]
    touched = [
        item_id
        for item_id in [*local_map, *remote_ids]
        if item_id in added or item_id in changed or item_id in removed or item_id in conflicts
    ]
    def render(item_id: str, first: bool) -> Tuple[Dict[str, Any], None]:
        before, after = local_map.get(item_id), merged_map.get(item_id)
        change = (
            "added" if item_id in added else
            "changed" if item_id in changed else
            "removed" if item_id in removed else
            "unchanged"
        )
        fields = list(models.changed_fields(before, after)) if before is not None and after is not None else []
        conflict = conflicts.get(item_id)
        return {
            "id": item_id,
            "change": change,
            "fields": fields,
            "before": _item_or_none(before),
            "after": _item_or_none(after),
            "conflict": None if conflict is None else _conflict(conflict),
        }, None

    page = _fit_page(ctx, touched, args, render, "entries")
    merged_revision = lineage.revision_of(result.merged, target)
    remote_revision = lineage.revision_of(final_remote, target)
    document: Optional[str] = None
    if args["include_document"]:
        # What the plugin would export after this merge: the merged list, naming the merged remote list as its base.
        text = exporters.to_json(result.merged, image_base=target, revision=merged_revision, base_revision=remote_revision)
        # The response limit counts encoded JSON bytes, not characters: measure the document as it is sent.
        size, budget = _json_size(text), _budget(ctx, DOCUMENT_SHARE)
        if len(text) > MAX_MERGED_DOCUMENT_CHARS:
            ctx.mark_truncated(
                f"the merged document is {len(text)} characters long, more than the {MAX_MERGED_DOCUMENT_CHARS} "
                "returned inline; merged_document is null (page through the entries instead)"
            )
        elif size > budget:
            ctx.mark_truncated(
                f"the merged document takes up to {size} bytes of JSON, more than the {budget} bytes of the response "
                "size limit it may use; merged_document is null (page through the entries instead)"
            )
        else:
            document = text
    return {
        "summary": {
            "local_items": len(local.items),
            "remote_items": len(final_remote),
            "base_items": len(base_items) if supplied else None,
            "merged_items": len(result.merged),
            "added": len(added),
            "changed": len(changed),
            "removed": len(removed),
            "conflicts": len(result.conflicts),
            "clean": result.clean,
        },
        "base": {"supplied": supplied, "used": used, "match": match, "shift": shift},
        "image_base": _address(target),
        "merged_revision": merged_revision,
        "remote_revision": remote_revision,
        "entries": page,
        "merged_document": document,
    }


# ---------------------------------------------------------------------------
# work-list.list_tags
# ---------------------------------------------------------------------------


def _list_tags(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    tags = _core(ctx, "tags")
    _, result = _load(ctx, args["document"], args["format"], "document", formula_guard=args["formula_guard"])
    plan = tags.plan_tags(result.items)  # address -> tag texts, ascending addresses, most important first
    entries = [{"address": hex_address(addr), "texts": list(texts)} for addr, texts in plan.items()]
    unlocated = sum(1 for item in result.items if item.is_open and item.addr is None)
    if not entries:
        ctx.warn("no open item of the document has an address, so the plugin would place no tag")
    budget = _budget(ctx, PAGE_SHARE)

    def render(entry: Dict[str, Any], first: bool) -> Tuple[Dict[str, Any], Optional[str]]:
        # Paging is over addresses, so an address holding more texts than the response can carry is cut here
        # (only as the first entry of a page: a later one is left whole for the next page).
        if not first or _json_size(entry) <= budget:
            return entry, None
        texts = entry["texts"]
        kept: List[str] = []
        used = _json_size({"address": entry["address"], "texts": []})
        for text in texts:
            size = _json_size(text)
            if kept and used + size > budget:
                break
            kept.append(text)
            used += size
        return {"address": entry["address"], "texts": kept}, (
            f"only the first {len(kept)} of the {len(texts)} tag texts at {entry['address']} fit the response size "
            "limit; the rest are left out (pass a document holding fewer open items at that address to see them)"
        )

    return {
        "tag_type": TAG_TYPE_NAME,
        "tagged_items": sum(len(entry["texts"]) for entry in entries),
        "open_without_address": unlocated,
        "addresses": _fit_page(ctx, entries, args, render, "addresses"),
    }


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

_ITEMS_HELP = (
    " Items carry id, title, addr and func_addr (hex or null), status (todo, in_progress, done, wontfix), "
    "priority (low..critical), owner, labels, notes and created/updated UTC timestamps."
)

TOOLS = [
    define_tool(
        name="work-list.parse_list",
        title="Parse a work list document",
        description=(
            "Read a Work List document (the plugin's JSON export of any schema, or CSV) with the plugin's own "
            "validating reader. Returns the format and schema, the header (image base, revision, base revision), "
            "whether the recomputed content revision still matches the exported one, item counts by status and "
            "priority, and a page of the items." + _ITEMS_HELP
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "document": _document_schema("The document to read."),
                "format": dict(FORMAT_SCHEMA),
                "strict": dict(STRICT_SCHEMA),
                "formula_guard": dict(FORMULA_GUARD_SCHEMA),
                "offset": _offset("Index of the first item to return."),
                "limit": limit_schema(50, 500, "Most items to return (default 50, at most 500)."),
            },
            ["document"],
        ),
        impl=_parse_list,
        data_schema=PARSE_DATA_SCHEMA,
    ),
    define_tool(
        name="work-list.find_items",
        title="Find work items matching a search",
        description=(
            "Search the items of a Work List document with the plugin's search syntax and sort them. The query "
            "takes free words (all must occur in the id, title, owner, notes, labels, status, priority or hex "
            "addresses) and field criteria: status:open|closed|todo|in_progress|done|wontfix (comma-separated), "
            "priority:high+ or priority:low,medium, owner:alice or owner:- (unassigned), label:crypto "
            "(repeatable), with double-quoted values allowed. Returns the parsed criteria and a page of the "
            "matching items." + _ITEMS_HELP
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "document": _document_schema("The document to search."),
                "query": {
                    "type": "string",
                    "maxLength": MAX_QUERY_CHARS,
                    "default": "",
                    "description": "The search, for example 'status:open priority:high+ decrypt'. Empty: every item.",
                },
                "sort": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": len(SORT_KEYS),
                    "default": list(DEFAULT_SORT),
                    "items": {"type": "string", "pattern": "^-?(" + "|".join(SORT_KEYS) + ")$"},
                    "description": "Sort keys, most significant first; '-' sorts a key descending. Items without a "
                    "value for a key come last. Default: status, -priority, addr (the plugin's report order).",
                },
                "format": dict(FORMAT_SCHEMA),
                "formula_guard": dict(FORMULA_GUARD_SCHEMA),
                "offset": _offset("Index of the first match to return."),
                "limit": limit_schema(50, 500, "Most matches to return (default 50, at most 500)."),
            },
            ["document"],
        ),
        impl=_find_items,
        data_schema=FIND_DATA_SCHEMA,
    ),
    define_tool(
        name="work-list.merge_lists",
        title="Merge two work lists three-way",
        description=(
            "Merge the changes of a remote work list into a local one, given their common ancestor (base), with "
            "the plugin's three-way merge: items match by id, fields changed on one side take that change, a "
            "field changed differently on both sides is a conflict resolved by 'prefer' or 'resolutions', labels "
            "merge as sets. As the plugin does, it checks that the base is an ancestor of the remote list, moves "
            "addresses between image bases and treats missing CSV columns as unchanged. Returns counts, one entry "
            "per added, changed, removed or conflicting item (local version, merged version, conflict details), "
            "the merged revision and the merged JSON document the plugin would export. Read-only: nothing is saved."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "local_document": _document_schema("The local list (yours; it wins conflicts by default)."),
                "remote_document": _document_schema("The remote list whose changes are merged in (theirs)."),
                "base_document": _document_schema(
                    "Optional common ancestor of both lists, for example the export both copies started from. "
                    "Without it nothing counts as deleted and differing items are add/add conflicts."
                ),
                "prefer": {
                    "type": "string",
                    "enum": ["local", "remote"],
                    "default": "local",
                    "description": "The side that wins conflicts not named in 'resolutions' (default local).",
                },
                "resolutions": {
                    "type": "object",
                    "maxProperties": MAX_RESOLUTIONS,
                    "propertyNames": {"pattern": ID_PATTERN},
                    "additionalProperties": {
                        "anyOf": [
                            _SIDE,
                            {
                                "type": "object",
                                "maxProperties": len(MERGE_FIELDS),
                                "propertyNames": {"enum": list(MERGE_FIELDS)},
                                "additionalProperties": _SIDE,
                                "description": "The winning side per conflicting field (addr and func_addr go together).",
                            },
                        ]
                    },
                    "default": {},
                    "description": "Per item id: 'local' or 'remote' for all its conflicts, or an object choosing a "
                    "side per field (title, addr, func_addr, status, priority, owner, notes, labels).",
                },
                "include_document": {
                    "type": "boolean",
                    "default": True,
                    "description": f"Return the merged JSON document (null when longer than "
                    f"{MAX_MERGED_DOCUMENT_CHARS} characters or too large for the response). Default true.",
                },
                "formula_guard": dict(FORMULA_GUARD_SCHEMA),
                "offset": _offset("Index of the first entry to return."),
                "limit": limit_schema(50, 500, "Most entries to return (default 50, at most 500)."),
            },
            ["local_document", "remote_document"],
        ),
        impl=_merge_lists,
        data_schema=MERGE_DATA_SCHEMA,
    ),
    define_tool(
        name="work-list.list_tags",
        title="List the tags a work list places",
        description=(
            "List the tags the Work List plugin would place in Binary Ninja for a document: one entry per address "
            "of an open (todo or in-progress) item, with the tag texts ('To do, High: <title> [<short id>]') in "
            "the plugin's order (most important, then oldest, first). Done and won't-fix items and items without "
            "an address get no tag. Returns the tag type name, counts and a page of the addresses."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "document": _document_schema("The document to plan tags for."),
                "format": dict(FORMAT_SCHEMA),
                "formula_guard": dict(FORMULA_GUARD_SCHEMA),
                "offset": _offset("Index of the first address to return."),
                "limit": limit_schema(100, 1000, "Most addresses to return (default 100, at most 1000)."),
            },
            ["document"],
        ),
        impl=_list_tags,
        data_schema=TAGS_DATA_SCHEMA,
    ),
]
