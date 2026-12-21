"""Adapter for the ordinal-resolver plugin (Ordinal Resolver): names PE imports made by ordinal.

Binary Ninja calls an import it cannot name ``Ordinal_<dll>_<n>``; the plugin core maps
``(module, ordinal)`` to the exported name with ordinal maps (a DLL's export table, COFF import
libraries, module-definition files, map documents) and plans the renames.  The plugin bundles no maps:
every name comes from a source the caller supplies.  The tools:

* ``ordinal-resolver.resolve_imports`` (raw_bytes): read a PE file's import tables
  (``pe_imports.parse_import_table``), give every import by ordinal the placeholder name Binary Ninja's
  loader gives it (``symbol_parser.format_ordinal_symbol``) and resolve it with ``planner.build_plan``.
* ``ordinal-resolver.resolve_symbols`` (bn_analysis): the same planning over import symbols the caller
  read from Binary Ninja (names, possibly already renamed), including the check of existing names
  against the map file (``Mismatch``).
* ``ordinal-resolver.list_exports`` (raw_bytes): a DLL's export directory and the ordinal map derived
  from it (``pe_exports.parse_export_directory``, ``ordinal_map.table_from_export_directory``),
  optionally completed by its program database (``pdb.read_pdb``, ``pdb.table_with_pdb``).
* ``ordinal-resolver.parse_map`` (raw_bytes): the ordinal tables of a map document, import library or
  module-definition file.
* ``ordinal-resolver.resolve_ordinals`` (raw_bytes): look ordinals of one module up in a map document,
  import library or module-definition file, with the architecture precedence the resolvers apply
  (``MapDocument.ordinal_map``).

The map sources are combined as the plugin's ``bn_adapter.load_maps`` combines a chosen DLL and its map
files: the DLL first, then the map file; earlier sources win, disagreements are reported as conflicts,
and ordinal-only exports forwarded by ordinal are named through the target module's map.  As in the
plugin, names Binary Ninja assigned to imports by ordinal are checked against the map file only.
Every core function used here takes bytes; none takes a path.
"""

from __future__ import annotations

import re
import types
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from ..errors import AnalysisError, InputError, LimitExceededError, UnsupportedBinaryError
from .base import (
    BN_ANALYSIS,
    MAX_ADDRESS,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    address_schema,
    check_json_density,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "ordinal-resolver"
PACKAGE = "ordinal_resolver"

MAX_ORDINAL = 0xFFFF  # ordinal_map.MAX_ORDINAL
MAX_CANDIDATES = 64  # ordinal_map.MAX_CANDIDATES: most names listed for one folded ordinal
MAX_TABLES = 1024  # ordinal_map.MAX_TABLES: most tables of one map document
MAX_SYMBOL_NAME = 4096  # names.MAX_SYMBOL_NAME_LENGTH
MAX_MODULE_NAME = 1024  # pe_exports.MAX_DLL_NAME_LENGTH
MAX_FORWARDER_DEPTH = 8  # bn_adapter.MAX_FORWARDER_DEPTH: rounds of '#n' forwarder resolution
MAX_CONFLICTS = 200  # report.MAX_CONFLICT_ROWS: conflicts listed (the rest are counted)
MAX_MODULE_ROWS = 1024  # per-module summary rows of resolve_imports / resolve_symbols
MAX_SYMBOLS = 20_000  # import symbols per resolve_symbols call: far more than a model relays
MAX_LOOKUPS = 4096  # ordinals per resolve_ordinals call
MAX_LISTED_MODULES = 16  # module names quoted in one warning or error message
ARCH_VALUES = ("any", "x86", "x64", "arm64", "arm")  # names.ARCH_KEYS
FOLDED_VALUES = ("report", "first")  # planner.FOLDED_MODES

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
STR_OR_NULL = {"type": ["string", "null"]}
INT = {"type": "integer", "minimum": 0}
INT_OR_NULL = {"type": ["integer", "null"]}
CANDIDATES = {"type": ["array", "null"], "maxItems": MAX_CANDIDATES, "items": {"type": "string"}}
PAGE_KEYS = ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]


def _page_schema(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": PAGE_KEYS,
        "properties": {
            "items": {"type": "array", "items": item},
            "total": {"type": "integer", "minimum": 0},
            "next_offset": INT_OR_NULL,
        },
    }


def _core(ctx: CallContext, *modules: str) -> types.SimpleNamespace:
    """The named ``ordinal_resolver.core`` modules, imported lazily at call time (``errors`` always)."""
    loaded = {name: ctx.import_core(PLUGIN_ID, PACKAGE, name) for name in ("errors",) + modules}
    return types.SimpleNamespace(**loaded)


def _reason_code(reason: str) -> str:
    """A planner reason ("no map for the module") as a snake_case enumeration value."""
    return re.sub(r"[^a-z0-9]+", "_", str(reason).lower()).strip("_") or "unknown"


def _text_or_none(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def _window_page(ctx: CallContext, items: List[Any], total: int, offset: int, limit: int) -> Dict[str, Any]:
    """The :meth:`CallContext.page` object of ``items``, already the window ``[offset, offset + limit)`` of
    ``total`` items (for lists too long to materialise); an incomplete page marks the data truncated."""
    end = offset + len(items)
    result = {"items": items, "total": total, "offset": offset, "limit": limit, "returned": len(items),
              "truncated": offset > 0 or end < total, "next_offset": end if end < total else None}
    if result["truncated"]:
        ctx.mark_truncated()
    return result


def _warn_if_cut(ctx: CallContext, core: types.SimpleNamespace, binary: Any) -> None:
    """Warn when sections declare raw data past the end of the file (the core reads the missing bytes as zeros)."""
    try:
        headers = core.pe_exports.parse_pe_headers(binary.data)
    except core.errors.ParseError:
        return  # the caller's own parse reports a damaged header
    for section in headers.sections:
        if section.raw_size and section.raw_pointer + section.raw_size > binary.size:
            ctx.warn(f"{binary.name} is truncated: section {section.name or '?'} declares raw data up to file offset "
                     f"{section.raw_pointer + section.raw_size:#x} but the file has {binary.size} bytes; the missing "
                     "bytes read as zeros, so tables in them look empty")
            return


# ---------------------------------------------------------------------------------------------- map sources


def _map_document(core: types.SimpleNamespace, binary: Any, fallback_module: str = "") -> Tuple[str, Any]:
    """``(kind, MapDocument)`` of a map document, import library or module-definition file (from bytes).

    What ``map_sources.map_source_from_bytes`` does, with the kind of source reported: the same core
    functions, the same recognition order (content first, extension second) and the size limits the
    plugin applies when it reads the file (``map_sources.MAX_LIBRARY_BYTES``, ``ordinal_map.MAX_FILE_BYTES``).
    """
    data, name = binary.data, binary.name
    import_lib, ordinal_map = core.import_lib, core.ordinal_map
    try:
        if import_lib.is_import_library(data):
            limit = core.map_sources.MAX_LIBRARY_BYTES
            if len(data) > limit:
                raise LimitExceededError(f"{name} is larger than the {limit}-byte limit for import libraries")
            tables = import_lib.tables_from_import_library(data, f"import library {name}")
            return "import_library", ordinal_map.MapDocument.create(tables, f"import-by-ordinal entries of {name}")
        if data[:2] == b"MZ":
            raise UnsupportedBinaryError(
                f"{name} is a PE image, not an ordinal map: read its exports with ordinal-resolver.list_exports "
                "or pass it as dll_path"
            )
        limit = ordinal_map.MAX_FILE_BYTES
        if len(data) > limit:
            raise LimitExceededError(f"{name} is larger than the {limit}-byte limit for map files")
        if name.lower().endswith(".def"):
            stem = name[: -len(".def")]
            table = import_lib.def_table(data, fallback_module or stem, f"module-definition file {name}")
            return "module_definition", ordinal_map.MapDocument.create([table], f"@ordinal exports of {name}")
        head = data.lstrip(b"\xef\xbb\xbf \t\r\n")[:1]
        if data[:2] != b"\x1f\x8b" and head != b"{":
            raise UnsupportedBinaryError(
                f"{name} is neither an ordinal map document (JSON, optionally gzip-compressed), a COFF import "
                "library (.lib) nor a module-definition file (.def)"
            )
        return "map", ordinal_map.decode_document(_map_text(ordinal_map, data, name))
    except core.errors.ParseError as exc:
        raise AnalysisError(f"{name} cannot be read as an ordinal map source: {exc}") from None


def _map_text(ordinal_map: Any, data: bytes, name: str) -> bytes:
    """The JSON text of a map document, decompressed as ``ordinal_map.decode_document`` does, and checked before
    the core parses it: a valid document has at most MAX_TOTAL_ENTRIES candidate lists and three objects per
    table, while a few kilobytes of gzip can hold 64 MiB of empty brackets, which would parse into gigabytes.
    """
    if data[:2] != b"\x1f\x8b":
        text = data
    else:
        text = ordinal_map.gunzip_limited(data, ordinal_map.MAX_JSON_BYTES)
        if text[:2] == b"\x1f\x8b":  # decode_document decompresses once: compressed text is not UTF-8 there
            raise ordinal_map.ParseError("map is not valid UTF-8")
    limit = ordinal_map.MAX_TOTAL_ENTRIES + 4 * ordinal_map.MAX_TABLES + 4096
    check_json_density(text, name, limit)
    return text


class _Sources:
    """The combined maps of one call, with what each source contributed (``bn_adapter.MapSources``)."""

    def __init__(self, core: types.SimpleNamespace) -> None:
        self.core = core
        self.maps = core.ordinal_map.OrdinalMap()
        self.verify: Any = None
        self.conflicts: List[Any] = []
        self.rows: List[Dict[str, Any]] = []
        self.forwarded = 0


def _dll_part(ctx: CallContext, core: types.SimpleNamespace, args: Dict[str, Any], arch: str, wanted: Set[str],
              pending: List[Tuple[str, int, Any, str]]) -> Tuple[Optional[Any], Dict[str, Any]]:
    """The map of the DLL named by ``dll_path`` (``bn_adapter._chosen_source`` for a PE image)."""
    dll = ctx.load(args["dll_path"])
    if dll.format != "pe":
        raise UnsupportedBinaryError(f"dll_path {dll.name} is not a PE image (detected format: {dll.format})")
    names, ordinal_map = core.names, core.ordinal_map
    try:
        directory = core.pe_exports.parse_export_directory(dll.data)
    except core.errors.ParseError as exc:
        raise AnalysisError(f"the export directory of {dll.name} cannot be parsed: {exc}") from None
    for message in directory.warnings:
        ctx.warn(f"{dll.name}: {message}")
    _warn_if_cut(ctx, core, dll)
    modules: List[str] = []
    for candidate in (dll.name, directory.dll_name or "", args.get("dll_module") or ""):
        normalized = names.normalize_module_name(candidate)
        if normalized and normalized not in modules:
            modules.append(normalized)
    if not modules:
        raise InputError(f"dll_path {dll.name!r} has no usable module name; pass dll_module")
    row = {"kind": "dll", "name": dll.name, "modules": modules[:MAX_CANDIDATES], "arch": directory.arch or None,
           "relevant_entries": 0, "new_entries": 0, "skipped": None}
    if not directory.present:
        ctx.warn(f"{dll.name} has no export directory, so it names no ordinal")
    dll_arch = directory.arch
    if dll_arch and arch and dll_arch != arch:
        if not args["allow_arch_mismatch"]:
            row["skipped"] = f"{dll.name} is {dll_arch} but the binary is {arch}"
            ctx.warn(f"{row['skipped']}; its names were not used (set allow_arch_mismatch to use them anyway)")
            return None, row
        ctx.warn(f"{dll.name} is {dll_arch} but the binary is {arch}; used anyway as requested, so names from "
                 "its exports may be wrong")
    table = ordinal_map.table_from_export_directory(directory, modules[0])
    # A damaged export directory (an ordinal base near 2**32) numbers exports past 0xFFFF; no import can name
    # such an ordinal and OrdinalMap.add rejects it, so those forwarders are dropped like the named ones are.
    forwarders = {ordinal: target for ordinal, target in ordinal_map.ordinal_forwarders(directory).items()
                  if 0 <= ordinal <= MAX_ORDINAL}
    part = ordinal_map.OrdinalMap()
    for module in modules:
        for ordinal, name in table.ordinals:
            part.add(module, ordinal, name, origin=dll.name)
        if module in wanted:
            pending.extend((module, ordinal, target, dll.name) for ordinal, target in forwarders.items())
    if not set(modules) & wanted:
        ctx.warn(f"{dll.name} provides {'/'.join(modules)}, which is not imported by ordinal here; none of its "
                 "names apply")
    return part, row


def _map_part(ctx: CallContext, core: types.SimpleNamespace, args: Dict[str, Any], arch: str,
              wanted: Set[str]) -> Tuple[Any, Dict[str, Any]]:
    """The map of the file named by ``map_path`` (``bn_adapter._chosen_source`` for a map source)."""
    source = ctx.load(args["map_path"])
    if source.data[:2] == b"MZ":
        raise InputError(f"map_path {source.name} is a PE image; pass a DLL as dll_path instead")
    kind, document = _map_document(core, source, args.get("dll_module") or "")
    part = document.ordinal_map(arch, None, origin=source.name)
    modules = document.modules()
    alias = core.names.normalize_module_name(args.get("dll_module") or "")
    if alias and len(modules) == 1 and alias not in modules:
        for ordinal, name in part.ordinals(modules[0]).items():
            part.add(alias, ordinal, name, origin=source.name)
        modules.append(alias)
    if not set(modules) & wanted:
        ctx.warn(f"{source.name} names {'/'.join(modules[:16]) or 'no module'}, which is not imported by ordinal "
                 "here; none of its names apply")
    elif not len(part.subset(wanted)) and not part.subset(wanted).candidate_count():
        arches = sorted({t.arch for t in document.tables if t.module in wanted})
        ctx.warn(f"{source.name} has tables for {'/'.join(arches)} only; none applies to "
                 f"{arch or 'an unknown architecture'}")
    if len(modules) > MAX_CANDIDATES:
        ctx.mark_truncated(f"{source.name} covers {len(modules)} modules; only the first {MAX_CANDIDATES} are "
                           "listed in its source row")
    row = {"kind": kind, "name": source.name, "modules": modules[:MAX_CANDIDATES], "arch": None,
           "relevant_entries": 0, "new_entries": 0, "skipped": None}
    return part, row


def _gather_maps(ctx: CallContext, core: types.SimpleNamespace, args: Dict[str, Any], arch: str, wanted: Set[str],
                 verify_modules: Sequence[str] = ()) -> _Sources:
    """Combine the chosen DLL and the map file for ``wanted`` (``bn_adapter.load_maps``; no maps are bundled)."""
    names = core.names
    sources = _Sources(core)
    parts: List[Tuple[Any, Dict[str, Any]]] = []
    pending: List[Tuple[str, int, Any, str]] = []
    if args.get("dll_module"):
        alias = names.normalize_module_name(args["dll_module"])
        if not alias:
            raise InputError(f"dll_module {args['dll_module']!r} is not a usable module name")
        wanted.add(alias)
    if not args.get("dll_path") and not args.get("map_path") and wanted:
        ctx.warn("no ordinal map source was given and the plugin bundles none, so no ordinal can be named: pass "
                 "dll_path (the DLL itself) or map_path (a map document, import library or .def file)")
    if args.get("dll_path"):
        part, row = _dll_part(ctx, core, args, arch, wanted, pending)
        sources.rows.append(row)
        if part is not None:
            parts.append((part, row))
        ctx.check()
    map_part = None
    if args.get("map_path"):
        map_part, row = _map_part(ctx, core, args, arch, wanted)
        parts.append((map_part, row))
        sources.rows.append(row)
        ctx.check()
    wanted |= {names.normalize_module_name(target.module) for _m, _o, target, _org in pending} - {""}
    if map_part is not None:
        # As in the plugin, the map file (not a DLL) is the reference for names Binary Ninja assigned itself.
        sources.verify = map_part.subset(wanted | {names.normalize_module_name(m) for m in verify_modules} - {""})
    for part, row in parts:
        relevant = part.subset(wanted)
        row["new_entries"] = sources.maps.update_from(relevant, conflicts=sources.conflicts)
        row["relevant_entries"] = len(relevant)
    sources.forwarded = _resolve_forwarders(core, sources.maps, pending)
    if sources.forwarded:
        ctx.warn(f"{sources.forwarded} ordinal-only export(s) forwarded by ordinal were named through the target "
                 "module's map")
    return sources


def _resolve_forwarders(core: types.SimpleNamespace, maps: Any, pending: List[Tuple[str, int, Any, str]]) -> int:
    """Name ``module!#n`` forwarded to ``target!#m`` after the target's name (``bn_adapter._resolve_forwarders``)."""
    resolved = 0
    for _round in range(MAX_FORWARDER_DEPTH):
        progress = False
        for module, ordinal, target, origin in pending:
            if maps.lookup(module, ordinal) is not None:
                continue
            target_module = core.names.normalize_module_name(target.module)
            name = maps.lookup(target_module, target.ordinal)
            if name is None:
                continue
            via = maps.origin(target_module, target.ordinal) or "?"
            maps.add(module, ordinal, name, origin=f"{origin}: forwarded to {target_module}!#{target.ordinal} ({via})")
            resolved += 1
            progress = True
        if not progress:
            break
    return resolved


def _conflict_rows(ctx: CallContext, sources: _Sources) -> List[Dict[str, Any]]:
    conflicts = sorted(sources.conflicts, key=lambda c: (c.module, c.ordinal, c.other_origin, c.other))
    if len(conflicts) > MAX_CONFLICTS:
        ctx.mark_truncated(f"{len(conflicts)} source conflicts; only the first {MAX_CONFLICTS} are listed")
    return [
        {"module": c.module, "ordinal": c.ordinal, "kept": c.kept, "kept_origin": c.kept_origin or None,
         "other": c.other, "other_origin": c.other_origin or None}
        for c in conflicts[:MAX_CONFLICTS]
    ]


def _module_rows(ctx: CallContext, sources: _Sources, rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    stats: Dict[str, Dict[str, int]] = {}
    for row in rows:
        module = row["module"] or ""
        entry = stats.setdefault(module, {"imports": 0, "resolved": 0, "unresolved": 0, "mismatches": 0})
        entry["imports"] += 1
        entry[{"resolved": "resolved", "unresolved": "unresolved", "mismatch": "mismatches"}[row["status"]]] += 1
    result = [
        {"module": module or None, "imports": entry["imports"], "resolved": entry["resolved"],
         "unresolved": entry["unresolved"], "mismatches": entry["mismatches"],
         "map_entries": sources.maps.module_size(module) if module else 0}
        for module, entry in sorted(stats.items())
    ]
    if len(result) > MAX_MODULE_ROWS:
        ctx.mark_truncated(f"{len(result)} modules; only the first {MAX_MODULE_ROWS} are summarised")
    return result[:MAX_MODULE_ROWS]


def _plan_rows(plan: Any, fixable: Sequence[str], note_mismatch: str) -> Dict[Tuple[str, int, str], Dict[str, Any]]:
    """Plan outcomes keyed like the planner keys its input symbols: ``(name, address, kind)``."""
    rows: Dict[Tuple[str, int, str], Dict[str, Any]] = {}
    renamed_mismatches = set()
    for action in plan.actions:
        key = (action.old_name, action.address, action.kind)
        if action.note == note_mismatch:
            renamed_mismatches.add(key)
        rows[key] = {"status": "resolved", "module": action.module, "ordinal": action.ordinal,
                     "new_name": action.new_name, "target": action.target or None, "origin": action.origin or None,
                     "note": action.note or None, "reason": None, "fixable": None, "detail": None, "expected": None}
    for item in plan.unresolved:
        rows[(item.name, item.address, item.kind)] = {
            "status": "unresolved", "module": item.module or None, "ordinal": item.ordinal, "new_name": None,
            "target": None, "origin": None, "note": None, "reason": _reason_code(item.reason),
            "fixable": item.reason in fixable, "detail": item.explanation, "expected": None}
    for item in plan.mismatches:
        key = (item.name, item.address, item.kind)
        if key in renamed_mismatches:
            rows[key]["expected"] = item.expected
            continue
        rows[key] = {"status": "mismatch", "module": item.module, "ordinal": item.ordinal, "new_name": None,
                     "target": None, "origin": item.origin or None, "note": None, "reason": "name_disagrees_with_map",
                     "fixable": None,
                     "detail": f"{item.origin or 'the map file'} names {item.module}!#{item.ordinal} {item.expected}",
                     "expected": item.expected}
    return rows


def _summary(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    reasons: Dict[str, int] = {}
    for row in rows:
        if row["status"] == "unresolved":
            reasons[row["reason"]] = reasons.get(row["reason"], 0) + 1
    return {
        "resolved": sum(1 for row in rows if row["status"] == "resolved"),
        "unresolved": sum(1 for row in rows if row["status"] == "unresolved"),
        "mismatches": sum(1 for row in rows if row["status"] == "mismatch"),
        "unresolved_by_reason": dict(sorted(reasons.items())),
    }


# ---------------------------------------------------------------------------------------------- shared schemas

SOURCE_ARGUMENTS: Dict[str, Dict[str, Any]] = {
    "dll_path": dict(
        PATH_SCHEMA,
        description="Optional DLL (PE image) whose export table names ordinals; it answers to its file name, the "
        "name in its export directory and dll_module. It wins over map_path. No maps are bundled with the plugin: "
        "without dll_path or map_path nothing is named. Read, never executed; must lie inside "
        "BN_ORCH_ALLOWED_ROOTS.",
    ),
    "dll_module": {
        "type": "string",
        "minLength": 1,
        "maxLength": 255,
        "description": "Optional module name the DLL or a single-module map file also answers to (an alias such as "
        "wsock32 when the binary imports a renamed copy).",
    },
    "map_path": dict(
        PATH_SCHEMA,
        description="Optional ordinal map source: an ordinal-resolver map document (.json or .json.gz), a COFF "
        "import library (.lib) or a module-definition file (.def). Names from dll_path win over it. Read, never "
        "executed; must lie inside BN_ORCH_ALLOWED_ROOTS.",
    ),
    "allow_arch_mismatch": {"type": "boolean", "default": False,
                            "description": "Use dll_path even when its architecture differs from the binary's "
                            "(default false: such a DLL is skipped with a warning)."},
    "folded": {"enum": list(FOLDED_VALUES), "default": "report",
               "description": "Ordinals whose code several names share (identical-code folding): 'report' leaves "
               "them unresolved and lists the candidates, 'first' takes the first candidate (default 'report')."},
}

SOURCE_ROW = {
    "type": "object",
    "required": ["kind", "name", "modules", "arch", "relevant_entries", "new_entries", "skipped"],
    "properties": {
        "kind": {"enum": ["dll", "map", "import_library", "module_definition"],
                 "description": "Kind of source this row describes."},
        "name": {"type": "string", "description": "File name of the source."},
        "modules": {"type": "array", "maxItems": MAX_CANDIDATES, "items": {"type": "string"},
                    "description": "Module names the source answers to (first MAX_CANDIDATES)."},
        "arch": dict(STR_OR_NULL, description="Architecture of the source when it declares one (a DLL); null "
                     "otherwise."),
        "relevant_entries": dict(INT, description="Entries of the source that name a module imported by ordinal "
                                 "here."),
        "new_entries": dict(INT, description="Relevant entries this source added that no earlier source had."),
        "skipped": dict(STR_OR_NULL, description="Why the source was not used (for example an architecture "
                        "mismatch); null when it was used."),
    },
}
CONFLICT_ROW = {
    "type": "object",
    "required": ["module", "ordinal", "kept", "kept_origin", "other", "other_origin"],
    "properties": {
        "module": {"type": "string", "description": "Module the disagreeing ordinal belongs to."},
        "ordinal": {"type": "integer", "minimum": 0, "maximum": MAX_ORDINAL, "description": "The ordinal."},
        "kept": {"type": "string", "description": "Name that was kept (the earlier source wins)."},
        "kept_origin": dict(STR_OR_NULL, description="Source of the kept name; null when unknown."),
        "other": {"type": "string", "description": "The disagreeing name that was not used."},
        "other_origin": dict(STR_OR_NULL, description="Source of the other name; null when unknown."),
    },
}
MODULE_ROW = {
    "type": "object",
    "required": ["module", "imports", "resolved", "unresolved", "mismatches", "map_entries"],
    "properties": {
        "module": dict(STR_OR_NULL, description="Module name; null for imports with no known module."),
        "imports": dict(INT, description="Imports by ordinal (or placeholder symbols) of this module."),
        "resolved": dict(INT, description="Of those, how many were given a name."),
        "unresolved": dict(INT, description="Of those, how many stayed unresolved."),
        "mismatches": dict(INT, description="Of those, how many disagree with the map source."),
        "map_entries": dict(INT, description="Ordinals the combined map knows for this module."),
    },
}
SUMMARY = {
    "type": "object",
    "required": ["resolved", "unresolved", "mismatches", "unresolved_by_reason"],
    "properties": {
        "resolved": dict(INT, description="Result rows that were resolved."),
        "unresolved": dict(INT, description="Result rows that stayed unresolved."),
        "mismatches": dict(INT, description="Result rows whose name disagrees with the map source."),
        "unresolved_by_reason": {"type": "object", "additionalProperties": INT,
                                 "description": "Count of unresolved rows per reason code (the snake_case codes of "
                                 "the result rows' `reason` field)."},
    },
}
OUTCOME_KEYS = ["status", "module", "ordinal", "new_name", "target", "origin", "note", "reason", "fixable", "detail",
                "expected"]
UNCHANGED = {"status": "resolved", "target": None, "origin": None, "note": "already carries the map's name",
             "reason": None, "fixable": None, "detail": None, "expected": None}
#: Reason codes _reason_code() can emit for an unresolved row, plus the fixed mismatch reason. Documented in the
#: `reason` description rather than enumerated: the codes are snake_cased from planner reason text, so the field
#: stays an open string.
_REASON_CODES = ("module_unknown", "no_map_for_the_module", "ordinal_missing_from_the_map", "identical_code_folding",
                 "name_and_recorded_ordinal_disagree", "resulting_name_is_not_a_valid_symbol_name",
                 "name_disagrees_with_map")
OUTCOME_PROPERTIES = {
    "status": {"enum": ["resolved", "unresolved", "mismatch"],
               "description": "resolved (a name was planned), unresolved (no name could be found) or mismatch (the "
               "current name disagrees with the map source)."},
    "module": dict(STR_OR_NULL, description="Normalized module the ordinal belongs to; null when unknown."),
    "ordinal": {"type": "integer", "minimum": 0, "maximum": MAX_ORDINAL,
                "description": "Ordinal of the import (0 when not recorded)."},
    "new_name": dict(STR_OR_NULL, description="Name planned for the symbol; null when unresolved or a mismatch."),
    "target": dict(STR_OR_NULL, description="For a forwarded export, module!name or module!#ordinal it forwards to; "
                   "null otherwise."),
    "origin": dict(STR_OR_NULL, description="Source that supplied the name (a file name, with a forwarding note when "
                   "resolved through a forwarder); null when none."),
    "note": dict(STR_OR_NULL, description="Short note about the rename, for example that the symbol already carries "
                 "the map's name; null when none."),
    "reason": dict(STR_OR_NULL, description="Why an unresolved row stayed unresolved, as a snake_case code: "
                   "module_unknown, no_map_for_the_module, ordinal_missing_from_the_map, identical_code_folding, "
                   "name_and_recorded_ordinal_disagree or resulting_name_is_not_a_valid_symbol_name; a mismatch row "
                   "uses name_disagrees_with_map; null otherwise. no_map_for_the_module and "
                   "ordinal_missing_from_the_map are the reasons fixable by supplying a map source."),
    "fixable": {"type": ["boolean", "null"],
                "description": "True when the unresolved reason can be fixed by supplying a map source; null when "
                "the row is not unresolved."},
    "detail": dict(STR_OR_NULL, description="One sentence explaining the outcome; null when none."),
    "expected": dict(STR_OR_NULL, description="For a mismatch, the name the map source gives the ordinal; null "
                     "otherwise."),
}


# ---------------------------------------------------------------------------------------------- resolve_imports

IMPORT_ROW = {
    "type": "object",
    "required": ["address", "iat_rva", "placeholder", "delayed"] + OUTCOME_KEYS,
    "properties": dict(OUTCOME_PROPERTIES, address=HEX, iat_rva=HEX, delayed={"type": "boolean"}),
}

RESOLVE_IMPORTS_DATA = {
    "type": "object",
    "required": ["image", "counts", "summary", "imports", "modules", "sources", "conflicts"],
    "properties": {
        "image": {"type": "object", "required": ["machine", "arch", "pe32_plus", "image_base"], "properties": {
            "machine": dict(HEX, description="IMAGE_FILE_HEADER Machine as a 4-digit hex string, for example "
                            "0x8664."),
            "arch": dict(STR_OR_NULL, description="Normalized architecture (x86, x64, arm64, arm); null when the "
                         "machine is not recognised."),
            "pe32_plus": {"type": "boolean", "description": "True for a 64-bit (PE32+) image."},
            "image_base": dict(HEX, description="Preferred load address (ImageBase)."),
        }},
        "counts": {"type": "object", "required": ["thunks", "by_ordinal", "by_name", "delayed"], "properties": {
            "thunks": dict(INT, description="Import-address-table slots across all descriptors."),
            "by_ordinal": dict(INT, description="Slots imported by ordinal (the rows this tool returns)."),
            "by_name": dict(INT, description="Slots imported by name."),
            "delayed": dict(INT, description="Slots that are delay-load imports."),
        }},
        "summary": SUMMARY,
        "imports": _page_schema(IMPORT_ROW),
        "modules": {"type": "array", "maxItems": MAX_MODULE_ROWS, "items": MODULE_ROW},
        "sources": {"type": "array", "maxItems": 2, "items": SOURCE_ROW},
        "conflicts": {"type": "array", "maxItems": MAX_CONFLICTS, "items": CONFLICT_ROW},
    },
}


def _resolve_imports(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    binary.require_format("pe")
    core = _core(ctx, "names", "pe_exports", "pe_imports", "ordinal_map", "import_lib", "map_sources",
                 "symbol_parser", "planner")
    try:
        table = core.pe_imports.parse_import_table(binary.data)
    except core.errors.ParseError as exc:
        raise AnalysisError(f"{binary.name} has a PE signature but its headers cannot be parsed: {exc}") from None
    for message in table.warnings:
        ctx.warn(message)
    _warn_if_cut(ctx, core, binary)
    arch = core.names.normalize_arch(core.pe_exports.machine_arch(table.machine))
    slots = table.by_rva()
    if len(slots) != len(table.thunks):
        ctx.warn(f"{len(table.thunks) - len(slots)} IAT slot(s) are claimed by two import descriptors; the first "
                 "descriptor wins, as in the plugin")
    planner, symbol_parser = core.planner, core.symbol_parser
    symbols = []
    address_of: Dict[int, int] = {}
    for rva, thunk in sorted(slots.items()):
        if thunk.ordinal is None:
            continue
        try:
            name = symbol_parser.format_ordinal_symbol(thunk.module, thunk.ordinal)
        except ValueError:
            name = f"#{thunk.ordinal}"  # a DLL name the loader could not use: the module stays unknown
        address = table.image_base + rva
        if address > MAX_ADDRESS:  # a hostile ImageBase near 2**64: addresses wrap as 64-bit arithmetic does
            ctx.warn(f"ImageBase {table.image_base:#x} plus the IAT RVAs passes 2**64; the addresses wrap around")
            address &= MAX_ADDRESS
        address_of[address] = rva
        symbols.append(planner.ImportSymbol(name, address, thunk.module, thunk.ordinal, "ImportAddressSymbol", True))
    wanted = set(planner.modules_of(symbols))
    ctx.check()
    sources = _gather_maps(ctx, core, args, arch, wanted)
    plan = planner.build_plan(symbols, sources.maps, folded=args["folded"])
    outcomes = _plan_rows(plan, planner.FIXABLE_REASONS, planner.NOTE_MISMATCH)
    rows = []
    for symbol in symbols:
        rva = address_of[symbol.address]
        thunk = slots[rva]
        row = {"address": hex_address(symbol.address), "iat_rva": hex_address(rva), "placeholder": symbol.name,
               "delayed": thunk.delayed}
        # The planner drops a placeholder only when the map's name equals it; keep the row, unchanged.
        row.update(outcomes.get((symbol.name, symbol.address, symbol.kind), dict(
            UNCHANGED, module=core.names.normalize_module_name(thunk.module) or None, ordinal=thunk.ordinal,
            new_name=symbol.name)))
        rows.append(row)
    if not symbols:
        ctx.warn(f"{binary.name} imports nothing by ordinal (all {len(slots)} imported functions are imported by name)")
    by_ordinal = len(symbols)
    return {
        "image": {"machine": f"0x{table.machine:04x}", "arch": arch or None, "pe32_plus": table.thunk_size == 8,
                  "image_base": hex_address(table.image_base)},
        "counts": {"thunks": len(slots), "by_ordinal": by_ordinal, "by_name": len(slots) - by_ordinal,
                   "delayed": sum(1 for thunk in slots.values() if thunk.delayed)},
        "summary": _summary(rows),
        "imports": ctx.page(rows, args["offset"], args["limit"]),
        "modules": _module_rows(ctx, sources, rows),
        "sources": sources.rows,
        "conflicts": _conflict_rows(ctx, sources),
    }


# ---------------------------------------------------------------------------------------------- resolve_symbols

SYMBOL_ROW = {
    "type": "object",
    "required": ["address", "name", "kind"] + OUTCOME_KEYS,
    "properties": dict(OUTCOME_PROPERTIES, address=HEX, name={"type": "string"}, kind=STR_OR_NULL),
}

RESOLVE_SYMBOLS_DATA = {
    "type": "object",
    "required": ["arch", "counts", "summary", "results", "modules", "sources", "conflicts"],
    "properties": {
        "arch": dict(STR_OR_NULL, description="Normalized architecture of the view; null when unknown or not one "
                     "the maps distinguish."),
        "counts": {"type": "object", "required": ["symbols", "placeholders", "ignored", "by_ordinal"], "properties": {
            "symbols": dict(INT, description="Distinct import symbols supplied (duplicates dropped)."),
            "placeholders": dict(INT, description="Of those, ordinal placeholders considered for renaming."),
            "ignored": dict(INT, description="Symbols that are not placeholders and were not planned."),
            "by_ordinal": dict(INT, description="Symbols flagged by_ordinal (checked against the map source)."),
        }},
        "summary": SUMMARY,
        "results": _page_schema(SYMBOL_ROW),
        "modules": {"type": "array", "maxItems": MAX_MODULE_ROWS, "items": MODULE_ROW},
        "sources": {"type": "array", "maxItems": 2, "items": SOURCE_ROW},
        "conflicts": {"type": "array", "maxItems": MAX_CONFLICTS, "items": CONFLICT_ROW},
    },
}

SYMBOLS_ANALYSIS_SCHEMA = object_schema(
    {
        "imports": {
            "type": "array",
            "maxItems": MAX_SYMBOLS,
            "description": "The view's import symbols, one object per symbol. From Binary Ninja: page through "
            "list_imports and add {name: the symbol's raw name (for example Ordinal_WS2_32_23 or socket), address: "
            "its address, module: the library or namespace it belongs to}. Unchanged placeholders are planned; "
            "names that are not placeholders count as ignored unless by_ordinal asks for a check.",
            "items": object_schema(
                {
                    "name": {"type": "string", "minLength": 1, "maxLength": MAX_SYMBOL_NAME,
                             "description": "Raw symbol name as Binary Ninja shows it."},
                    "address": address_schema("Address of the symbol (IAT slot, import or extern address)."),
                    "module": {"type": "string", "maxLength": MAX_MODULE_NAME,
                               "description": "Library the import belongs to (symbol namespace or external "
                               "library, for example WS2_32.dll); needed for module-less names such as #23."},
                    "ordinal": {"type": "integer", "minimum": 0, "maximum": MAX_ORDINAL,
                                "description": "Ordinal Binary Ninja recorded for the import; 0 or absent when "
                                "unknown. A placeholder whose number disagrees with it stays unresolved."},
                    "by_ordinal": {"type": "boolean",
                                   "description": "True when the file's import table says this import is made by "
                                   "ordinal `ordinal` (for example from ordinal-resolver.resolve_imports); its "
                                   "current name is then checked against the map_path source (no check without "
                                   "one)."},
                    "kind": {"type": "string", "maxLength": 64,
                             "description": "Symbol type (ImportAddressSymbol, ImportedFunctionSymbol, "
                             "ExternalSymbol...); optional, carried into the result."},
                },
                ["name", "address"],
            ),
        },
        "arch": {"type": "string", "maxLength": 64,
                 "description": "Architecture or platform of the view from bn_binary_info (x86_64, "
                 "windows-x86_64, x86, aarch64...); selects architecture-specific map tables. Omit when unknown "
                 "(only architecture-neutral tables are used)."},
    },
    ["imports"],
    description="Import symbols obtained from Binary Ninja.",
)


def _resolve_symbols(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx, "names", "pe_exports", "ordinal_map", "import_lib", "map_sources", "symbol_parser", "planner")
    analysis = args["analysis"]
    names, planner = core.names, core.planner
    arch = ""
    if analysis.get("arch"):
        arch = names.normalize_arch(analysis["arch"])
        if not arch:
            ctx.warn(f"architecture {analysis['arch']!r} is not one the maps distinguish; only "
                     "architecture-neutral tables were used")
    symbols = []
    seen: Set[Tuple[str, int, str]] = set()
    for index, item in enumerate(analysis["imports"]):
        address = parse_address(item["address"], f"$.analysis.imports[{index}].address")
        kind = item.get("kind", "")
        key = (item["name"], address, kind)
        if key in seen:
            ctx.warn(f"$.analysis.imports[{index}] repeats the symbol {item['name']!r} at {hex_address(address)}; "
                     "the repetition was ignored")
            continue
        seen.add(key)
        symbols.append(planner.ImportSymbol(item["name"], address, item.get("module", ""), item.get("ordinal", 0),
                                            kind, item.get("by_ordinal") is True))
    if not symbols:
        ctx.warn("no import symbols were supplied; nothing was resolved")
    wanted = set(planner.modules_of(symbols))
    verify_modules = sorted({names.normalize_module_name(s.module_hint) for s in symbols
                             if s.by_ordinal and names.normalize_module_name(s.module_hint)})
    sources = _gather_maps(ctx, core, args, arch, wanted, verify_modules)
    plan = planner.build_plan(symbols, sources.maps, verify=sources.verify,
                              rename_mismatched=args["rename_mismatched"], folded=args["folded"])
    outcomes = _plan_rows(plan, planner.FIXABLE_REASONS, planner.NOTE_MISMATCH)
    for symbol in symbols:
        # The planner drops a placeholder only when the map's name equals it; keep its row, unchanged (as
        # resolve_imports does), so every counted placeholder has a result row.
        key = (symbol.name, symbol.address, symbol.kind)
        if key in outcomes:
            continue
        parsed = core.symbol_parser.parse_ordinal_symbol_ex(symbol.name, symbol.module_hint)
        if parsed is not None:
            outcomes[key] = dict(UNCHANGED, module=parsed.module or names.normalize_module_name(symbol.module_hint)
                                 or None, ordinal=parsed.ordinal, new_name=symbol.name)
    rows = []
    for (name, address, kind), outcome in sorted(outcomes.items(), key=lambda item: (item[0][1], item[0][2], item[0][0])):
        row = {"address": hex_address(address), "name": name, "kind": kind or None}
        row.update(outcome)
        rows.append(row)
    placeholders = len(symbols) - plan.ignored
    if symbols and not placeholders and not plan.mismatches:
        ctx.warn("none of the supplied symbols is an ordinal placeholder (Ordinal_<dll>_<n>, #<n>, <dll>.#<n>); "
                 "nothing to resolve in the supplied data")
    return {
        "arch": arch or None,
        "counts": {"symbols": len(symbols), "placeholders": placeholders, "ignored": plan.ignored,
                   "by_ordinal": sum(1 for s in symbols if s.by_ordinal)},
        "summary": _summary(rows),
        "results": ctx.page(rows, args["offset"], args["limit"]),
        "modules": _module_rows(ctx, sources, rows),
        "sources": sources.rows,
        "conflicts": _conflict_rows(ctx, sources),
    }


# ---------------------------------------------------------------------------------------------- list_exports

EXPORT_ROW = {
    "type": "object",
    "required": ["ordinal", "name", "rva", "forwarder", "forwarder_target", "map_name", "name_source", "candidates"],
    "properties": {
        "ordinal": {"type": "integer", "minimum": 0},
        "name": STR_OR_NULL,
        "rva": HEX_OR_NULL,
        "forwarder": dict(STR_OR_NULL, description="Forwarder string (module.name or module.#ordinal) when the "
                          "export forwards; null otherwise."),
        "forwarder_target": {"type": ["object", "null"], "required": ["module", "name", "ordinal"], "properties": {
            "module": {"type": "string", "description": "Module the export forwards to."},
            "name": dict(STR_OR_NULL, description="Forwarded name; null when it forwards by ordinal."),
            "ordinal": dict(INT_OR_NULL, description="Forwarded ordinal; null when it forwards by name."),
        }},
        "map_name": dict(STR_OR_NULL, description="Name the ordinal map derived from the DLL gives this ordinal; "
                         "null when none."),
        "name_source": {"enum": ["export", "forwarder", "pdb", None],
                        "description": "Where the name came from: export (an export name), forwarder (an "
                        "ordinal-only export forwarded by name), pdb (the matched program database) or null."},
        "candidates": CANDIDATES,
    },
}

LIST_EXPORTS_DATA = {
    "type": "object",
    "required": ["module", "present", "dll_name", "arch", "machine", "ordinal_base", "timestamp", "counts",
                 "codeview", "pdb", "exports"],
    "properties": {
        "module": {"type": "string", "description": "Module name the derived map is keyed by."},
        "present": {"type": "boolean", "description": "True when the file has an export directory."},
        "dll_name": dict(STR_OR_NULL, description="Name recorded in the export directory; null when none."),
        "arch": dict(STR_OR_NULL, description="Architecture of the DLL (x86, x64, arm64, arm); null when unknown."),
        "machine": dict(HEX, description="IMAGE_FILE_HEADER Machine as a 4-digit hex string, for example 0x8664."),
        "ordinal_base": {"type": "integer", "minimum": 0, "description": "Ordinal of the first export slot."},
        "timestamp": {"type": "integer", "minimum": 0, "description": "Export directory TimeDateStamp."},
        "counts": {"type": "object", "required": ["entries", "functions", "names", "named_ordinals", "ordinal_only",
                                                  "forwarders", "forwarder_named", "forwarded_by_ordinal",
                                                  "map_entries", "pdb_named", "pdb_folded", "unnamed"],
                   "properties": {
                       "entries": dict(INT, description="Export entries parsed."),
                       "functions": dict(INT, description="Export address table slots (NumberOfFunctions)."),
                       "names": dict(INT, description="Name pointer table entries (NumberOfNames)."),
                       "named_ordinals": dict(INT, description="Ordinals that have an export name."),
                       "ordinal_only": dict(INT, description="Exports with no name."),
                       "forwarders": dict(INT, description="Exports that forward to another DLL."),
                       "forwarder_named": dict(INT, description="Ordinal-only exports named via a forwarder."),
                       "forwarded_by_ordinal": dict(INT, description="Exports forwarded by ordinal."),
                       "map_entries": dict(INT, description="Ordinals the derived map names."),
                       "pdb_named": dict(INT, description="Ordinal-only code exports named from the program "
                                         "database."),
                       "pdb_folded": dict(INT, description="Ordinals whose code several PDB names share "
                                          "(candidates)."),
                       "unnamed": dict(INT, description="Code exports still without a name."),
                   }},
        "codeview": {"type": ["object", "null"], "required": ["pdb_name", "guid", "age", "signature"], "properties": {
            "pdb_name": {"type": "string", "description": "PDB path recorded in the CodeView record."},
            "guid": {"type": "string", "description": "PDB GUID."},
            "age": dict(INT, description="PDB age."),
            "signature": {"type": "string", "description": "GUID and age combined (the PDB signature)."},
        }},
        "pdb": {"type": ["object", "null"], "required": ["name", "guid", "age", "publics", "matches"], "properties": {
            "name": {"type": "string", "description": "File name of the supplied program database."},
            "guid": {"type": "string", "description": "GUID of the program database."},
            "age": dict(INT, description="DBI age of the program database."),
            "publics": dict(INT, description="Public symbols read from the program database."),
            "matches": {"type": "boolean", "description": "Always true: the database matched the DLL's CodeView "
                        "record (a mismatch fails the call)."},
        }},
        "exports": _page_schema(EXPORT_ROW),
    },
}


def _list_exports(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    binary.require_format("pe")
    core = _core(ctx, "names", "pe_exports", "ordinal_map", "pdb")
    pe_exports, ordinal_map, pdb = core.pe_exports, core.ordinal_map, core.pdb
    try:
        directory = pe_exports.parse_export_directory(binary.data)
        codeview = pdb.read_codeview(binary.data)
    except core.errors.ParseError as exc:
        raise AnalysisError(f"{binary.name} has a PE signature but its export directory cannot be parsed: {exc}") from None
    _warn_if_cut(ctx, core, binary)
    if args.get("module") is not None:
        module = core.names.normalize_module_name(args["module"])
        if not module:
            raise InputError(f"module {args['module']!r} is not a usable module name")
    else:
        module = core.names.normalize_module_name(binary.name) or "dll"
    table = ordinal_map.table_from_export_directory(directory, module, source=f"named exports of {binary.name}")
    pdb_data = None
    if args.get("pdb_path"):
        pdb_file = ctx.load(args["pdb_path"])
        if not pdb_file.data.startswith(pdb.MSF7_MAGIC):
            raise UnsupportedBinaryError(f"pdb_path {pdb_file.name} is not an MSF 7.00 program database")
        # Checked before the program database is parsed: without a CodeView record none can match.
        if codeview is None:
            raise InputError(f"{binary.name} has no CodeView record, so no program database can be matched to it; "
                             "omit pdb_path")
        try:
            info = pdb.read_pdb(pdb_file.data, should_stop=ctx.should_stop)
        except core.errors.ParseError as exc:
            ctx.check()  # a parse stopped by the deadline or a cancel is a timeout or a cancel, not a damaged file
            raise AnalysisError(f"the program database {pdb_file.name} cannot be read: {exc}") from None
        if not pdb.pdb_matches(codeview, info):
            raise InputError(f"{pdb_file.name} does not belong to {binary.name} (GUID/age "
                             f"{info.guid.hex.upper()}{info.age:X}, expected {codeview.signature})")
        table = pdb.table_with_pdb(table, directory, info, f"exports of {binary.name} named with {pdb_file.name}")
        pdb_data = {"name": pdb_file.name, "guid": str(info.guid), "age": info.age, "publics": len(info.publics),
                    "matches": True}
    ctx.check()
    named = directory.names_by_ordinal()
    by_forwarder = ordinal_map.forwarder_names(directory)
    by_ordinal_forwarders = ordinal_map.ordinal_forwarders(directory)
    final = dict(table.ordinals)
    folded = {ordinal: list(names) for ordinal, names in table.candidates}
    rows = []
    for entry in directory.entries:
        ordinal = entry.ordinal
        if entry.name is not None or ordinal in named:
            source = "export"
        elif ordinal in by_forwarder:
            source = "forwarder"
        elif ordinal in final or ordinal in folded:
            source = "pdb"
        else:
            source = None
        target = pe_exports.parse_forwarder(entry.forwarder_name) if entry.is_forwarder else None
        rows.append({
            "ordinal": ordinal,
            "name": entry.name,
            "rva": hex_address(entry.rva) if entry.rva and not entry.is_forwarder else None,
            "forwarder": entry.forwarder_name if entry.is_forwarder else None,
            "forwarder_target": None if target is None else {"module": target.module, "name": target.name,
                                                             "ordinal": target.ordinal},
            "map_name": final.get(ordinal),
            "name_source": source,
            "candidates": folded.get(ordinal),
        })
    ordinal_only = {e.ordinal for e in directory.entries if e.name is None and e.ordinal not in named}
    with_code = {e.ordinal for e in directory.entries if e.name is None and not e.is_forwarder and e.ordinal not in named}
    pdb_named = len(set(final) & with_code)
    if not directory.present:
        ctx.warn(f"{binary.name} has no export directory")
    unnamed = len(with_code - set(final) - set(folded))
    if unnamed and pdb_data is None:
        ctx.warn(f"{unnamed} ordinal-only export(s) have code but no name; the DLL's program database can name "
                 "them (pdb_path)")
    data = {
        "module": table.module,
        "present": directory.present,
        "dll_name": directory.dll_name,
        "arch": directory.arch or None,
        "machine": f"0x{directory.machine:04x}",
        "ordinal_base": directory.ordinal_base,
        "timestamp": directory.timestamp,
        "counts": {
            "entries": len(directory.entries),
            "functions": directory.number_of_functions,
            "names": directory.number_of_names,
            "named_ordinals": len(named),
            "ordinal_only": len(ordinal_only),
            "forwarders": sum(1 for e in directory.entries if e.is_forwarder),
            "forwarder_named": len(by_forwarder),
            "forwarded_by_ordinal": len(by_ordinal_forwarders),
            "map_entries": len(final),
            "pdb_named": pdb_named,
            "pdb_folded": len(folded),
            "unnamed": unnamed,
        },
        "codeview": None if codeview is None else {"pdb_name": codeview.pdb_name, "guid": str(codeview.guid),
                                                   "age": codeview.age, "signature": codeview.signature},
        "pdb": pdb_data,
        "exports": ctx.page(rows, args["offset"], args["limit"]),
    }
    return ToolResult(data, warnings=list(directory.warnings))


# ---------------------------------------------------------------------------------------------- parse_map

MAP_ENTRY = {
    "type": "object",
    "required": ["module", "arch", "ordinal", "name", "candidates"],
    "properties": {
        "module": {"type": "string", "description": "Module the entry belongs to."},
        "arch": {"type": "string", "description": "Architecture of the table the entry is in (any, x86, x64, "
                 "arm64, arm)."},
        "ordinal": {"type": "integer", "minimum": 0, "maximum": MAX_ORDINAL, "description": "The ordinal."},
        "name": dict(STR_OR_NULL, description="Exported name for the ordinal; null when only candidates are "
                     "known."),
        "candidates": dict(CANDIDATES, description="Names sharing the ordinal's folded code; null when the name is "
                           "unambiguous."),
    },
}

PARSE_MAP_DATA = {
    "type": "object",
    "required": ["kind", "source", "modules", "tables", "entry_count", "candidate_count", "entries"],
    "properties": {
        "kind": {"enum": ["map", "import_library", "module_definition"],
                 "description": "Kind of source parsed."},
        "source": dict(STR_OR_NULL, description="The source's own label (origin); null when it carries none."),
        "modules": {"type": "array", "maxItems": MAX_TABLES, "items": {"type": "string"},
                    "description": "Module names the source covers (first MAX_TABLES)."},
        "tables": {"type": "array", "maxItems": MAX_TABLES,
                   "items": {"type": "object", "required": ["module", "arch", "entries", "candidates", "source"],
                             "properties": {
                                 "module": {"type": "string", "description": "Module the table names ordinals for."},
                                 "arch": {"type": "string", "description": "Architecture of the table (any, x86, "
                                          "x64, arm64, arm)."},
                                 "entries": dict(INT, description="Named ordinals in the table."),
                                 "candidates": dict(INT, description="Ordinals with folded-code candidate lists."),
                                 "source": dict(STR_OR_NULL, description="The table's own origin label; null when "
                                                "none."),
                             }}},
        "entry_count": dict(INT, description="Named ordinals across all tables of the source."),
        "candidate_count": dict(INT, description="Ordinals with folded-code candidates across all tables."),
        "entries": _page_schema(MAP_ENTRY),
    },
}


def _parse_map(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    core = _core(ctx, "names", "ordinal_map", "import_lib", "map_sources")
    module = args.get("module") or ""
    if module and not core.names.normalize_module_name(module):
        raise InputError(f"module {module!r} is not a usable module name")
    kind, document = _map_document(core, binary, module)
    selected = document.tables
    if args.get("module"):
        wanted = core.names.normalize_module_name(module)
        selected = tuple(t for t in selected if t.module == wanted)
        if not selected:
            ctx.warn(f"{binary.name} has no table for {wanted}; it covers {'/'.join(document.modules()[:16])}")
    # A document holds up to ordinal_map.MAX_TOTAL_ENTRIES entries: count them all, but build rows only for
    # the requested page (one dict per table, never one per entry).
    offset, limit = args["offset"], args["limit"]
    entries: List[Dict[str, Any]] = []
    total = 0
    for table in selected:
        named = dict(table.ordinals)
        folded = dict(table.candidates)
        ordinals = sorted(set(named) | set(folded))
        start, stop = max(0, offset - total), max(0, offset + limit - total)
        for ordinal in ordinals[start:stop]:
            entries.append({"module": table.module, "arch": table.arch, "ordinal": ordinal,
                            "name": named.get(ordinal),
                            "candidates": list(folded[ordinal]) if ordinal in folded else None})
        total += len(ordinals)
        ctx.check()
    if not document.tables:
        ctx.warn(f"{binary.name} holds no ordinal tables (an import library without import-by-ordinal objects, or a "
                 ".def file without @ordinal exports)")
    # Only map documents are held to MAX_TABLES by the core: an import library has one table per DLL and
    # architecture, without a limit, so both lists are capped here (the entries stay complete and paged).
    modules = document.modules()
    if len(modules) > MAX_TABLES:
        ctx.mark_truncated(f"{binary.name} covers {len(modules)} modules; only the first {MAX_TABLES} are listed")
    if len(document.tables) > MAX_TABLES:
        ctx.mark_truncated(f"{binary.name} holds {len(document.tables)} tables; only the first {MAX_TABLES} are "
                           "listed")
    return {
        "kind": kind,
        "source": document.source or None,
        "modules": modules[:MAX_TABLES],
        "tables": [{"module": t.module, "arch": t.arch, "entries": len(t), "candidates": len(t.candidates),
                    "source": t.source or None} for t in document.tables[:MAX_TABLES]],
        "entry_count": document.entry_count(),
        "candidate_count": document.candidate_count(),
        "entries": _window_page(ctx, entries, total, offset, limit),
    }


# ---------------------------------------------------------------------------------------------- resolve_ordinals

LOOKUP_ROW = {
    "type": "object",
    "required": ["ordinal", "name", "candidates", "origin"],
    "properties": {
        "ordinal": {"type": "integer", "minimum": 0, "maximum": MAX_ORDINAL, "description": "The ordinal."},
        "name": dict(STR_OR_NULL, description="Exported name the source gives the ordinal; null when unknown or "
                     "only candidates are known."),
        "candidates": dict(CANDIDATES, description="Names sharing the ordinal's folded code; null when the name is "
                           "unambiguous."),
        "origin": dict(STR_OR_NULL, description="Source that supplied the name or candidates; null when the "
                       "ordinal is not named."),
    },
}

RESOLVE_ORDINALS_DATA = {
    "type": "object",
    "required": ["kind", "source", "module", "arch", "has_map", "arches", "modules", "entry_count", "candidate_count",
                 "results"],
    "properties": {
        "kind": {"enum": ["map", "import_library", "module_definition"]},
        "source": STR_OR_NULL,
        "module": STR_OR_NULL,
        "arch": STR_OR_NULL,
        "has_map": {"type": "boolean"},
        "arches": {"type": "array", "maxItems": len(ARCH_VALUES), "items": {"enum": list(ARCH_VALUES)}},
        "modules": {"type": "array", "maxItems": MAX_TABLES, "items": {"type": "string"}},
        "entry_count": {"type": "integer", "minimum": 0},
        "candidate_count": {"type": "integer", "minimum": 0},
        "results": _page_schema(LOOKUP_ROW),
    },
}


def _resolve_ordinals(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    core = _core(ctx, "names", "ordinal_map", "import_lib", "map_sources")
    names = core.names
    requested = args.get("module") or ""
    module = names.normalize_module_name(requested) if requested else ""
    if requested and not module:
        raise InputError(f"module {requested!r} is not a usable module name")
    arch = names.normalize_arch(args["arch"]) if args.get("arch") else ""
    if args.get("arch") and not arch:
        raise InputError(f"arch {args['arch']!r} is unknown; use one of {', '.join(ARCH_VALUES)} or a common alias "
                         "such as x86_64 or aarch64")
    kind, document = _map_document(core, binary, requested)
    modules = document.modules()
    if not module and len(modules) > 1:
        raise InputError(f"{binary.name} covers {len(modules)} modules ({'/'.join(modules[:MAX_LISTED_MODULES])}"
                         f"{'/...' if len(modules) > MAX_LISTED_MODULES else ''}); pass module to choose one")
    module = module or (modules[0] if modules else "")
    ctx.check()
    has_map = bool(module) and module in modules
    # The same selection the resolvers apply: the architecture's own tables first, then the "any" tables.
    maps = document.ordinal_map(arch, [module] if module else [], origin=binary.name)
    folded = sorted(key[1] for key, _names, _origin in maps.candidate_items() if key[0] == module)
    if "ordinals" in args:
        ordinals = list(args["ordinals"])
    else:
        ordinals = sorted(set(maps.ordinals(module)) | set(folded)) if module else []
    rows = []
    for ordinal in ordinals:
        name = maps.lookup(module, ordinal) if module else None
        candidates = (list(maps.candidates(module, ordinal)) or None) if module else None
        origin = (maps.origin(module, ordinal) or maps.candidate_origin(module, ordinal) or None) if module else None
        rows.append({"ordinal": ordinal, "name": name, "candidates": candidates, "origin": origin})
    arches = document.arches(module) if has_map else []
    if not modules:
        ctx.warn(f"{binary.name} holds no ordinal tables (an import library without import-by-ordinal objects, or a "
                 ".def file without @ordinal exports)")
    elif not has_map:
        ctx.warn(f"{binary.name} has no table for {module}; it covers "
                 f"{'/'.join(modules[:MAX_LISTED_MODULES])}{'/...' if len(modules) > MAX_LISTED_MODULES else ''}")
    elif not maps.module_size(module) and not folded:
        ctx.warn(f"{binary.name} has tables for {module} for {'/'.join(arches)} only; none applies to "
                 f"{arch or 'an unspecified architecture (pass arch)'}")
    elif "ordinals" in args:
        missing = [row["ordinal"] for row in rows if row["name"] is None and row["candidates"] is None]
        if missing:
            ctx.warn(f"{len(missing)} ordinal(s) of {module} are not in {binary.name} for "
                     f"{arch or 'architecture-neutral tables'}: {', '.join(map(str, missing[:20]))}")
    if len(modules) > MAX_TABLES:
        ctx.mark_truncated(f"{binary.name} covers {len(modules)} modules; only the first {MAX_TABLES} are listed")
    return {
        "kind": kind,
        "source": document.source or None,
        "module": module or None,
        "arch": arch or None,
        "has_map": has_map,
        "arches": arches,
        "modules": modules[:MAX_TABLES],
        "entry_count": maps.module_size(module) if module else 0,
        "candidate_count": len(folded),
        "results": ctx.page(rows, args["offset"], args["limit"]),
    }


# ---------------------------------------------------------------------------------------------- tools

TOOLS = [
    define_tool(
        name="ordinal-resolver.resolve_imports",
        title="Resolve a PE file's imports by ordinal",
        description=(
            "Read the import and delay-load import tables of a PE file, give every import made by ordinal the "
            "placeholder Binary Ninja's loader gives it (Ordinal_<dll>_<n>) and resolve it to the exported name "
            "with the sources you supply: the DLL itself (dll_path) and a map, import library or .def file "
            "(map_path). No maps are bundled, so without a source every import by ordinal is listed but stays "
            "unresolved. Returns one row per import by ordinal (IAT address, placeholder, new name and the source "
            "that supplied it, or the reason it stays unresolved), per-module and per-source counts, and sources "
            "that disagree."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            dict(
                {"path": dict(PATH_SCHEMA)},
                **SOURCE_ARGUMENTS,
                offset=offset_schema("Index of the first import row to return."),
                limit=limit_schema(100, 2000, "Most import rows to return (default 100)."),
            ),
            ["path"],
        ),
        impl=_resolve_imports,
        data_schema=RESOLVE_IMPORTS_DATA,
    ),
    define_tool(
        name="ordinal-resolver.resolve_symbols",
        title="Resolve ordinal placeholder symbols from Binary Ninja",
        description=(
            "Plan renames for the import symbols of a Binary Ninja view: every ordinal placeholder "
            "(Ordinal_<dll>_<n>, #<n>, <dll>.#<n>, with __imp_/j_ prefixes kept) is mapped to its exported name with "
            "the sources you supply: a DLL (dll_path) and a map, import library or .def file (map_path). No maps are "
            "bundled, so without a source nothing is named. Imports flagged by_ordinal whose current name disagrees "
            "with the map_path source are reported as mismatches (and renamed with rename_mismatched). Returns one "
            "row per placeholder or mismatch with the new name and its source, or the reason it stays unresolved."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["list_imports", "bn_binary_info"],
        input_schema=object_schema(
            dict(
                {"analysis": SYMBOLS_ANALYSIS_SCHEMA},
                **SOURCE_ARGUMENTS,
                rename_mismatched={"type": "boolean", "default": False,
                                   "description": "Also plan renames for by_ordinal imports whose name disagrees "
                                   "with the map_path source (default false: only report them)."},
                offset=offset_schema("Index of the first result row to return."),
                limit=limit_schema(100, 2000, "Most result rows to return (default 100)."),
            ),
            ["analysis"],
        ),
        impl=_resolve_symbols,
        data_schema=RESOLVE_SYMBOLS_DATA,
    ),
    define_tool(
        name="ordinal-resolver.list_exports",
        title="List a DLL's exports by ordinal",
        description=(
            "Parse the export directory of a PE image (usually a DLL) and list every export by ordinal: name, "
            "RVA, forwarder and its target, and the name an ordinal map derived from the DLL gives it (named "
            "exports, plus ordinal-only exports forwarded by name). With pdb_path, the DLL's matching program "
            "database names ordinal-only exports too (several names sharing code become candidates). Also "
            "returns the CodeView record (PDB name, GUID, age) and counts."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "pdb_path": dict(PATH_SCHEMA, description="Optional program database (.pdb, MSF 7.00) of the DLL; "
                                 "it must match the DLL's CodeView GUID and age. Read, never executed."),
                "module": {"type": "string", "minLength": 1, "maxLength": 255,
                           "description": "Module name the map is keyed by (default: the file name)."},
                "offset": offset_schema("Index of the first export to return."),
                "limit": limit_schema(200, 5000, "Most exports to return (default 200)."),
            },
            ["path"],
        ),
        impl=_list_exports,
        data_schema=LIST_EXPORTS_DATA,
    ),
    define_tool(
        name="ordinal-resolver.parse_map",
        title="Parse an ordinal map, import library or .def file",
        description=(
            "Read the ordinal tables of an ordinal map source: an ordinal-resolver map document (.json or "
            ".json.gz), a COFF import library (.lib; its import-by-ordinal objects, per DLL and architecture) or a "
            "module-definition file (.def; its @ordinal exports). Returns the tables (module, architecture, "
            "counts) and the entries (ordinal, name or folded-code candidates)."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "module": {"type": "string", "minLength": 1, "maxLength": 255,
                           "description": "Only list the entries of this module; also the module of a .def file "
                           "without a LIBRARY statement (default: its file name)."},
                "offset": offset_schema("Index of the first entry to return."),
                "limit": limit_schema(200, 5000, "Most entries to return (default 200)."),
            },
            ["path"],
        ),
        impl=_parse_map,
        data_schema=PARSE_MAP_DATA,
    ),
    define_tool(
        name="ordinal-resolver.resolve_ordinals",
        title="Look up ordinals in a map, import library or .def file",
        description=(
            "Look up the exported names of ordinals of one DLL (for example ws2_32 #23) in an ordinal map source "
            "you supply: an ordinal-resolver map document (.json or .json.gz), a COFF import library (.lib) or a "
            "module-definition file (.def). Architecture-specific tables win over architecture-neutral ones, as "
            "when resolve_imports and resolve_symbols use the same file as map_path. No maps are bundled with the "
            "plugin, so the answer is only what the file says. Without ordinals, list every ordinal the file names "
            "for the module. Returns each ordinal's name or its folded-code candidates, the architectures the "
            "module has tables for and the modules the file covers. A DLL's own exports: list_exports."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA, description="Absolute path of the ordinal map source: an "
                             "ordinal-resolver map document (.json or .json.gz), a COFF import library (.lib) or a "
                             "module-definition file (.def). Read, never executed; must lie inside "
                             "BN_ORCH_ALLOWED_ROOTS."),
                "module": {"type": "string", "minLength": 1, "maxLength": 255,
                           "description": "DLL name, with or without extension (ws2_32, WS2_32.dll); also the module "
                           "of a .def file without a LIBRARY statement. Optional when the file covers one module."},
                "ordinals": {"type": "array", "maxItems": MAX_LOOKUPS,
                             "items": {"type": "integer", "minimum": 0, "maximum": MAX_ORDINAL},
                             "description": "Ordinals to look up; omit to list every ordinal the file names for the "
                             "module."},
                "arch": {"type": "string", "minLength": 1, "maxLength": 32,
                         "description": "Architecture (x86, x64, arm64, arm or an alias such as x86_64); "
                         "architecture-specific entries win over neutral ones. Default: neutral tables only."},
                "offset": offset_schema("Index of the first result to return."),
                "limit": limit_schema(200, 5000, "Most results to return (default 200)."),
            },
            ["path"],
        ),
        impl=_resolve_ordinals,
        data_schema=RESOLVE_ORDINALS_DATA,
    ),
]
