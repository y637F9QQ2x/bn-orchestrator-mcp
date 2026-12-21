"""Orchestration meta-tools: the capability catalogue, a curated first-look battery and tool pipelines.

These ``orchestrator.*`` tools let a model drive the whole suite in a few
calls.  They hold no analysis of their own: every result comes from a
registered tool, run through :meth:`~bn_orchestrator.registry.Registry.dispatch`
exactly as a client call would be (argument validation, the secure loader,
data schemas, finalization), so a meta-tool can never do anything a client
could not do with single calls.

* ``orchestrator.list_capabilities`` -- every tool with its plugin,
  requirement, title, description and an input summary, and which plugins are
  available on this host.
* ``orchestrator.analyze`` -- a curated battery of read-only ``raw_bytes``
  tools run on one file (format, triage, PE structure, signatures, strings,
  IoCs, entry points, exception handling), aggregated into one deduplicated
  report with every tool's envelope and a short synthesis.
* ``orchestrator.run_pipeline`` -- an ordered list of tool calls, optionally
  sharing one loaded file.

Bounds: steps run one after another inside the meta-tool's own call (one
concurrency slot), each under its own time budget within the meta-tool's
deadline and with the client's cancellation; the file is read once and shared
with the steps; a failing step is recorded in the report and never stops the
others (unless a pipeline asks for it); step results are bounded (``limit``
arguments, tighter list, string and nesting limits) and compacted, largest
first, when the report would exceed the response limit.  Meta-tools never run
meta-tools.

The registry discovers this module as the adapter package's ``_orchestrator``
module (:func:`bn_orchestrator.registry.discover_meta_specs`).
"""

from __future__ import annotations

import copy
import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple

from .. import SERVER_NAME, __version__, plugins
from ..envelope import DEFAULT_LIMITS, MAX_SAFE_INTEGER, Limits, failure, finalize
from ..errors import CallCancelledError, InputError, InternalError, clip_text
from ..loader import FORMAT_ELF, FORMAT_EMPTY, FORMAT_MACHO, FORMAT_MZ, FORMAT_PE, FORMATS, LoadedBinary
from .base import (
    ANALYSIS_ARGUMENT,
    BN_ANALYSIS,
    NONE,
    ORCHESTRATOR_NAMESPACE,
    PATH_ARGUMENT,
    PATH_SCHEMA,
    RAW_BYTES,
    REQUIREMENT_HELP,
    REQUIREMENTS,
    CallContext,
    ToolResult,
    ToolSpec,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
)

__all__ = [
    "ANALYZE",
    "ANALYZE_TOOL",
    "BATTERY",
    "BINARY_PLACEHOLDER",
    "LIST_CAPABILITIES",
    "LIST_CAPABILITIES_TOOL",
    "META_TOOL_NAMES",
    "RUN_PIPELINE",
    "RUN_PIPELINE_TOOL",
    "TOOLS",
    "Probe",
    "battery_tools",
]

_log = logging.getLogger("bn_orchestrator.orchestrator")

#: Stands for the pipeline's shared file in any top-level step argument.
BINARY_PLACEHOLDER = "$binary"
MAX_PIPELINE_STEPS = 25
#: Findings kept in the analysis report (the total is always reported).
MAX_FINDINGS = 200
#: Summary sentences in the synthesis.
MAX_SUMMARY_LINES = 16
MAX_SUGGESTIONS = 10
DEFAULT_ANALYZE_LIMIT = 20
MAX_ANALYZE_LIMIT = 200
DEFAULT_ANALYZE_STEP_TIMEOUT_S = 30.0
MAX_STEP_TIMEOUT_S = 3600.0
#: Room kept below the response limit for the envelope around a meta-tool's data (keys, meta, warnings).
_RESPONSE_HEADROOM = 16 * 1024
_MIN_BUDGET = 16 * 1024
#: Levels a step's data sits below the meta-tool's own ``data`` (data -> steps -> [i] -> envelope -> data),
#: plus room, so a step's result can never make the report too deep to finalize.
_NESTING_MARGIN = 8
#: List and string bounds of analysis steps (pipelines keep the configured bounds).
_ANALYZE_LIST_ITEMS = 250
_ANALYZE_STRING_CHARS = 4096
_ERROR_MESSAGE_CHARS = 500
#: Messages in the analysis report's ``errors`` overview (the step record keeps the longer message).
_OVERVIEW_MESSAGE_CHARS = 200
_ARGUMENT_TEXT_CHARS = 300
_FIELD_TEXT_CHARS = 400
_MAX_ENUM_VALUES = 40
_SMALL_JSON_CHARS = 200
_SUMMARY_TEXT_CHARS = 160
_SUMMARY_MAX_KEYS = 50
#: Longest finding detail repeated in a summary sentence (a version, not a piece of evidence).
_SHORT_DETAIL_CHARS = 32
_PAGE_KEYS = frozenset({"items", "total", "offset", "limit", "returned", "truncated", "next_offset"})
_PAGE_COUNTS = ("total", "offset", "limit", "returned", "truncated", "next_offset")
_SEVERITIES = ("info", "low", "medium", "high", "critical")
_STATUS_OK = "ok"
_STATUS_FAILED = "failed"
_STATUS_NOT_APPLICABLE = "not_applicable"
_STATUS_SKIPPED = "skipped"
_ANALYZE_STATUSES = (_STATUS_OK, _STATUS_FAILED, _STATUS_NOT_APPLICABLE, _STATUS_SKIPPED)
_PIPELINE_STATUSES = (_STATUS_OK, _STATUS_FAILED, _STATUS_SKIPPED)
#: Runs of separators (punctuation, spaces, underscores) folded to one space in a finding's dedup key.  They are
#: kept as a boundary, not deleted, so 1.2.3.45 and 12.3.4.5 stay distinct; letters are Unicode-aware, so a name
#: written only in non-ASCII letters keeps a key.
_NAME_KEY = re.compile(r"[\W_]+")

LIST_CAPABILITIES = "orchestrator.list_capabilities"
ANALYZE = "orchestrator.analyze"
RUN_PIPELINE = "orchestrator.run_pipeline"
META_TOOL_NAMES = (LIST_CAPABILITIES, ANALYZE, RUN_PIPELINE)
#: Meta-tools that run other tools; they are never run as a step (no recursion, no nested reports).
_COMPOSITE = frozenset({ANALYZE, RUN_PIPELINE})


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

def _registry(ctx: CallContext) -> Any:
    if ctx.registry is None:
        raise InternalError(f"{ctx.tool} must be called through the tool registry")
    return ctx.registry


def _size(value: Any) -> int:
    """Bytes of the compact JSON text of ``value`` (a plain JSON value)."""
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8"))


def _budget(ctx: CallContext) -> int:
    """Bytes a meta-tool's ``data`` may take so that the whole envelope stays below the response limit."""
    return max(_MIN_BUDGET, ctx.config.max_response_bytes - _RESPONSE_HEADROOM)


def _step_limits(ctx: CallContext, list_items: Optional[int] = None, string_chars: Optional[int] = None) -> Limits:
    config = ctx.config
    return Limits(
        max_list_items=min(config.max_list_items, list_items or config.max_list_items),
        max_string_chars=min(config.max_string_chars, string_chars or config.max_string_chars),
        max_depth=DEFAULT_LIMITS.max_depth - _NESTING_MARGIN,
        max_response_bytes=config.max_response_bytes,
    )


def _plural(count: int, word: str, plural: Optional[str] = None) -> str:
    return f"{count} {word if count == 1 else (plural or word + 's')}"


def _file_identity(binary: LoadedBinary) -> Dict[str, Any]:
    return {
        "name": binary.name,
        "path": binary.path,
        "size": binary.size,
        "format": binary.format,
        "format_details": dict(binary.format_details),
        "md5": binary.digest("md5"),
        "sha1": binary.digest("sha1"),
        "sha256": binary.sha256,
    }


def _dispatch_step(
    ctx: CallContext,
    registry: Any,
    name: str,
    arguments: Dict[str, Any],
    *,
    budget_s: Optional[float],
    preloaded: Optional[Mapping[str, LoadedBinary]],
    limits: Limits,
) -> Dict[str, Any]:
    """Run one step through the registry under the meta-tool's deadline and cancellation; never raises.

    The step's time limit is ``budget_s`` or what remains of the meta-tool's
    own time, whichever is shorter; a time-out message states it.
    """
    now = time.monotonic()
    deadline = ctx.deadline if budget_s is None else min(ctx.deadline, now + budget_s)
    try:
        return registry.dispatch(name, arguments, deadline=deadline, cancel_event=ctx.cancel_event,
                                 preloaded=preloaded, limits=limits, timeout_s=round(max(0.0, deadline - now), 3))
    except Exception as exc:  # dispatch never raises; contain a defect so one step cannot sink the report
        _log.error("dispatching the step %s raised %s", name, type(exc).__name__, exc_info=True)
        spec = registry.resolve(name)
        tool = spec.name if spec is not None else clip_text(name, 128)
        requirement = spec.requirement if spec is not None else NONE
        error = InternalError(f"{tool} failed unexpectedly ({type(exc).__name__}); the server log has details")
        return finalize(failure(tool, requirement, error), limits)


def _error_of(envelope: Mapping[str, Any]) -> Optional[Dict[str, str]]:
    error = envelope.get("error")
    if not envelope.get("ok") and isinstance(error, Mapping):
        return {"code": str(error.get("code")), "message": clip_text(str(error.get("message", "")), _ERROR_MESSAGE_CHARS)}
    return None


def _summarize(value: Any, depth: int = 0) -> Any:
    """A small structural summary of a step's data: scalars kept, strings clipped, lists and deep objects counted."""
    if isinstance(value, dict):
        if _PAGE_KEYS <= set(value):
            summary = {key: value[key] for key in _PAGE_COUNTS}
            items = value["items"]
            summary["items"] = f"[{_plural(len(items), 'item')} omitted]" if isinstance(items, list) else "[omitted]"
            return summary
        if depth >= 2:
            return f"{{{_plural(len(value), 'key')} omitted}}"
        out: Dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index == _SUMMARY_MAX_KEYS:
                out["_omitted_keys"] = len(value) - _SUMMARY_MAX_KEYS
                break
            out[key] = _summarize(item, depth + 1)
        return out
    if isinstance(value, list):
        return f"[{_plural(len(value), 'item')} omitted]"
    if isinstance(value, str):
        return clip_text(value, _SUMMARY_TEXT_CHARS)
    return value


def _compact(envelope: Mapping[str, Any], level: str) -> Dict[str, Any]:
    """``envelope`` with its data reduced to a summary (``summary``) or dropped (``omitted``)."""
    meta: Dict[str, Any] = {"bytes_read": envelope["meta"]["bytes_read"], "truncated": True}
    if level == "summary":
        data = _summarize(envelope["data"])
        warnings = list(envelope["warnings"][:10])
    else:
        data = None
        warnings = list(envelope["warnings"][:3])
    return {
        "ok": envelope["ok"],
        "tool": envelope["tool"],
        "requirement": envelope["requirement"],
        "data": data,
        "warnings": [clip_text(item, 300) for item in warnings],
        "error": envelope["error"],
        "meta": meta,
    }


_FIT_LEVELS = ("summary", "omitted", "dropped")


def _fit_steps(records: List[Dict[str, Any]], report_size: int, budget: int) -> Tuple[int, int]:
    """Compact the step envelopes of ``records``, largest first, until the report fits ``budget``.

    Levels: the data becomes a summary, then it is omitted, then the envelope
    is dropped (the record keeps the status and error).  A record an earlier
    call already compacted is only taken to a further level.  Returns the new
    report size and how many records were compacted.
    """
    if report_size <= budget:
        return report_size, 0
    sizes = [_size(record) for record in records]
    order = sorted(range(len(records)), key=lambda index: (-sizes[index], index))
    touched = set()
    for rank, level in enumerate(_FIT_LEVELS):
        for index in order:
            if report_size <= budget:
                return report_size, len(touched)
            record = records[index]
            envelope = record.get("envelope")
            if envelope is None:
                continue
            done = record.get("compacted")
            if done in _FIT_LEVELS and _FIT_LEVELS.index(done) >= rank:
                continue
            record["envelope"] = None if level == "dropped" else _compact(envelope, level)
            record["compacted"] = level
            touched.add(index)
            new_size = _size(record)
            report_size += new_size - sizes[index]
            sizes[index] = new_size
    return report_size, len(touched)


# ---------------------------------------------------------------------------
# orchestrator.list_capabilities
# ---------------------------------------------------------------------------

def _json_safe(value: Any) -> Any:
    """A copy of a schema value in which integers beyond +-(2**53-1) (such as 2**64-1) are hex strings."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return value if -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER else hex(value)
    if isinstance(value, Mapping):
        return {key: _json_safe(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_safe(item) for item in value]
    return value


def _small(value: Any) -> bool:
    return _size(value) <= _SMALL_JSON_CHARS


def _argument_summary(name: str, schema: Mapping[str, Any], required: bool, text_chars: int) -> Dict[str, Any]:
    entry: Dict[str, Any] = {
        "name": name,
        "type": copy.deepcopy(schema.get("type")),
        "required": required,
        "description": clip_text(str(schema.get("description", "")).strip(), text_chars),
    }
    for key in ("default", "minimum", "maximum", "maxItems", "maxLength"):
        if key in schema:
            value = _json_safe(schema[key])
            if _small(value):
                entry[key] = value
    enum = schema.get("enum")
    if isinstance(enum, list) and len(enum) <= _MAX_ENUM_VALUES:
        entry["enum"] = _json_safe(enum)
    items = schema.get("items")
    if isinstance(items, Mapping) and isinstance(items.get("enum"), list) and len(items["enum"]) <= _MAX_ENUM_VALUES:
        entry["items_enum"] = _json_safe(items["enum"])
    return entry


def _input_summary(schema: Mapping[str, Any]) -> Dict[str, Any]:
    properties = schema["properties"]
    required = list(schema.get("required", []))
    arguments = []
    for name, argument in properties.items():
        entry = _argument_summary(name, argument, name in required, _ARGUMENT_TEXT_CHARS)
        if name == ANALYSIS_ARGUMENT and isinstance(argument.get("properties"), Mapping):
            needed = set(argument.get("required", []))
            entry["fields"] = [
                _argument_summary(field_name, field, field_name in needed, _FIELD_TEXT_CHARS)
                for field_name, field in argument["properties"].items()
            ]
        arguments.append(entry)
    return {"required": required, "optional": sorted(set(properties) - set(required)), "arguments": arguments}


def _availability(plugin_id: str, states: Mapping[str, str]) -> Optional[bool]:
    """True/False for an available/unavailable plugin core, None when it was not probed."""
    if plugin_id == ORCHESTRATOR_NAMESPACE:
        return True
    state = states.get(plugin_id)
    if state == plugins.STATE_AVAILABLE:
        return True
    if state == plugins.STATE_UNAVAILABLE:
        return False
    return None


def _capabilities(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    registry = _registry(ctx)
    rows_by_plugin: Dict[str, int] = {}
    specs = registry.list_tools()
    for spec in specs:
        rows_by_plugin[spec.plugin] = rows_by_plugin.get(spec.plugin, 0) + 1
    plugin_rows = []
    states: Dict[str, str] = {}
    manager = plugins.default_manager()
    for plugin_id in sorted(plugins.KNOWN_PLUGINS):
        ctx.check()  # before each probe: importing a core can be slow, so cancellation takes effect between them
        status = manager.status(plugin_id, probe=args["probe_plugins"])
        states[status.plugin_id] = status.state
        plugin_rows.append({
            "plugin_id": status.plugin_id,
            "name": status.name,
            "version": status.version,
            "state": status.state,
            "reason": status.reason,
            "tools": rows_by_plugin.get(status.plugin_id, 0),
        })
    by_requirement = {requirement: 0 for requirement in REQUIREMENTS}
    by_availability = {"available": 0, "unavailable": 0, "not_probed": 0}
    rows = []
    for spec in specs:
        available = _availability(spec.plugin, states)
        by_requirement[spec.requirement] += 1
        by_availability["available" if available else "not_probed" if available is None else "unavailable"] += 1
        if args.get("requirement") is not None and spec.requirement != args["requirement"]:
            continue
        if args.get("plugin") is not None and spec.plugin != args["plugin"]:
            continue
        if args["available_only"] and available is not True:
            continue
        row: Dict[str, Any] = {
            "name": spec.name,
            "exposed_name": registry.exposed_name(spec),
            "plugin": spec.plugin,
            "requirement": spec.requirement,
            "title": spec.title,
            "available": available,
            "bn_sources": list(spec.bn_sources),
            "inputs": _input_summary(spec.input_schema),
        }
        if args["include_descriptions"]:
            row["description"] = spec.description.strip()
        rows.append(row)
    data: Dict[str, Any] = {
        "server": {"name": SERVER_NAME, "version": __version__},
        "file_access": ctx.config.file_access,
        "requirements": dict(REQUIREMENT_HELP),
        "summary": {
            "tools": len(specs),
            "by_requirement": by_requirement,
            "by_availability": by_availability,
            "plugins_available": sorted(pid for pid, state in states.items() if state == plugins.STATE_AVAILABLE),
            "plugins_unavailable": sorted(pid for pid, state in states.items() if state == plugins.STATE_UNAVAILABLE),
            "plugins_not_probed": sorted(pid for pid, state in states.items() if state == plugins.STATE_NOT_PROBED),
        },
        "plugins": plugin_rows,
        "tools": None,
    }
    budget = _budget(ctx) - _size(data)
    limit = args["limit"]
    page = ctx.page(rows, args["offset"], limit)
    while len(page["items"]) > 1 and _size(page) > budget:
        limit = max(1, len(page["items"]) // 2)
        page = ctx.page(rows, args["offset"], limit)
    warnings = []
    if limit < args["limit"]:
        warnings.append(
            f"the page was shortened to {_plural(limit, 'tool')} to fit the response limit; continue at "
            f"offset {page['next_offset']}"
        )
    unavailable = data["summary"]["plugins_unavailable"]
    if unavailable:
        warnings.append(f"tools of these plugins answer plugin_unavailable on this host: {', '.join(unavailable)}")
    if ctx.config.file_access == "disabled":
        warnings.append("file access is disabled, so raw_bytes tools answer access_denied; set BN_ORCH_ALLOWED_ROOTS")
    data["tools"] = page
    return ToolResult(data, warnings=warnings)


_PAGE_SCHEMA = {"type": "object", "required": sorted(_PAGE_KEYS), "properties": {"items": {"type": "array"}}}


def _argument_item_properties() -> Dict[str, Any]:
    """The documented fields of one argument summary (built by :func:`_argument_summary`).

    Objects stay open: a summary omits a bound it did not find, so only
    ``name``/``type``/``required``/``description`` are always present.
    """
    return {
        "name": {"type": "string", "description": "The argument's name."},
        "type": {
            "type": ["string", "array", "null"],
            "items": {"type": "string"},
            "description": "The argument's JSON Schema type: a type name, a list of type names, or null when the "
            "schema declares none.",
        },
        "required": {"type": "boolean", "description": "Whether the argument must be supplied."},
        "description": {"type": "string", "description": "The argument's own description (clipped)."},
        "default": {"description": "The value used when the argument is omitted; present only when the schema sets "
                    "one (a 64-bit integer is given as a 0x hex string)."},
        "minimum": {"description": "Smallest accepted value; present only for a numeric argument that sets one."},
        "maximum": {"description": "Largest accepted value; present only for a numeric argument that sets one."},
        "maxItems": {"description": "Longest accepted array; present only for an array argument that caps its length."},
        "maxLength": {"description": "Longest accepted string; present only for a string argument that caps its length."},
        "enum": {"type": "array", "description": "The closed set of accepted values, present only when the argument "
                 "declares a short one."},
        "items_enum": {"type": "array", "description": "For an array argument, the closed set of accepted element "
                       "values, present only when its items declare a short one."},
    }


#: One entry of the ``analysis`` argument's ``fields`` list: an argument summary with no further nesting.
_ARGUMENT_FIELD_SCHEMA = {
    "type": "object",
    "required": ["name", "type", "required", "description"],
    "properties": _argument_item_properties(),
}

#: One argument summary in ``inputs.arguments`` (the bn_analysis ``analysis`` argument also carries ``fields``).
_ARGUMENT_SCHEMA = {
    "type": "object",
    "required": ["name", "type", "required", "description"],
    "properties": {
        **_argument_item_properties(),
        "fields": {
            "type": "array",
            "items": _ARGUMENT_FIELD_SCHEMA,
            "description": "Only on the bn_analysis `analysis` argument: one entry per accepted Binary Ninja data "
            "field, each summarised like a top-level argument.",
        },
    },
}

#: The ``inputs`` summary of a tool row: the required/optional argument names and the per-argument summaries.
_INPUTS_SCHEMA = {
    "type": "object",
    "required": ["required", "optional", "arguments"],
    "properties": {
        "required": {"type": "array", "items": {"type": "string"}, "description": "Names of the required arguments."},
        "optional": {"type": "array", "items": {"type": "string"}, "description": "Names of the optional arguments (sorted)."},
        "arguments": {
            "type": "array",
            "items": _ARGUMENT_SCHEMA,
            "description": "One entry per argument, with its type, whether it is required, its description, default "
            "and allowed values; everything a client needs to build a valid call.",
        },
    },
}

#: The ``format_details`` object: header facts the loader reads; the key set depends on the container format, so
#: the object stays open and every property is optional.
_FORMAT_DETAILS_SCHEMA = {
    "type": "object",
    "description": (
        "Header facts; which keys are present depends on `format` (PE: machine, sections, dll, bits; ELF: bits, "
        "endian, type, machine; Mach-O: bits, endian, machine; fat Mach-O: architectures; MZ, raw and empty: none)."
    ),
    "properties": {
        "machine": {"type": "string", "description": "CPU/architecture name (such as x86_64 or arm64), or a 0x-prefixed hex string when the value is unrecognized."},
        "bits": {"type": "integer", "enum": [32, 64], "description": "Word size in bits, present when the header declares it."},
        "dll": {"type": "boolean", "description": "PE only: true when the IMAGE_FILE_DLL characteristic is set."},
        "sections": {"type": "integer", "minimum": 0, "description": "PE only: number of sections in the file header."},
        "endian": {"enum": ["little", "big"], "description": "ELF and Mach-O: byte order."},
        "type": {"type": "string", "description": "ELF only: object-file type (none, relocatable, executable, shared or core), or a 0x hex string when unrecognized."},
        "architectures": {"type": "array", "items": {"type": "string"}, "description": "Fat Mach-O only: the CPU name of each contained slice."},
    },
}

_CAPABILITIES_DATA = {
    "type": "object",
    "required": ["server", "file_access", "requirements", "summary", "plugins", "tools"],
    "additionalProperties": False,
    "properties": {
        "server": {"type": "object", "required": ["name", "version"]},
        "file_access": {"enum": ["disabled", "restricted", "unrestricted"]},
        "requirements": {"type": "object", "required": list(REQUIREMENTS)},
        "summary": {
            "type": "object",
            "required": ["tools", "by_requirement", "by_availability", "plugins_available", "plugins_unavailable",
                         "plugins_not_probed"],
            "properties": {
                "tools": {"type": "integer", "minimum": 0, "description": "Total number of tools in the catalogue (before any filtering)."},
                "by_requirement": {
                    "type": "object",
                    "required": list(REQUIREMENTS),
                    "additionalProperties": {"type": "integer", "minimum": 0},
                    "description": "Tool count per requirement (keys: the three requirement names).",
                },
                "by_availability": {
                    "type": "object",
                    "required": ["available", "unavailable", "not_probed"],
                    "additionalProperties": {"type": "integer", "minimum": 0},
                    "properties": {
                        "available": {"type": "integer", "minimum": 0, "description": "Tools whose plugin core is available here."},
                        "unavailable": {"type": "integer", "minimum": 0, "description": "Tools whose plugin core is unavailable here."},
                        "not_probed": {"type": "integer", "minimum": 0, "description": "Tools whose plugin core was not probed."},
                    },
                    "description": "Tool count by whether the tool's plugin core is available, unavailable or not probed.",
                },
                "plugins_available": {"type": "array", "items": {"type": "string"}, "description": "Ids of plugins whose core is available here."},
                "plugins_unavailable": {"type": "array", "items": {"type": "string"}, "description": "Ids of plugins whose core failed to import here."},
                "plugins_not_probed": {"type": "array", "items": {"type": "string"}, "description": "Ids of plugins not imported (probe_plugins was false)."},
            },
        },
        "plugins": {
            "type": "array",
            "maxItems": 256,
            "items": {
                "type": "object",
                "required": ["plugin_id", "name", "version", "state", "reason", "tools"],
                "properties": {
                    "plugin_id": {"type": "string", "description": "The plugin id (its repo/directory name)."},
                    "name": {"type": ["string", "null"], "description": "The plugin's display name from its manifest; null when unknown or not probed."},
                    "version": {"type": ["string", "null"], "description": "The plugin's version from its manifest; null when unknown or not probed."},
                    "state": {
                        "enum": [plugins.STATE_AVAILABLE, plugins.STATE_UNAVAILABLE, plugins.STATE_NOT_PROBED],
                        "description": "'available' (core imported cleanly), 'unavailable' (core failed to import; see reason) or 'not_probed' (probe_plugins was false).",
                    },
                    "reason": {"type": ["string", "null"], "description": "Why the core is unavailable (the import error); null when available or not probed."},
                    "tools": {"type": "integer", "minimum": 0, "description": "Number of this server's tools that belong to the plugin."},
                },
            },
        },
        "tools": {
            "type": "object",
            "required": sorted(_PAGE_KEYS),
            "properties": {
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["name", "exposed_name", "plugin", "requirement", "title", "available",
                                     "bn_sources", "inputs"],
                        "properties": {
                            "name": {"type": "string", "description": "Canonical tool name '<plugin-id>.<verb>' (such as pe-triage.scan); call the tool by this or its exposed_name."},
                            "exposed_name": {"type": "string", "description": "The tool name as exposed to MCP clients: the canonical name, or its underscore alias (pe-triage__scan) when tool_name_style is 'underscore'."},
                            "plugin": {"type": "string", "description": "The plugin id the tool belongs to ('orchestrator' for the built-in and meta-tools)."},
                            "requirement": {"enum": list(REQUIREMENTS), "description": "What the tool needs: 'raw_bytes' (a file path), 'bn_analysis' (Binary Ninja data in `analysis`) or 'none'. See top-level `requirements` for the full text."},
                            "title": {"type": "string", "description": "One-line human title of the tool."},
                            "available": {"type": ["boolean", "null"], "description": "Whether the tool's plugin core is available on this host: true/false, or null when not probed (probe_plugins was false)."},
                            "bn_sources": {"type": "array", "items": {"type": "string"}, "description": "For bn_analysis tools, the Binary Ninja MCP tools that can supply the `analysis` data; empty for other tools."},
                            "description": {"type": "string", "description": "The tool's full description; present unless include_descriptions was false."},
                            "inputs": _INPUTS_SCHEMA,
                        },
                    },
                }
            },
        },
    },
}

LIST_CAPABILITIES_TOOL = define_tool(
    name=LIST_CAPABILITIES,
    title="List every capability of the suite",
    description=(
        "List the full tool catalogue for planning: every tool with its plugin, requirement (raw_bytes: pass a "
        "file path; bn_analysis: pass data from Binary Ninja, from the listed bn_sources; none: arguments only), "
        "title, description, whether it can run on this host, and a summary of its inputs (each argument's type, "
        "whether it is required, its default and allowed values; for bn_analysis tools the fields of `analysis`). "
        "Also reports which plugin cores are available or unavailable here (and why) and the file access mode. "
        "Start here, then call the tools directly or combine them with orchestrator.run_pipeline."
    ),
    requirement=NONE,
    input_schema=object_schema(
        {
            "probe_plugins": {
                "type": "boolean",
                "default": True,
                "description": "Import every plugin core to verify that it is available (true, the default) or "
                "only report what is already known without importing anything (false: availability may be null).",
            },
            "requirement": {
                "type": "string",
                "enum": list(REQUIREMENTS),
                "description": "Only list tools with this requirement.",
            },
            "plugin": {
                "type": "string",
                "pattern": "^[a-z][a-z0-9-]{0,63}$",
                "description": "Only list the tools of this plugin id (for example 'pe-triage' or 'orchestrator').",
            },
            "available_only": {
                "type": "boolean",
                "default": False,
                "description": "Only list tools whose plugin core is available on this host.",
            },
            "include_descriptions": {
                "type": "boolean",
                "default": True,
                "description": "Include each tool's full description (true, the default); false gives a shorter "
                "catalogue.",
            },
            "offset": offset_schema("Index of the first tool to return."),
            "limit": limit_schema(250, 1000, "Most tools to return (default 250: the whole catalogue)."),
        }
    ),
    impl=_capabilities,
    data_schema=_CAPABILITIES_DATA,
)


# ---------------------------------------------------------------------------
# orchestrator.analyze: the aggregation
# ---------------------------------------------------------------------------

#: Order of finding kinds in the report.
_KINDS = (
    "format", "container", "toolchain", "packer", "installer", "driver", "anomaly", "anti_analysis",
    "syscall_stub", "risky_import", "library", "ioc", "high_entropy_region", "com_guid", "detection",
)
_KIND_ORDER = {kind: index for index, kind in enumerate(_KINDS)}
_DETECTION_KINDS = {"compiler": "toolchain", "linker": "toolchain", "runtime": "toolchain", "packer": "packer",
                    "protector": "packer", "cryptor": "packer", "installer": "installer"}


def _severity(value: Any) -> Optional[str]:
    """A severity label (``info`` .. ``critical``) from a label or a 1-5 level."""
    if isinstance(value, str) and value.lower() in _SEVERITIES:
        return value.lower()
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= len(_SEVERITIES):
        return _SEVERITIES[value - 1]
    return None


def _rank(severity: Optional[str]) -> int:
    return _SEVERITIES.index(severity) if severity in _SEVERITIES else -1


def _number(value: Any) -> Optional[float]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return None


def _count(value: Any, fallback: int = 0) -> int:
    """``value`` when it is a non-negative integer, else ``fallback``."""
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return fallback


def _texts(value: Any) -> List[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _offset_text(value: Any) -> str:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return f"0x{value:x}"
    return str(value)


def _items(value: Any) -> List[Any]:
    """The items of a page object or a plain list (anything else: none)."""
    if isinstance(value, Mapping):
        value = value.get("items")
    return [item for item in value if isinstance(item, Mapping)] if isinstance(value, list) else []


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


class _Aggregate:
    """Findings (deduplicated by kind and normalized name, with every reporting tool) and facts."""

    def __init__(self) -> None:
        self.findings: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.facts: Dict[str, Any] = {}

    def add(
        self,
        source: str,
        kind: str,
        name: Any,
        *,
        detail: Any = None,
        severity: Any = None,
        confidence: Any = None,
    ) -> None:
        text = clip_text(str(name).strip(), 300) if name is not None else ""
        key = _NAME_KEY.sub(" ", text.casefold()).strip()
        if not key:
            return
        entry = self.findings.get((kind, key))
        if entry is None:
            entry = self.findings[(kind, key)] = {
                "kind": kind, "name": text, "detail": None, "severity": None, "confidence": None, "sources": [],
            }
        if source not in entry["sources"]:
            entry["sources"].append(source)
        if entry["detail"] is None and detail is not None and str(detail).strip():
            entry["detail"] = clip_text(str(detail).strip(), 300)
        label = _severity(severity)
        if _rank(label) > _rank(entry["severity"]):
            entry["severity"] = label
        number = _number(confidence)
        if number is not None and (entry["confidence"] is None or number > entry["confidence"]):
            entry["confidence"] = number

    def of_kind(self, kind: str) -> List[Dict[str, Any]]:
        return [entry for entry in self.sorted() if entry["kind"] == kind]

    def sorted(self) -> List[Dict[str, Any]]:
        def order(entry: Dict[str, Any]) -> Tuple[Any, ...]:
            confidence = entry["confidence"] if entry["confidence"] is not None else -1.0
            return (_KIND_ORDER.get(entry["kind"], len(_KINDS)), -_rank(entry["severity"]), -confidence,
                    entry["name"].lower())

        return sorted(self.findings.values(), key=order)


def _detections(tool: str, items: Any, agg: _Aggregate) -> None:
    for item in _items(items):
        category = str(item.get("category") or "").lower()
        kind = _DETECTION_KINDS.get(category, "detection")
        evidence = _texts(item.get("evidence"))
        agg.add(tool, kind, item.get("name"), detail=evidence[0] if evidence else category or None,
                confidence=item.get("confidence"))


def _x_container(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    detected = bool(data.get("detected"))
    agg.facts["container"] = {"detected": detected, "format": data.get("format")}
    if detected:
        agg.add(tool, "container", data.get("format"), detail=data.get("message"))


def _x_header(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    header = _mapping(data.get("header"))
    agg.facts["header"] = {key: header.get(key) for key in
                           ("format", "description", "machine", "bits", "image_type", "subsystem", "entry", "dotnet")}
    agg.add(tool, "format", header.get("description"))
    if header.get("dotnet"):
        agg.add(tool, "toolchain", ".NET", detail="managed (CLR) image")


def _x_entropy(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    summary = _mapping(data.get("summary"))
    agg.facts["high_entropy"] = {"regions": summary.get("regions"), "fraction": summary.get("high_entropy_fraction")}
    for item in _items(data.get("regions")):
        verdict = _mapping(item.get("randomness")).get("verdict")
        name = f"file offset {_offset_text(item.get('file_offset'))} ({item.get('length')} bytes)"
        agg.add(tool, "high_entropy_region", name, detail=verdict)


def _x_pe_triage(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    anomalies = _mapping(data.get("anomalies"))
    pe = _mapping(data.get("pe"))
    agg.facts["pe_triage"] = {
        "score": data.get("score"),
        "anomalies": anomalies.get("total"),
        "machine": pe.get("machine"),
        "dll": pe.get("dll"),
        "subsystem": pe.get("subsystem"),
        "dotnet": pe.get("dotnet"),
    }
    for item in _items(anomalies):
        agg.add(tool, "anomaly", item.get("name"), detail=item.get("detail"), severity=item.get("severity"))
    _detections(tool, data.get("detections"), agg)
    if pe.get("dotnet"):
        agg.add(tool, "toolchain", ".NET", detail="managed (CLR) image")


def _packed(tool: str, value: Any, agg: _Aggregate) -> None:
    """Record a packer check's verdict in the ``packed`` fact (tool -> bool)."""
    verdicts = agg.facts.setdefault("packed", {})
    verdicts[tool] = bool(value)


def _x_imports(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    agg.facts["imports"] = {
        "dlls": data.get("dll_count"),
        "functions": data.get("function_count"),
        "delay_dlls": data.get("delay_dll_count"),
        "imphash": data.get("imphash"),
    }


def _x_rich(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    agg.facts["rich_header"] = {"found": bool(data.get("found")), "checksum_valid": data.get("checksum_valid"),
                                "richhash": data.get("richhash")}
    if data.get("found") and data.get("checksum_valid") is False:
        agg.add(tool, "anomaly", "rich_header_checksum_mismatch", severity="medium",
                detail="the Rich header checksum does not match its contents (edited or forged header)")


def _x_exceptions(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    summary = _mapping(data.get("summary"))
    agg.facts["exception_handling"] = {
        "regions": summary.get("regions"),
        "by_kind": copy.deepcopy(summary.get("by_kind")),
        "handler_routines": len(_items(data.get("handler_routines"))),
    }


def _x_driver(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    driver = _mapping(data.get("driver"))
    risk = _mapping(data.get("import_risk"))
    agg.facts["driver"] = {"kernel": bool(driver.get("kernel")), "model": driver.get("model"),
                           "import_risk": risk.get("level")}
    if driver.get("kernel"):
        reasons = _texts(driver.get("reasons"))
        agg.add(tool, "driver", f"kernel-mode driver ({driver.get('model')})", detail=reasons[0] if reasons else None)
    for item in _items(risk.get("findings")):
        agg.add(tool, "risky_import", item.get("title"), detail=item.get("detail"), severity=item.get("severity"))


def _x_upx(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    _packed(tool, data.get("packed"), agg)
    if data.get("packed"):
        confidence = _number(data.get("confidence"))
        agg.add(tool, "packer", "UPX", detail=data.get("summary"),
                confidence=confidence / 100.0 if confidence is not None else None)


def _x_libraries(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    matches = _mapping(data.get("matches"))
    agg.facts["libraries"] = matches.get("total")
    for item in _items(matches):
        version = item.get("version")
        name = f"{item.get('name')} {version}" if version else item.get("name")
        agg.add(tool, "library", name, detail=item.get("category"), confidence=item.get("confidence"))


def _x_anti_analysis(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    summary = _mapping(data.get("summary"))
    agg.facts["anti_analysis"] = {"detections": summary.get("total"),
                                  "by_category": copy.deepcopy(summary.get("by_category"))}
    for item in _items(data.get("by_rule")):
        count = item.get("count")
        agg.add(tool, "anti_analysis", item.get("rule_name") or item.get("rule_id"),
                detail=f"{item.get('category')}: {count} match(es)" if count is not None else item.get("category"),
                severity=item.get("severity"), confidence=item.get("max_confidence"))


def _x_syscalls(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    summary = _mapping(data.get("summary"))
    agg.facts["syscall_stubs"] = summary.get("findings")
    for item in _items(data.get("findings")):
        name = item.get("name") or f"SSN {item.get('ssn')}"
        agg.add(tool, "syscall_stub", f"{name} at {item.get('address')}", detail=item.get("kind"),
                confidence=item.get("confidence"))


def _x_guids(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    counts = _mapping(data.get("counts"))
    agg.facts["com_guids"] = {"total": counts.get("total"), "by_kind": copy.deepcopy(counts.get("by_kind"))}
    for item in _items(data.get("matches")):
        if item.get("symbol"):
            agg.add(tool, "com_guid", item.get("symbol"), detail=f"{item.get('kind')} {item.get('guid')}")


def _x_go(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    agg.facts["go"] = {"detected": bool(data.get("is_go")), "version": data.get("go_version")}
    if data.get("is_go"):
        agg.add(tool, "toolchain", "Go", detail=data.get("go_version"))


def _x_runtimes(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    runtimes = _texts(data.get("runtimes"))
    agg.facts["runtimes"] = runtimes
    for runtime in runtimes:
        agg.add(tool, "toolchain", {"go": "Go", "rust": "Rust"}.get(runtime, runtime))


def _x_identity(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    codeview = _mapping(data.get("codeview"))
    agg.facts["debug_identity"] = {
        "matchable": data.get("matchable"),
        "codeview_guid": codeview.get("guid"),
        "symbol_server_key": codeview.get("symbol_server_key"),
        "build_id": data.get("gdb_build_id"),
    }


def _x_strings(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    strings = _mapping(data.get("strings"))
    agg.facts["structured_strings"] = {"total": strings.get("total"),
                                       "by_kind": copy.deepcopy(data.get("kind_counts"))}


def _x_iocs(tool: str, data: Mapping[str, Any], agg: _Aggregate) -> None:
    counts = _mapping(data.get("counts"))
    agg.facts["iocs"] = {"total": data.get("total"),
                         "by_type": {key: value for key, value in counts.items() if value}}
    for item in _items(data.get("iocs")):
        agg.add(tool, "ioc", f"{item.get('type')}: {item.get('value')}", detail=item.get("defanged"),
                confidence=item.get("confidence"))


Extractor = Callable[[str, Mapping[str, Any], _Aggregate], None]
_EXECUTABLES = frozenset({FORMAT_PE, FORMAT_ELF, FORMAT_MACHO})
_NON_EMPTY = frozenset(FORMATS) - {FORMAT_EMPTY}
_ALL_FORMATS = frozenset(FORMATS)


@dataclass(frozen=True)
class Probe:
    """One tool of the analysis battery: when it applies, what it is passed and how its result is summarised."""

    tool: str
    category: str
    formats: FrozenSet[str]
    extract: Extractor
    arguments: Mapping[str, Any] = field(default_factory=dict)
    limit: Optional[int] = None

    def applies_to(self, file_format: str) -> bool:
        return file_format in self.formats

    def build_arguments(self, spec: ToolSpec, path: str, limit: int, now: Optional[int]) -> Dict[str, Any]:
        """The probe's arguments for ``spec``: the path, its fixed arguments, a page size and the pinned time."""
        properties = spec.input_schema["properties"]
        arguments: Dict[str, Any] = {PATH_ARGUMENT: path}
        arguments.update(copy.deepcopy(dict(self.arguments)))
        if "limit" in properties:
            wanted = min(limit, self.limit) if self.limit is not None else limit
            maximum = properties["limit"].get("maximum")
            arguments["limit"] = min(wanted, maximum) if isinstance(maximum, int) else wanted
        if now is not None and "now" in properties:
            arguments["now"] = now
        return arguments


#: The analysis battery, in report order: read-only raw_bytes tools that need nothing but the file.
BATTERY: Tuple[Probe, ...] = (
    Probe("container-pack.identify", "format", _ALL_FORMATS, _x_container),
    Probe("byte-atlas.find_regions", "format", _NON_EMPTY, _x_entropy),
    Probe("symbol-exporter.identify", "format", _EXECUTABLES, _x_identity),
    Probe("entry-finder.parse_header", "entry", _EXECUTABLES, _x_header),
    Probe("entry-finder.identify_runtimes", "entry", _NON_EMPTY, _x_runtimes),
    Probe("pe-triage.scan", "triage", frozenset({FORMAT_PE}), _x_pe_triage),
    Probe("pe-triage.list_imports", "pe", frozenset({FORMAT_PE}), _x_imports),
    Probe("pe-triage.parse_rich_header", "pe", frozenset({FORMAT_PE, FORMAT_MZ}), _x_rich),
    Probe("driver-triage.scan", "pe", frozenset({FORMAT_PE}), _x_driver, limit=10),
    Probe("exception-flow.scan", "exception", frozenset({FORMAT_PE, FORMAT_ELF}), _x_exceptions),
    Probe("upx-unpacker.identify_packer", "signature", _NON_EMPTY, _x_upx),
    Probe("go-recover.identify", "signature", _NON_EMPTY, _x_go),
    Probe("lib-fingerprint.scan", "signature", _NON_EMPTY, _x_libraries),
    Probe("anti-analysis-seeker.scan", "signature", _NON_EMPTY, _x_anti_analysis, arguments={"min_severity": 2}),
    Probe("syscall-resolver.scan", "signature", frozenset({FORMAT_PE}), _x_syscalls),
    Probe("com-guid-resolver.find_guids", "signature", _NON_EMPTY, _x_guids),
    Probe("string-recognizers.scan", "strings", _NON_EMPTY, _x_strings),
    Probe("ioc-harvester.scan", "ioc", _ALL_FORMATS, _x_iocs),
)
_CATEGORIES = ("format", "triage", "pe", "signature", "strings", "ioc", "entry", "exception")

#: Follow-up tools suggested by the synthesis: (finding kind or fact, tool, reason).
_FOLLOW_UPS = (
    ("packer:UPX", "upx-unpacker.unpack", "UPX packing was detected; it reports whether and how the image unpacks "
                                          "(nothing is written to disk)"),
    ("toolchain:Go", "go-recover.scan", "Go metadata was found; it recovers functions, types and build information"),
    ("driver", "driver-triage.find_ioctl_tables", "the file is a kernel-mode driver; it locates IOCTL dispatch tables"),
    ("container", "container-pack.list_entries", "the file is a container; it lists the members"),
    ("high_entropy_region", "byte-atlas.compute_entropy", "high-entropy regions suggest packed or encrypted data; it "
                                                          "maps the entropy across the file"),
)


def _record(probe: Probe, status: str, *, reason: Optional[str] = None,
            envelope: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {
        "tool": probe.tool,
        "category": probe.category,
        "status": status,
        "reason": reason,
        "error": _error_of(envelope) if envelope is not None else None,
        "truncated": bool(envelope["meta"].get("truncated")) if envelope is not None else False,
        "envelope": envelope,
    }


def _suggestions(agg: _Aggregate, records: Sequence[Dict[str, Any]], registry: Any) -> List[Dict[str, str]]:
    found = {entry["kind"] for entry in agg.findings.values()}
    found.update(f"{entry['kind']}:{entry['name']}" for entry in agg.findings.values())
    suggestions: List[Dict[str, str]] = []
    for trigger, tool, reason in _FOLLOW_UPS:
        if trigger in found and registry.resolve(tool) is not None:
            suggestions.append({"tool": tool, "reason": reason})
    for record in records:
        if record["status"] == _STATUS_OK and record["truncated"]:
            suggestions.append({"tool": record["tool"], "reason": "its result here is one page; call it directly with "
                                                                  "offset/limit for the rest"})
    if any(spec.requirement == BN_ANALYSIS for spec in registry.list_tools()):
        suggestions.append({
            "tool": LIST_CAPABILITIES,
            "reason": "code-level analysis (call graphs, cross-references, IL) needs bn_analysis tools fed with data "
                      "from a Binary Ninja MCP server; list them with requirement=bn_analysis",
        })
    return suggestions[:MAX_SUGGESTIONS]


def _names(entries: Sequence[Dict[str, Any]], limit: int = 5) -> str:
    """Up to ``limit`` finding names; a short detail (a version) is shown, long evidence is not."""
    shown = []
    for entry in entries[:limit]:
        detail = entry["detail"]
        short = detail is not None and len(detail) <= _SHORT_DETAIL_CHARS
        shown.append(entry["name"] + (f" ({detail})" if short else ""))
    more = len(entries) - limit
    return ", ".join(shown) + (f" and {more} more" if more > 0 else "")


def _format_label(binary: LoadedBinary) -> str:
    """``pe data (x86_64, 64-bit)``: the loader's own header facts, when no tool described the format."""
    details = binary.format_details
    parts = [str(details["machine"])] if details.get("machine") else []
    if details.get("bits"):
        parts.append(f"{details['bits']}-bit")
    if details.get("dll"):
        parts.append("DLL")
    return f"{binary.format} data" + (f" ({', '.join(parts)})" if parts else "")


def _summary_lines(binary: LoadedBinary, agg: _Aggregate, records: Sequence[Dict[str, Any]]) -> List[str]:
    facts = agg.facts
    if binary.format == FORMAT_EMPTY:
        return [f"{binary.name} is empty (0 bytes); there is nothing to analyse."]
    header = _mapping(facts.get("header"))
    description = header.get("description") or _format_label(binary)
    lines = [f"{binary.name}: {description}; {binary.size} bytes; SHA-256 {binary.sha256}."]
    toolchain = agg.of_kind("toolchain")
    if toolchain:
        lines.append(f"Toolchain: {_names(toolchain)}.")
    packers = agg.of_kind("packer")
    verdicts = _mapping(facts.get("packed"))
    if packers:
        sources = sorted({source for entry in packers for source in entry["sources"]})
        lines.append(f"Packed or protected: {_names(packers)} (reported by {', '.join(sources)}).")
    elif any(verdicts.values()):
        lines.append("The file looks packed, but no known packer was identified.")
    elif verdicts:
        lines.append("No UPX packing was detected; other packers are not identified by signature (see the anomalies "
                     "for signs of packing).")
    installers = agg.of_kind("installer")
    if installers:
        lines.append(f"Installer: {_names(installers)}.")
    container = _mapping(facts.get("container"))
    if container.get("detected"):
        lines.append(f"Container format: {container.get('format')}.")
    driver = _mapping(facts.get("driver"))
    if driver.get("kernel"):
        lines.append(f"Kernel-mode driver ({driver.get('model')}); import risk {driver.get('import_risk')}.")
    triage = _mapping(facts.get("pe_triage"))
    if triage.get("score") is not None:
        anomalies = agg.of_kind("anomaly")
        worst = anomalies[0]["severity"] if anomalies else None
        count = _count(triage.get("anomalies"), len(anomalies))
        text = f"PE anomaly score {triage['score']}/100 with {_plural(count, 'anomaly', 'anomalies')}"
        lines.append(text + (f" (highest severity: {worst})." if worst else "."))
    anti = agg.of_kind("anti_analysis")
    if anti:
        serious = [entry for entry in anti if _rank(entry["severity"]) >= _rank("medium")]
        text = f"Anti-analysis indicators: {_plural(len(anti), 'rule')} matched"
        lines.append(text + (f", of medium or higher severity: {_names(serious)}." if serious else "."))
    stubs = agg.of_kind("syscall_stub")
    if stubs:
        lines.append(f"Direct system-call stubs: {_plural(_count(facts.get('syscall_stubs'), len(stubs)), 'stub')}.")
    libraries = agg.of_kind("library")
    if libraries:
        lines.append(f"Statically linked code: {_names(libraries)}.")
    iocs = _mapping(facts.get("iocs"))
    if _count(iocs.get("total")):
        by_type = ", ".join(f"{count} {kind}" for kind, count in sorted(_mapping(iocs.get("by_type")).items()))
        lines.append(f"IoC candidates: {iocs['total']} ({by_type}).")
    entropy = _mapping(facts.get("high_entropy"))
    fraction = _number(entropy.get("fraction"))
    if _count(entropy.get("regions")) and fraction is not None:
        lines.append(f"High-entropy data: {_plural(entropy['regions'], 'region')} covering "
                     f"{fraction * 100:.1f}% of the file.")
    exceptions = _mapping(facts.get("exception_handling"))
    if _count(exceptions.get("regions")):
        lines.append(f"Exception handling: {_plural(exceptions['regions'], 'protected region')}, "
                     f"{_plural(_count(exceptions.get('handler_routines')), 'handler routine')}.")
    failed = [record for record in records if record["status"] == _STATUS_FAILED]
    if failed:
        by_code: Dict[str, List[str]] = {}
        for record in failed:
            code = record["error"]["code"] if record["error"] else "internal_error"
            by_code.setdefault(code, []).append(record["tool"])
        groups = []
        for code, tools in sorted(by_code.items()):
            more = len(tools) - 5
            groups.append(f"{code}: {', '.join(tools[:5])}" + (f" and {more} more" if more > 0 else ""))
        lines.append(f"{_plural(len(failed), 'tool')} failed ({'; '.join(groups)}).")
    skipped = [record for record in records if record["status"] == _STATUS_NOT_APPLICABLE]
    if skipped:
        lines.append(f"{_plural(len(skipped), 'tool')} did not apply to {binary.format} data.")
    return lines[:MAX_SUMMARY_LINES]


# ---------------------------------------------------------------------------
# orchestrator.analyze: the tool
# ---------------------------------------------------------------------------

def _analyze(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    registry = _registry(ctx)
    binary = ctx.binary
    wanted = set(args.get("tools") or [probe.tool for probe in BATTERY])
    preloaded = {binary.path: binary}
    limits = _step_limits(ctx, _ANALYZE_LIST_ITEMS, _ANALYZE_STRING_CHARS)
    agg = _Aggregate()
    records: List[Dict[str, Any]] = []
    warnings: List[str] = []
    out_of_time = 0
    for probe in BATTERY:
        if probe.tool not in wanted:
            continue
        spec = registry.get(probe.tool)
        if spec is None:
            records.append(_record(probe, _STATUS_SKIPPED, reason="the tool is not registered in this server"))
            continue
        if not probe.applies_to(binary.format):
            records.append(_record(probe, _STATUS_NOT_APPLICABLE, reason=f"it does not apply to {binary.format} data"))
            continue
        if ctx.cancel_event.is_set():
            raise CallCancelledError(f"{ctx.tool} was cancelled")
        if ctx.remaining_s() <= 0:
            out_of_time += 1
            records.append(_record(probe, _STATUS_SKIPPED, reason="the time budget of the call ran out"))
            continue
        arguments = probe.build_arguments(spec, binary.path, args["limit"], args.get("now"))
        envelope = _dispatch_step(ctx, registry, probe.tool, arguments, budget_s=args["step_timeout_s"],
                                  preloaded=preloaded, limits=limits)
        error = _error_of(envelope)
        if error is not None and error["code"] == "unsupported_binary":
            records.append(_record(probe, _STATUS_NOT_APPLICABLE, reason=error["message"], envelope=envelope))
            continue
        records.append(_record(probe, _STATUS_OK if envelope["ok"] else _STATUS_FAILED, envelope=envelope))
        if envelope["ok"]:
            try:
                probe.extract(probe.tool, _mapping(envelope["data"]), agg)
            except Exception as exc:  # the step's data did not have the expected shape; keep its envelope only
                _log.warning("could not summarise %s: %s", probe.tool, exc, exc_info=True)
                warnings.append(f"the result of {probe.tool} could not be summarised ({type(exc).__name__}); its "
                                "envelope is in the report")
    if out_of_time:
        ctx.mark_truncated(f"the time budget ran out; {_plural(out_of_time, 'tool was', 'tools were')} not run")
    failed = [record for record in records if record["status"] == _STATUS_FAILED]
    if failed:
        warnings.append(f"{_plural(len(failed), 'tool')} of the battery failed; see errors (the other results are "
                        "unaffected)")
    findings = agg.sorted()
    counts = {status: sum(1 for record in records if record["status"] == status) for status in _ANALYZE_STATUSES}
    try:
        synthesis = {
            "summary": _summary_lines(binary, agg, records),
            "facts": agg.facts,
            "suggested_next": _suggestions(agg, records, registry),
        }
    except Exception as exc:  # a defect in the synthesis must not cost the caller the tools' results
        _log.error("the synthesis of %s failed: %s", binary.name, exc, exc_info=True)
        warnings.append(f"the synthesis could not be built ({type(exc).__name__}); the findings and every tool's "
                        "envelope are complete")
        synthesis = {"summary": [], "facts": {}, "suggested_next": []}
    data: Dict[str, Any] = {
        "file": _file_identity(binary),
        "battery": dict(planned=len(records), ran=sum(1 for record in records if record["envelope"] is not None),
                        **counts),
        "synthesis": synthesis,
        "findings": {"total": len(findings), "returned": 0, "items": []},
        "errors": [
            {"tool": record["tool"], "code": record["error"]["code"],
             "message": clip_text(record["error"]["message"], _OVERVIEW_MESSAGE_CHARS)}
            for record in failed if record["error"]
        ],
        "steps": records,
    }
    budget = _budget(ctx)
    kept = findings[:MAX_FINDINGS]
    # Findings may use at most a third of the budget; the rest is for the step envelopes, compacted if needed.
    while kept and _size(kept) > budget // 3:
        kept = kept[: len(kept) // 2]
    data["findings"] = {"total": len(findings), "returned": len(kept), "items": kept}
    if len(kept) < len(findings):
        ctx.mark_truncated(f"{_plural(len(findings) - len(kept), 'finding')} beyond the first {len(kept)} were "
                           "omitted")
    _, compacted = _fit_steps(records, _size(data), budget)
    if compacted:
        ctx.mark_truncated(f"the results of {_plural(compacted, 'tool')} were compacted to fit the response limit "
                           "(BN_ORCH_MAX_RESPONSE_BYTES); call those tools directly for their full results")
    return ToolResult(data, warnings=warnings)


_FINDING_SCHEMA = {
    "type": "object",
    "required": ["kind", "name", "detail", "severity", "confidence", "sources"],
    "additionalProperties": False,
    "properties": {
        "kind": {"enum": list(_KINDS), "description": "The kind of finding (format, toolchain, packer, anomaly, ioc, library, ...); findings are grouped and ordered by this."},
        "name": {"type": "string", "minLength": 1, "description": "The finding's name (such as the packer name, the anomaly name or the IoC value)."},
        "detail": {"type": ["string", "null"], "description": "One short evidence string or version for the finding; null when the reporting tools gave none."},
        "severity": {"enum": list(_SEVERITIES) + [None], "description": "Highest severity any reporting tool assigned (info, low, medium, high or critical); null when none did."},
        "confidence": {
            "type": ["number", "null"],
            "description": "Confidence the reporting tool assigned, or null when it gave none. The scale is not "
            "uniform across sources: most tools pass their own value through (commonly 0 to 100), while the UPX "
            "packer check reports 0 to 1; compare values only within the same source tool.",
        },
        "sources": {"type": "array", "minItems": 1, "items": {"type": "string"}, "description": "Canonical names of the battery tools that reported this finding (at least one)."},
    },
}

_ERROR_SCHEMA = {
    "description": "The step's error when it failed, else null.",
    "anyOf": [
        {"type": "null"},
        {"type": "object", "required": ["code", "message"],
         "properties": {"code": {"type": "string", "description": "The orchestrator error code (such as invalid_input, access_denied, unsupported_binary, plugin_unavailable, internal_error)."},
                        "message": {"type": "string", "description": "A short human-readable explanation of the failure (clipped)."}}},
    ],
}

_COMPACTED_SCHEMA = {
    "enum": ["summary", "omitted", "dropped"],
    "description": "Present only when this step's result was shrunk to fit the response limit: 'summary' (its data "
    "was reduced to a structural summary), 'omitted' (its data was dropped) or 'dropped' (its whole envelope was "
    "removed). Run the tool alone for its full result.",
}

#: ``synthesis.facts``: one key per topic, each present only when the probe that produces it ran and returned
#: usable data, so every key is optional.  The object stays open (a new probe may add a fact).
_FACTS_SCHEMA = {
    "type": "object",
    "description": (
        "Key facts gathered from the battery, one key per topic. A key is present only when the probe that "
        "produces it ran and reported usable data, so treat every key as optional."
    ),
    "properties": {
        "header": {"type": "object", "description": "Parsed header facts: format, description, machine, bits, image_type, subsystem, entry and dotnet (a value is null when the parser did not report it)."},
        "container": {"type": "object", "description": "Archive/container detection: detected (bool) and format (the container name, or null)."},
        "high_entropy": {"type": "object", "description": "High-entropy summary: regions (count) and fraction (0..1 of the file covered)."},
        "debug_identity": {"type": "object", "description": "Debug identity for symbol lookup: matchable, codeview_guid, symbol_server_key and build_id (each null when absent)."},
        "runtimes": {"type": "array", "items": {"type": "string"}, "description": "Language runtimes detected at the entry point (such as go, rust)."},
        "pe_triage": {"type": "object", "description": "PE triage summary: score (0..100), anomalies (count), machine, dll, subsystem and dotnet."},
        "imports": {"type": "object", "description": "PE import summary: dlls, functions and delay_dlls (counts) and imphash (the import hash, or null)."},
        "rich_header": {"type": "object", "description": "PE Rich header: found (bool), checksum_valid (bool or null) and richhash (or null)."},
        "driver": {"type": "object", "description": "Driver facts: kernel (bool), model (the driver model) and import_risk (the risk level)."},
        "exception_handling": {"type": "object", "description": "Exception handling: regions (count), by_kind (count per handler kind) and handler_routines (count)."},
        "packed": {"type": "object", "additionalProperties": {"type": "boolean"}, "description": "Packer-check verdicts: each key is a tool name, each value whether that tool judged the file packed."},
        "go": {"type": "object", "description": "Go detection: detected (bool) and version (the Go version, or null)."},
        "libraries": {"type": ["integer", "null"], "description": "Number of statically-linked libraries fingerprinted, or null when the probe did not run."},
        "anti_analysis": {"type": "object", "description": "Anti-analysis summary: detections (count) and by_category (count per category)."},
        "syscall_stubs": {"type": ["integer", "null"], "description": "Number of direct system-call stubs found, or null when the probe did not run."},
        "com_guids": {"type": "object", "description": "COM GUID summary: total (count) and by_kind (count per GUID kind)."},
        "structured_strings": {"type": "object", "description": "Structured-string summary: total (count) and by_kind (count per string kind)."},
        "iocs": {"type": "object", "description": "IoC summary: total (count) and by_type (count per IoC type)."},
    },
}

_ANALYZE_DATA = {
    "type": "object",
    "required": ["file", "battery", "synthesis", "findings", "errors", "steps"],
    "additionalProperties": False,
    "properties": {
        "file": {
            "type": "object",
            "required": ["name", "path", "size", "format", "format_details", "md5", "sha1", "sha256"],
            "properties": {
                "format": {"enum": list(FORMATS), "description": "Container format detected from the header."},
                "size": {"type": "integer", "minimum": 0, "description": "File size in bytes."},
                "format_details": _FORMAT_DETAILS_SCHEMA,
            },
        },
        "battery": {
            "type": "object",
            "required": ["planned", "ran"] + list(_ANALYZE_STATUSES),
            "additionalProperties": {"type": "integer", "minimum": 0},
        },
        "synthesis": {
            "type": "object",
            "required": ["summary", "facts", "suggested_next"],
            "properties": {
                "summary": {"type": "array", "maxItems": MAX_SUMMARY_LINES, "items": {"type": "string"}, "description": "A few human-readable sentences describing the file and the main findings."},
                "facts": _FACTS_SCHEMA,
                "suggested_next": {
                    "type": "array",
                    "maxItems": MAX_SUGGESTIONS,
                    "items": {
                        "type": "object",
                        "required": ["tool", "reason"],
                        "properties": {
                            "tool": {"type": "string", "description": "Canonical name of a tool worth calling next."},
                            "reason": {"type": "string", "description": "Why this tool is suggested, given what the battery found."},
                        },
                    },
                    "description": "Tools worth calling next (deeper follow-ups, paged results to continue, or bn_analysis tools for code-level analysis).",
                },
            },
        },
        "findings": {
            "type": "object",
            "required": ["total", "returned", "items"],
            "properties": {
                "total": {"type": "integer", "minimum": 0, "description": "Number of deduplicated findings before any were omitted to fit the response limit."},
                "returned": {"type": "integer", "minimum": 0, "description": "Number of findings in `items` (fewer than total when some were omitted)."},
                "items": {"type": "array", "maxItems": MAX_FINDINGS, "items": _FINDING_SCHEMA, "description": "The findings kept, ordered by kind then severity then confidence."},
            },
        },
        "errors": {
            "type": "array",
            "description": "One entry per failed battery tool (an overview; the full error is also in that tool's step).",
            "items": {
                "type": "object",
                "required": ["tool", "code", "message"],
                "properties": {
                    "tool": {"type": "string", "description": "Canonical name of the tool that failed."},
                    "code": {"type": "string", "description": "The orchestrator error code for the failure."},
                    "message": {"type": "string", "description": "A short human-readable explanation of the failure (clipped)."},
                },
            },
        },
        "steps": {
            "type": "array",
            "maxItems": len(BATTERY),
            "description": "One record per battery tool considered, in report order, each with its own result envelope.",
            "items": {
                "type": "object",
                "required": ["tool", "category", "status", "reason", "error", "truncated", "envelope"],
                "properties": {
                    "tool": {"type": "string", "description": "Canonical name of the battery tool."},
                    "category": {"enum": list(_CATEGORIES), "description": "The battery category the tool belongs to (format, triage, pe, signature, strings, ioc, entry or exception)."},
                    "status": {"enum": list(_ANALYZE_STATUSES), "description": "'ok' (ran and succeeded), 'failed' (ran and errored), 'not_applicable' (skipped for this file format) or 'skipped' (not registered, or the time budget ran out)."},
                    "reason": {"type": ["string", "null"], "description": "Why the tool was skipped or did not apply; null when it ran."},
                    "error": _ERROR_SCHEMA,
                    "truncated": {"type": "boolean", "description": "True when the tool marked its own result incomplete (call it directly with paging for the rest)."},
                    "envelope": {"type": ["object", "null"], "description": "The tool's full result envelope; its `data` follows that tool's own outputSchema. null when the tool did not run or its envelope was dropped to fit the response limit."},
                    "compacted": _COMPACTED_SCHEMA,
                },
            },
        },
    },
}

ANALYZE_TOOL = define_tool(
    name=ANALYZE,
    title="Analyze a file with the whole raw-bytes battery",
    description=(
        "Give a file a first, complete look in one call: run a curated battery of read-only raw_bytes tools "
        "(format and container identification, entropy regions, debug identity, entry point and runtimes, PE "
        "triage with its detections, imports, Rich header, driver triage, exception handling, UPX, Go, library "
        "fingerprints, anti-analysis signatures, system-call stubs, COM GUIDs, structured strings and IoCs) on "
        "one shared read of the file. Tools that do not apply to the file's format are skipped. Returns the file "
        "identity, a short synthesis (summary sentences, key facts, suggested next tools), deduplicated findings "
        "naming every tool that reported each one, the errors of tools that failed, and every tool's own "
        "envelope. A failing tool never stops the others."
    ),
    requirement=RAW_BYTES,
    input_schema=object_schema(
        {
            "path": dict(PATH_SCHEMA),
            "tools": {
                "type": "array",
                "minItems": 1,
                "maxItems": len(BATTERY),
                "uniqueItems": True,
                "items": {"enum": [probe.tool for probe in BATTERY]},
                "description": "Run only these tools of the battery (default: all that apply to the file).",
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_ANALYZE_LIMIT,
                "default": DEFAULT_ANALYZE_LIMIT,
                "description": f"Page size passed to the tools that page their results: most items each returns "
                f"(default {DEFAULT_ANALYZE_LIMIT}). Call a tool directly for further pages.",
            },
            "step_timeout_s": {
                "type": "number",
                "minimum": 0.1,
                "maximum": MAX_STEP_TIMEOUT_S,
                "default": DEFAULT_ANALYZE_STEP_TIMEOUT_S,
                "description": f"Time limit of each tool, in seconds (default {DEFAULT_ANALYZE_STEP_TIMEOUT_S:g}); "
                "the whole call also stays within its own time limit, and tools not started in time are reported "
                "as skipped.",
            },
            "now": {
                "type": "integer",
                "minimum": 0,
                "maximum": 9007199254740991,
                "description": "Reference time (Unix seconds) passed to tools that check timestamps; default: "
                "each tool's own (the current time). Pin it for reproducible reports.",
            },
        },
        ["path"],
    ),
    impl=_analyze,
    data_schema=_ANALYZE_DATA,
)


# ---------------------------------------------------------------------------
# orchestrator.run_pipeline
# ---------------------------------------------------------------------------

def _step_arguments(arguments: Mapping[str, Any], spec: Optional[ToolSpec], binary: Optional[LoadedBinary],
                    index: int) -> Dict[str, Any]:
    """A step's arguments with the shared file filled in (``$binary`` values, and a missing ``path``)."""
    out = copy.deepcopy(dict(arguments))
    for key, value in out.items():
        if value == BINARY_PLACEHOLDER:
            if binary is None:
                raise InputError(f"step {index}: the argument {key!r} refers to {BINARY_PLACEHOLDER}, but the "
                                 "pipeline has no binary_path")
            out[key] = binary.path
    if binary is not None and spec is not None and PATH_ARGUMENT in spec.input_schema["properties"]:
        out.setdefault(PATH_ARGUMENT, binary.path)
    return out


def _pipeline_record(index: int, tool: str, status: str, *, reason: Optional[str] = None,
                     envelope: Optional[Dict[str, Any]] = None,
                     error: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    return {
        "index": index,
        "tool": tool,
        "status": status,
        "reason": reason,
        "error": error if error is not None else (_error_of(envelope) if envelope is not None else None),
        "truncated": bool(envelope["meta"].get("truncated")) if envelope is not None else False,
        "envelope": envelope,
    }


def _pipeline(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    registry = _registry(ctx)
    binary = ctx.load(args["binary_path"]) if "binary_path" in args else None
    preloaded = {binary.path: binary} if binary is not None else None
    limits = _step_limits(ctx)
    budget = _budget(ctx)
    records: List[Dict[str, Any]] = []
    held = 0  # bytes of the step records kept so far; compacted as it goes so memory stays near the budget
    stopped: Optional[str] = None
    out_of_time = 0
    for index, step in enumerate(args["steps"]):
        name = step["tool"]
        if stopped is not None:
            records.append(_pipeline_record(index, name, _STATUS_SKIPPED, reason=stopped))
            continue
        if ctx.cancel_event.is_set():
            raise CallCancelledError(f"{ctx.tool} was cancelled")
        if ctx.remaining_s() <= 0:
            out_of_time += 1
            records.append(_pipeline_record(index, name, _STATUS_SKIPPED, reason="the time budget of the call ran out"))
            continue
        spec = registry.resolve(name)
        if spec is not None and spec.name in _COMPOSITE:
            error = InputError(f"{spec.name} runs other tools and cannot be a pipeline step; call it directly")
            records.append(_pipeline_record(index, name, _STATUS_FAILED, error=error.to_dict()))
        else:
            try:
                arguments = _step_arguments(step.get("arguments", {}), spec, binary, index)
            except InputError as exc:
                records.append(_pipeline_record(index, name, _STATUS_FAILED, error=exc.to_dict()))
            else:
                envelope = _dispatch_step(ctx, registry, name, arguments, budget_s=args.get("step_timeout_s"),
                                          preloaded=preloaded, limits=limits)
                records.append(_pipeline_record(index, name, _STATUS_OK if envelope["ok"] else _STATUS_FAILED,
                                                envelope=envelope))
                del envelope
        held += _size(records[-1])
        if held > budget:
            held, _ = _fit_steps(records, held, budget)
        if records[-1]["status"] == _STATUS_FAILED and args["stop_on_error"]:
            stopped = f"step {index} ({name}) failed and stop_on_error is set"
    if out_of_time:
        ctx.mark_truncated(f"the time budget ran out; {_plural(out_of_time, 'step was', 'steps were')} not run")
    counts = {status: sum(1 for record in records if record["status"] == status) for status in _PIPELINE_STATUSES}
    warnings = []
    if counts[_STATUS_FAILED]:
        failed = ", ".join(f"{record['index']} ({record['tool']}: {record['error']['code']})"
                           for record in records if record["status"] == _STATUS_FAILED and record["error"])
        warnings.append(f"{_plural(counts[_STATUS_FAILED], 'step')} failed: {failed}")
    data: Dict[str, Any] = {
        "binary": None if binary is None else {key: value for key, value in _file_identity(binary).items()
                                               if key in ("name", "path", "size", "format", "sha256")},
        "summary": dict(steps=len(records), **counts),
        "steps": records,
    }
    _fit_steps(records, _size(data), budget)
    compacted = sum(1 for record in records if "compacted" in record)
    if compacted:
        ctx.mark_truncated(f"the results of {_plural(compacted, 'step')} were compacted to fit the response limit "
                           "(BN_ORCH_MAX_RESPONSE_BYTES); run them alone for their full results")
    return ToolResult(data, warnings=warnings)


_PIPELINE_DATA = {
    "type": "object",
    "required": ["binary", "summary", "steps"],
    "additionalProperties": False,
    "properties": {
        "binary": {
            "description": "Identity of the shared file (null when the pipeline set no binary_path).",
            "anyOf": [
                {"type": "null"},
                {
                    "type": "object",
                    "required": ["name", "path", "size", "format", "sha256"],
                    "properties": {
                        "name": {"type": "string", "description": "The file's base name."},
                        "path": {"type": "string", "description": "The absolute path the file was read from."},
                        "size": {"type": "integer", "minimum": 0, "description": "File size in bytes."},
                        "format": {"enum": list(FORMATS), "description": "Container format detected from the header."},
                        "sha256": {"type": "string", "description": "Lower-case hex SHA-256 of the file's bytes."},
                    },
                },
            ],
        },
        "summary": {
            "type": "object",
            "required": ["steps"] + list(_PIPELINE_STATUSES),
            "additionalProperties": {"type": "integer", "minimum": 0},
            "description": "Step counts: 'steps' is the total; 'ok', 'failed' and 'skipped' count the step outcomes.",
        },
        "steps": {
            "type": "array",
            "maxItems": MAX_PIPELINE_STEPS,
            "description": "One record per requested step, in call order, each with its own result envelope.",
            "items": {
                "type": "object",
                "required": ["index", "tool", "status", "reason", "error", "truncated", "envelope"],
                "properties": {
                    "index": {"type": "integer", "minimum": 0, "description": "The step's zero-based position in the requested list."},
                    "tool": {"type": "string", "description": "The tool name the step requested (as given, canonical or underscore alias)."},
                    "status": {"enum": list(_PIPELINE_STATUSES), "description": "'ok' (ran and succeeded), 'failed' (ran and errored, or could not be dispatched) or 'skipped' (a prior step failed with stop_on_error, or the time budget ran out)."},
                    "reason": {"type": ["string", "null"], "description": "Why the step was skipped; null when it ran."},
                    "error": _ERROR_SCHEMA,
                    "truncated": {"type": "boolean", "description": "True when the invoked tool marked its own result incomplete (call it directly with paging for the rest)."},
                    "envelope": {"type": ["object", "null"], "description": "The invoked tool's full result envelope; its `data` follows that tool's own outputSchema. null when the step was skipped or its envelope was dropped to fit the response limit."},
                    "compacted": _COMPACTED_SCHEMA,
                },
            },
        },
    },
}

_STEP_SCHEMA = object_schema(
    {
        "tool": {
            "type": "string",
            "minLength": 1,
            "maxLength": 128,
            "description": "Name of the tool to run (canonical, such as pe-triage.scan, or its underscore alias).",
        },
        "arguments": {
            "type": "object",
            "default": {},
            "description": f"The tool's arguments. With binary_path set, a missing `path` is filled in with the "
            f"shared file, and any top-level value \"{BINARY_PLACEHOLDER}\" stands for it.",
        },
    },
    ["tool"],
    description="One tool call.",
)

RUN_PIPELINE_TOOL = define_tool(
    name=RUN_PIPELINE,
    title="Run several tools in order",
    description=(
        "Run an ordered list of tool calls in one request and return every step's envelope. With binary_path, "
        "the file is read once through the secure loader and shared: every step that takes `path` and omits it "
        "analyses that file (the same bytes for every step), and the value \"$binary\" stands for it in any "
        "top-level argument. Steps are isolated: a failing step is recorded with its error and the next steps "
        "still run, unless stop_on_error is set. orchestrator.analyze and orchestrator.run_pipeline cannot be "
        "steps."
    ),
    requirement=NONE,
    input_schema=object_schema(
        {
            "steps": {
                "type": "array",
                "minItems": 1,
                "maxItems": MAX_PIPELINE_STEPS,
                "items": _STEP_SCHEMA,
                "description": f"The tool calls to run, in order (at most {MAX_PIPELINE_STEPS}).",
            },
            "binary_path": {
                "type": "string",
                "minLength": 1,
                "maxLength": 4096,
                "description": "Absolute path of a file to read once and share with the steps (read, never "
                "executed; it must lie inside BN_ORCH_ALLOWED_ROOTS).",
            },
            "stop_on_error": {
                "type": "boolean",
                "default": False,
                "description": "Skip the remaining steps after the first failed step (default false: run all).",
            },
            "step_timeout_s": {
                "type": "number",
                "minimum": 0.1,
                "maximum": MAX_STEP_TIMEOUT_S,
                "description": "Time limit of each step, in seconds (default: whatever remains of the call's own "
                "time limit).",
            },
        },
        ["steps"],
    ),
    impl=_pipeline,
    data_schema=_PIPELINE_DATA,
)


#: The meta-tools, in catalogue order (discovered by the registry; see the module documentation).
TOOLS: List[ToolSpec] = [LIST_CAPABILITIES_TOOL, ANALYZE_TOOL, RUN_PIPELINE_TOOL]


def battery_tools() -> List[str]:
    """Names of the tools of the analysis battery, in report order."""
    return [probe.tool for probe in BATTERY]


def _check_battery(probes: Iterable[Probe]) -> None:
    """The battery is a fixed list of distinct tools with known categories (checked at import)."""
    names = [probe.tool for probe in probes]
    if len(set(names)) != len(names) or any(probe.category not in _CATEGORIES for probe in probes):
        raise InternalError("the analysis battery must list distinct tools with known categories")


_check_battery(BATTERY)
