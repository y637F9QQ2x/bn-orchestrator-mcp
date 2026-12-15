"""Built-in ``orchestrator.*`` tools: server status, the requirement catalog and file identification.

They exist independently of any plugin, so a fresh server always offers a
working catalogue: ``orchestrator.status`` explains why a plugin is
unavailable or file access is denied, ``orchestrator.catalog`` tells an
orchestrating model what each tool needs (and where ``bn_analysis`` data comes
from), and ``orchestrator.file_info`` identifies a file through the secure
loader (format, size, hashes) without returning its content.
"""

from __future__ import annotations

import importlib.metadata
import platform
import sys
from typing import Any, Dict, List

from . import SERVER_NAME, __version__, plugins
from .adapters.base import (
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    REQUIREMENT_HELP,
    REQUIREMENTS,
    CallContext,
    ToolSpec,
    define_tool,
    object_schema,
)
from .errors import InternalError
from .loader import FILE_ACCESS_DISABLED, FORMATS

__all__ = ["builtin_tools"]


def _registry(ctx: CallContext) -> Any:
    if ctx.registry is None:
        raise InternalError(f"{ctx.tool} must be called through the tool registry")
    return ctx.registry


def _sdk_version() -> str:
    try:
        return importlib.metadata.version("mcp")
    except importlib.metadata.PackageNotFoundError:  # pragma: no cover - mcp is a hard dependency
        return "unknown"


# ---------------------------------------------------------------------------
# orchestrator.status
# ---------------------------------------------------------------------------

def _status(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    registry = _registry(ctx)
    specs = registry.list_tools()
    by_requirement = {requirement: 0 for requirement in REQUIREMENTS}
    tools_by_plugin: Dict[str, List[str]] = {}
    for spec in specs:
        by_requirement[spec.requirement] += 1
        tools_by_plugin.setdefault(spec.plugin, []).append(spec.name)
    manager = plugins.default_manager()
    summary = {plugins.STATE_AVAILABLE: 0, plugins.STATE_UNAVAILABLE: 0, plugins.STATE_NOT_PROBED: 0}
    rows = []
    # Check before each probe (not after building the whole list): a probe imports a plugin core and may wait
    # on its lock, so a cancelled or timed-out call must stop between plugins. Same order as manager.statuses().
    for plugin_id in sorted(plugins.KNOWN_PLUGINS):
        ctx.check()
        status = manager.status(plugin_id, probe=args["probe_plugins"])
        row = status.to_dict()
        row["tools"] = sorted(tools_by_plugin.get(status.plugin_id, []))
        rows.append(row)
        summary[status.state] += 1
    unavailable_with_tools = [row["plugin_id"] for row in rows if row["tools"] and row["state"] == plugins.STATE_UNAVAILABLE]
    if unavailable_with_tools:
        ctx.warn(f"tools of these plugins will fail with plugin_unavailable: {', '.join(unavailable_with_tools)}")
    if ctx.config.missing_extension_paths:
        ctx.warn(
            f"these {plugins.ENV_EXTENSIONS_PATH} entries do not exist and are not searched for plugins: "
            f"{', '.join(ctx.config.missing_extension_paths)}"
        )
    if ctx.config.file_access == FILE_ACCESS_DISABLED:
        ctx.warn("file access is disabled, so raw_bytes tools will fail with access_denied; set BN_ORCH_ALLOWED_ROOTS")
    abandoned = registry.abandoned.snapshot()
    if abandoned:
        shown = ", ".join(f"{item['tool']} ({item['reason']}, running {item['running_s']:g} s)" for item in abandoned[:5])
        ctx.warn(f"{len(abandoned)} tool calls the server gave up on (time limit or cancellation) still run, each "
                 f"holding one of the {ctx.config.max_concurrency} workers until its code returns ({shown}); restart "
                 "the server to reclaim them if they hold every worker")
    return {
        "server": {
            "name": SERVER_NAME,
            "version": __version__,
            "mcp_sdk": _sdk_version(),
            "python": platform.python_version(),
            "platform": sys.platform,
        },
        "config": ctx.config.summary(),
        "plugin_search_paths": list(manager.search_paths),
        "tools": {"total": len(specs), "by_requirement": by_requirement},
        "plugins": rows,
        "plugin_summary": summary,
        "workers": {"max_concurrency": ctx.config.max_concurrency, "abandoned_calls": abandoned},
    }


_STATUS_DATA = {
    "type": "object",
    "required": ["server", "config", "plugin_search_paths", "tools", "plugins", "plugin_summary", "workers"],
    "properties": {
        "server": {
            "type": "object",
            "required": ["name", "version", "mcp_sdk", "python", "platform"],
            "properties": {key: {"type": "string"} for key in ("name", "version", "mcp_sdk", "python", "platform")},
        },
        "config": {"type": "object", "required": ["file_access"]},
        "plugin_search_paths": {"type": "array", "items": {"type": "string"}},
        "tools": {
            "type": "object",
            "required": ["total", "by_requirement"],
            "properties": {
                "total": {"type": "integer", "minimum": 0},
                "by_requirement": {
                    "type": "object",
                    "required": list(REQUIREMENTS),
                    "additionalProperties": {"type": "integer", "minimum": 0},
                },
            },
        },
        "plugins": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["plugin_id", "package", "state", "location", "version", "name", "reason", "tools"],
                "properties": {
                    "plugin_id": {"type": "string"},
                    "package": {"type": "string"},
                    "state": {"enum": [plugins.STATE_AVAILABLE, plugins.STATE_UNAVAILABLE, plugins.STATE_NOT_PROBED]},
                    "location": {"type": ["string", "null"]},
                    "version": {"type": ["string", "null"]},
                    "name": {"type": ["string", "null"]},
                    "reason": {"type": ["string", "null"]},
                    "tools": {"type": "array", "items": {"type": "string"}},
                },
            },
        },
        "plugin_summary": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}},
        "workers": {
            "type": "object",
            "required": ["max_concurrency", "abandoned_calls"],
            "properties": {
                "max_concurrency": {"type": "integer", "minimum": 1},
                "abandoned_calls": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["tool", "running_s", "reason"],
                        "properties": {"tool": {"type": "string"}, "running_s": {"type": "number", "minimum": 0},
                                       "reason": {"enum": ["timeout", "cancelled"]}},
                    },
                },
            },
        },
    },
}

STATUS = define_tool(
    name="orchestrator.status",
    title="Orchestrator status",
    description=(
        "Report the server version and configuration (file access mode, allowed roots, limits), for every plugin "
        "of the suite whether its analysis core is available, where it was found and which tools use it, and the "
        "tool calls the server gave up on (time limit, cancellation) that still occupy a worker. Call this when a "
        "tool fails with plugin_unavailable or access_denied, or when no worker becomes free."
    ),
    requirement=NONE,
    input_schema=object_schema(
        {
            "probe_plugins": {
                "type": "boolean",
                "default": True,
                "description": "Import every plugin core to verify it (true, the default) or only report what is "
                "already known without importing anything (false).",
            }
        }
    ),
    impl=_status,
    data_schema=_STATUS_DATA,
)


# ---------------------------------------------------------------------------
# orchestrator.catalog
# ---------------------------------------------------------------------------

def _catalog(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    registry = _registry(ctx)
    wanted_requirement = args.get("requirement")
    wanted_plugin = args.get("plugin")
    rows = []
    for spec in registry.list_tools():
        if wanted_requirement is not None and spec.requirement != wanted_requirement:
            continue
        if wanted_plugin is not None and spec.plugin != wanted_plugin:
            continue
        properties = spec.input_schema["properties"]
        required = list(spec.input_schema.get("required", []))
        rows.append(
            {
                "name": spec.name,
                "exposed_name": registry.exposed_name(spec),
                "title": spec.title,
                "plugin": spec.plugin,
                "requirement": spec.requirement,
                "bn_sources": list(spec.bn_sources),
                "required_arguments": required,
                "optional_arguments": sorted(set(properties) - set(required)),
            }
        )
    return {"requirements": dict(REQUIREMENT_HELP), "count": len(rows), "tools": rows}


_CATALOG_DATA = {
    "type": "object",
    "required": ["requirements", "count", "tools"],
    "properties": {
        "requirements": {
            "type": "object",
            "required": list(REQUIREMENTS),
            "additionalProperties": {"type": "string"},
        },
        "count": {"type": "integer", "minimum": 0},
        "tools": {
            "type": "array",
            "items": {
                "type": "object",
                "required": [
                    "name",
                    "exposed_name",
                    "title",
                    "plugin",
                    "requirement",
                    "bn_sources",
                    "required_arguments",
                    "optional_arguments",
                ],
                "properties": {
                    "requirement": {"enum": list(REQUIREMENTS)},
                    "bn_sources": {"type": "array", "items": {"type": "string"}},
                    "required_arguments": {"type": "array", "items": {"type": "string"}},
                    "optional_arguments": {"type": "array", "items": {"type": "string"}},
                },
            },
        },
    },
}

CATALOG = define_tool(
    name="orchestrator.catalog",
    title="Tool requirement catalog",
    description=(
        "List every tool with its requirement: raw_bytes tools read a file from a path; bn_analysis tools need "
        "Binary Ninja data passed in `analysis` and name the Binary Ninja MCP tools (bn_sources) that provide it; "
        "none tools need only their arguments. Use it to plan which data to fetch before calling a tool."
    ),
    requirement=NONE,
    input_schema=object_schema(
        {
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
        }
    ),
    impl=_catalog,
    data_schema=_CATALOG_DATA,
)


# ---------------------------------------------------------------------------
# orchestrator.file_info
# ---------------------------------------------------------------------------

def _file_info(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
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


_FILE_INFO_DATA = {
    "type": "object",
    "required": ["name", "path", "size", "format", "format_details", "md5", "sha1", "sha256"],
    "additionalProperties": False,
    "properties": {
        "name": {"type": "string"},
        "path": {"type": "string"},
        "size": {"type": "integer", "minimum": 0},
        "format": {"enum": list(FORMATS)},
        "format_details": {"type": "object"},
        "md5": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
        "sha1": {"type": "string", "pattern": "^[0-9a-f]{40}$"},
        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    },
}

FILE_INFO = define_tool(
    name="orchestrator.file_info",
    title="Identify a file",
    description=(
        "Identify a file without returning its content: container format (PE, MZ, ELF, Mach-O, fat Mach-O, raw "
        "or empty) with header facts such as machine and bitness, size, and MD5/SHA-1/SHA-256. Use it to confirm "
        "which file the raw_bytes tools will read."
    ),
    requirement=RAW_BYTES,
    input_schema=object_schema({"path": dict(PATH_SCHEMA)}, ["path"]),
    impl=_file_info,
    data_schema=_FILE_INFO_DATA,
)


def builtin_tools() -> List[ToolSpec]:
    """The built-in tools, in a fixed order."""
    return [STATUS, CATALOG, FILE_INFO]
