"""Adapter for the ioctl-state-sequence plugin (IOCTL State Sequencing): a bn_analysis tool.

The plugin models a Windows driver's dispatch table as a cross-IOCTL state machine and reports
privileged IOCTL handlers that are reachable with a required gate state still unset. Its core
consumes the dispatch-table facts a caller gathered from Binary Ninja -- the handlers, each with
the device-extension or global state fields it writes (defs), the state fields it checks (uses)
with the dominator / reaching-definition fact of whether each check dominates the privileged
operation, and whether the handler is privileged and reachable -- and composes a cross-IOCTL
sequencing verdict from a fixed three-category taxonomy (missing-gate, bypassable-gate,
partial-gate). The composition over the def/use map is the research artifact; the core parses no
bytes and reads no file, so this is a ``bn_analysis`` tool: the caller supplies the facts and the
core composes the verdict, never from the bytes.

Addresses (handler entries, write and gate sites) are accepted as an integer or a decimal/``0x``
hex string (a kernel address exceeds the JSON-safe integer range) and are returned as ``0x`` hex
strings. IOCTL opcodes are 32-bit control codes, taken as an integer and returned as a ``0x`` hex
string.

One tool exposes the core:

* ``ioctl-state-sequence.scan`` (bn_analysis): sweep a driver's whole supplied dispatch table and
  report every state-machine sequencing finding (``core.sequence.analyze`` +
  ``core.report.to_summary``).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..errors import InputError
from .base import (
    BN_ANALYSIS,
    CallContext,
    ToolResult,
    address_schema,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "ioctl-state-sequence"
PACKAGE = "ioctl_state_sequence"

#: Bounds sized for what a model relays in one call, each well below the core's own caps
#: (ioctl_state_sequence.core.model: MAX_HANDLERS 65536, MAX_WRITES 4096, MAX_GATES 4096); the
#: core still re-caps every list and records "at least N", so a verdict is never silently partial.
MAX_HANDLERS = 8192
MAX_WRITES = 1024
MAX_GATES = 1024
MAX_FIELD = 256  # ioctl_state_sequence.core.model.MAX_FIELD
MAX_LABEL = 256  # ioctl_state_sequence.core.model.MAX_LABEL
MAX_OPCODE = (1 << 32) - 1  # ioctl_state_sequence.core.model.MAX_OPCODE (CTL_CODE is 32-bit)

#: The core's fixed vocabularies (ioctl_state_sequence.core.model), repeated here for the schemas.
VERDICTS = ["missing-gate", "bypassable-gate", "partial-gate"]
SEVERITIES = ["high", "medium", "low"]
COUNT_KEYS = ["handlers", "privileged", "gate_fields", "established_fields"]

# ---------------------------------------------------------------------------
# input schema
# ---------------------------------------------------------------------------

_FIELD = {
    "type": "string",
    "minLength": 1,
    "maxLength": MAX_FIELD,
    "description": "Canonical identifier of the device-extension or global state field (a symbol "
    "name or a formatted offset such as ext+0x40). The same field written by one handler and "
    "checked by another is what ties the dispatch table together.",
}

WRITE_ITEM = object_schema(
    {
        "field": dict(_FIELD),
        "value": address_schema("Constant value written, when known (optional); omit when the "
                                "establishing value is not a known constant."),
        "addr": address_schema("Address of the write site (optional)."),
    },
    ["field"],
)

GATE_ITEM = object_schema(
    {
        "field": dict(_FIELD),
        "value": address_schema("Constant value the check requires, when known (optional)."),
        "dominates": {
            "type": "boolean",
            "description": "True when the check dominates the privileged operation: every path that "
            "reaches the operation passes through this check first (a dominator / reaching-definition "
            "fact from bn_dominators). Optional, default false; a non-dominating check is one a path "
            "can go around.",
        },
        "addr": address_schema("Address of the check site (optional)."),
    },
    ["field"],
)

HANDLER_ITEM = object_schema(
    {
        "addr": address_schema("Handler entry address (the identity used in findings); from "
                               "bn_functions / the dispatch table."),
        "opcode": {
            "type": "integer",
            "minimum": 0,
            "maximum": MAX_OPCODE,
            "description": "The IOCTL control code (CTL_CODE) the dispatch table maps to this handler, "
            "when recovered (optional).",
        },
        "name": {
            "type": "string",
            "maxLength": MAX_LABEL,
            "description": "Handler symbol name for the report (optional).",
        },
        "privileged": {
            "type": "boolean",
            "description": "True when the handler performs a privileged operation the state gating is "
            "meant to protect (it calls a capability-granting routine). Optional, default false; only "
            "privileged handlers are judged.",
        },
        "reachable": {
            "type": "boolean",
            "description": "True when the privileged operation is reachable from the handler entry at "
            "all (optional, default true); an unreachable operation is not a finding.",
        },
        "establishes": {
            "type": "array",
            "maxItems": MAX_WRITES,
            "description": "The state fields this handler writes (defs), one {field, value, addr} per "
            "entry. From Binary Ninja: the device-extension or global stores in the handler's High "
            "Level IL.",
            "items": WRITE_ITEM,
        },
        "gates": {
            "type": "array",
            "maxItems": MAX_GATES,
            "description": "The state fields this handler checks (uses) before its privileged work, one "
            "{field, value, dominates, addr} per entry. From Binary Ninja: each branch condition that "
            "reads a state field, with the dominator fact in dominates.",
            "items": GATE_ITEM,
        },
    },
    ["addr"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "handlers": {
            "type": "array",
            "maxItems": MAX_HANDLERS,
            "description": "Every IOCTL handler of the dispatch table, each {addr, opcode, name, "
            "privileged, reachable, establishes, gates}. From Binary Ninja: enumerate the dispatch "
            "routines (bn_functions), and for each read its state-field writes and checks from the High "
            "Level IL and the dominator relation. An empty or omitted list is a clean driver.",
            "items": HANDLER_ITEM,
        },
    },
    [],
    description="One driver's IOCTL dispatch table (handlers with their state writes and gates), read "
    "from Binary Ninja.",
)

# ---------------------------------------------------------------------------
# output schema
# ---------------------------------------------------------------------------

_HEXADDR_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}

_FINDING_OUT = {
    "type": "object",
    "required": ["category", "severity", "message", "handler", "opcode", "field", "gate", "establisher"],
    "properties": {
        "category": {"enum": VERDICTS},
        "severity": {"enum": SEVERITIES},
        "message": {"type": "string"},
        "handler": {"type": "string", "pattern": "^0x[0-9a-f]+$"},
        "opcode": dict(_HEXADDR_OR_NULL),
        "field": {"type": ["string", "null"]},
        "gate": dict(_HEXADDR_OR_NULL),
        "establisher": dict(_HEXADDR_OR_NULL),
    },
}

_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": _FINDING_OUT}, "total": {"type": "integer", "minimum": 0}},
}

DATA_SCHEMA = {
    "type": "object",
    "required": ["clean", "counts", "by_category", "by_severity", "findings", "truncated"],
    "properties": {
        "clean": {"type": "boolean"},
        "counts": {
            "type": "object",
            "required": COUNT_KEYS,
            "properties": {key: {"type": "integer", "minimum": 0} for key in COUNT_KEYS},
        },
        "by_category": {
            "type": "object",
            "required": VERDICTS,
            "properties": {verdict: {"type": "integer", "minimum": 0} for verdict in VERDICTS},
        },
        "by_severity": {
            "type": "object",
            "required": SEVERITIES,
            "properties": {severity: {"type": "integer", "minimum": 0} for severity in SEVERITIES},
        },
        "findings": _PAGE,
        "truncated": {"type": "array", "items": {"type": "string"}},
    },
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _addr_out(value: Optional[int]) -> Optional[str]:
    """An address as a 0x hex string, or null when the finding does not name that site."""
    return None if value is None else hex_address(value)


def _opcode_out(value: Optional[int]) -> Optional[str]:
    """An IOCTL opcode as a 0x hex string, or null when it was not recovered."""
    return None if value is None else f"0x{value:x}"


def _normalize(analysis: Dict[str, Any]) -> Dict[str, Any]:
    """Convert every address and constant in the supplied analysis to an integer for the core.

    Addresses and constant values arrive as an integer or a decimal/0x hex string
    (:func:`address_schema`); the core works in integers. Every other field (opcode, name,
    privileged, reachable, dominates) is passed through untouched so the core re-validates it and
    raises its own ParseError on anything malformed.
    """
    handlers: List[Dict[str, Any]] = []
    for index, handler in enumerate(analysis.get("handlers", [])):
        if not isinstance(handler, dict):  # pragma: no cover - schema guarantees objects
            raise InputError(f"analysis.handlers[{index}] must be an object")
        converted = dict(handler)
        converted["addr"] = parse_address(handler.get("addr"), f"handlers[{index}].addr")
        if "establishes" in handler:
            converted["establishes"] = [
                _normalize_site(site, f"handlers[{index}].establishes[{where}]")
                for where, site in enumerate(handler["establishes"])
            ]
        if "gates" in handler:
            converted["gates"] = [
                _normalize_site(site, f"handlers[{index}].gates[{where}]")
                for where, site in enumerate(handler["gates"])
            ]
        handlers.append(converted)
    return {"handlers": handlers}


def _normalize_site(site: Any, where: str) -> Dict[str, Any]:
    """Convert the addr and value of one write or gate site to integers; pass the rest through."""
    if not isinstance(site, dict):  # pragma: no cover - schema guarantees objects
        raise InputError(f"analysis.{where} must be an object")
    converted = dict(site)
    if "addr" in site:
        converted["addr"] = parse_address(site["addr"], f"{where}.addr")
    if "value" in site:
        converted["value"] = parse_address(site["value"], f"{where}.value")
    return converted


# ---------------------------------------------------------------------------
# ioctl-state-sequence.scan
# ---------------------------------------------------------------------------


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    sequence = ctx.import_core(PLUGIN_ID, PACKAGE, "sequence")  # .analyze(raw) -> Report
    report_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "report")  # .to_summary(report) -> dict
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    ctx.check()
    driver = _normalize(args["analysis"])
    try:
        report = sequence.analyze(driver)
    except errors.ParseError as exc:  # the caller supplied inconsistent facts; never analysis_failed
        raise InputError(f"the supplied dispatch-table facts are malformed: {exc}") from None
    ctx.check()
    summary = report_mod.to_summary(report)
    for note in summary["truncated"]:
        ctx.warn(note)
    if summary["truncated"]:
        ctx.mark_truncated("an input list or the analysis work budget hit the core's cap; "
                           + "; ".join(summary["truncated"]))
    findings: List[Dict[str, Any]] = [
        {
            "category": row["category"],
            "severity": row["severity"],
            "message": row["message"],
            "handler": hex_address(row["handler"]),
            "opcode": _opcode_out(row["opcode"]),
            "field": row["field"],
            "gate": _addr_out(row["gate"]),
            "establisher": _addr_out(row["establisher"]),
        }
        for row in summary["rows"]  # already ordered most severe first by the core
    ]
    data = {
        "clean": summary["clean"],
        "counts": {key: int(summary["counts"][key]) for key in COUNT_KEYS},
        "by_category": {verdict: int(summary["by_category"][verdict]) for verdict in VERDICTS},
        "by_severity": {severity: int(summary["by_severity"][severity]) for severity in SEVERITIES},
        "findings": ctx.page(findings, args["offset"], args["limit"]),
        "truncated": list(summary["truncated"]),
    }
    return ToolResult(data)


TOOLS = [
    define_tool(
        name="ioctl-state-sequence.scan",
        title="Scan a driver's IOCTL handlers for state-gate bypasses",
        description=(
            "Model a Windows driver's IOCTL dispatch table as a cross-IOCTL state machine and report "
            "privileged handlers reachable with a required gate state still unset. Takes the dispatch "
            "table from Binary Ninja: each handler with the state fields it writes, the state fields it "
            "checks (with the dominator fact for each check), and whether it is privileged and "
            "reachable. Returns findings from a fixed taxonomy -- missing-gate (ungated privileged "
            "handler, session bypass), bypassable-gate (a check that does not dominate the operation) "
            "and partial-gate (omits a gate its peers enforce) -- each with a severity, a one-line "
            "message and the handler, opcode, field and gate it joins, plus the handler counts and the "
            "per-category and per-severity totals. The verdict is relative to the supplied data: "
            "handlers or gates missing from it can hide a gate or a bypass. Detection only."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "decompile_function", "get_il", "bn_dominators", "bn_var_refs",
                    "bn_callees"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first finding to return (findings are ordered by "
                                        "severity, high first)."),
                "limit": limit_schema(50, 1000, "Most findings to return (default 50)."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=DATA_SCHEMA,
    )
]
