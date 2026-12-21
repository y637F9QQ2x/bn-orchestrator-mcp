"""Adapter for the ioctl-access-effect-divergence plugin (IOCTL Access-Effect Divergence): a bn_analysis tool.

The plugin core joins three facts a caller read from Binary Ninja about one Windows kernel driver and reports,
per IOCTL opcode, where the access the control code *declares* (its ``RequiredAccess`` tier) is weaker than the
authority the handler actually *wields* (a write-class effect under a non-write code, or any effect under
``FILE_ANY_ACCESS``), weighted by whether a standard user can open the device object:

* ``ioctls``     - the recovered dispatch table: for each opcode, its 32-bit control code and the handler it
  routes to (the dispatch recovery itself is the caller's, for example cited from driver triage);
* ``effects``    - privileged sinks observed in, or reachable from, handlers ({func, sink} pairs);
* ``call_graph`` - caller-to-callee edges, used to attribute an effect in a called function to the handler
  that reaches it;
* ``device``     - the device-object SDDL from ``IoCreateDeviceSecure`` (optional), used to decide whether an
  unprivileged caller can reach the handler at all.

The core never derives any of this from bytes; it only validates and composes the structured facts the caller
supplies and decodes the control codes. So this is a single ``bn_analysis`` tool: ``ioctl-access-effect-divergence.scan``
(``core.diverge.analyze``). Control codes are accepted as an integer or a decimal/``0x`` hex string and
returned as ``0x`` hex strings; a code the core cannot use (out of the 0..2^32-1 range) is skipped with a
warning, never silently dropped.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..errors import InputError, LimitExceededError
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

PLUGIN_ID = "ioctl-access-effect-divergence"
PACKAGE = "ioctl_access_effect_divergence"

#: Longest function/handler/sink/opcode name accepted (ioctl_access_effect_divergence.core.model.Limits.max_name_length).
MAX_NAME = 512
#: Most dispatch-table entries accepted in one call: far more than a driver has, well below the core's own
#: 65,536 cap, and sized for what a model can relay.
MAX_IOCTLS = 20_000
#: Most privileged-sink {func, sink} pairs accepted in one call (below the core's 65,536 cap).
MAX_EFFECTS = 20_000
#: Most call-graph edges accepted in one call (the core bounds the graph again by nodes and edges-per-node).
MAX_EDGES = 100_000
#: Longest device-object SDDL string accepted (ioctl_access_effect_divergence.core.devaccess._MAX_SDDL_LENGTH).
MAX_SDDL = 1 << 16
#: Most evidence sinks reflected per finding; a finding with more is reported truncated.
MAX_EVIDENCE = 256
#: Upper bound on the device-exposure notes the core emits (its 256 cap plus one suppression note).
MAX_NOTES = 300
#: The standard-user SID aliases the core can grant are a small fixed set; this bounds the output list.
MAX_GRANTED_SIDS = 64

SEVERITIES = ["high", "medium", "low", "info"]

#: RequiredAccess tier names a control code can declare (ioctl_access_effect_divergence.core.ctlcode._ACCESS_NAMES).
#: Access is two bits (0..3) and every value is named, so the hex fallback never fires: the set is closed.
ACCESS_NAMES = ["FILE_ANY_ACCESS", "FILE_READ_ACCESS", "FILE_WRITE_ACCESS", "FILE_READ_ACCESS|FILE_WRITE_ACCESS"]
#: CTL_CODE transfer-method names (ctlcode._METHOD_NAMES). Method is two bits (0..3) and every value is named,
#: so the hex fallback never fires: the set is closed.
METHOD_NAMES = ["METHOD_BUFFERED", "METHOD_IN_DIRECT", "METHOD_OUT_DIRECT", "METHOD_NEITHER"]
#: Effect-class keys the strongest reached sink can map to (ioctl_access_effect_divergence.core.effect._CLASSES).
EFFECT_KEYS = ["security_write", "process_create", "handle_elevation", "physmem_write", "registry_write",
               "file_delete", "file_write", "registry_read", "file_read"]

# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

_STR = {"type": "string"}
_BOOL = {"type": "boolean"}
_HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
_STR_OR_NULL = {"type": ["string", "null"]}

_NAME_IN = {"type": "string", "minLength": 1, "maxLength": MAX_NAME}

IOCTL_ITEM = object_schema(
    {
        "code": address_schema(
            "The 32-bit IOCTL control code (the CTL_CODE value), as an integer or 0x hex string (for example "
            "0x222004). From Binary Ninja: the control-code constant the handler is reached through, for example "
            "a case value or a compared constant recovered with decompile_function / get_il."
        ),
        "handler": dict(_NAME_IN, description="Name of the handler function the opcode routes to (bn_functions)."),
        "name": {"type": "string", "maxLength": MAX_NAME,
                 "description": "Optional symbolic name of the opcode (for the report only)."},
    },
    ["code", "handler"],
)

EFFECT_ITEM = object_schema(
    {
        "func": dict(_NAME_IN, description="Name of the function the privileged sink is observed in (bn_functions)."),
        "sink": dict(_NAME_IN, description="Name of the privileged NT/WDK sink routine the function calls "
                     "(bn_callees), for example ZwSetSecurityObject, ZwWriteFile, ZwOpenProcess, MmMapIoSpace."),
    },
    ["func", "sink"],
)

EDGE_ITEM = object_schema(
    {
        "caller": dict(_NAME_IN, description="Name of the calling function."),
        "callee": dict(_NAME_IN, description="Name of the called function."),
    },
    ["caller", "callee"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "ioctls": {
            "type": "array",
            "maxItems": MAX_IOCTLS,
            "description": "The recovered dispatch table, one {code, handler, name?} per opcode. From Binary "
            "Ninja: the IRP_MJ_DEVICE_CONTROL dispatch recovery (for example cited from driver triage) mapped to "
            "{code: the 32-bit control code, handler: the function it routes to}. Required; an empty table yields "
            "an empty result.",
            "items": IOCTL_ITEM,
        },
        "effects": {
            "type": "array",
            "maxItems": MAX_EFFECTS,
            "description": "Privileged sinks observed in, or reachable from, handlers, one {func, sink} per entry. "
            "From Binary Ninja: for each privileged NT/WDK routine a function calls (bn_callees), add {func: the "
            "function, sink: the routine}. Optional.",
            "items": EFFECT_ITEM,
        },
        "call_graph": {
            "type": "array",
            "maxItems": MAX_EDGES,
            "description": "Caller-to-callee edges, one {caller, callee} per entry, used to attribute an effect in "
            "a called function to the handler that reaches it. From Binary Ninja: for every function, bn_callees "
            "as {caller: the function, callee: each callee}. Optional (duplicates are merged).",
            "items": EDGE_ITEM,
        },
        "device_sddl": {
            "type": "string",
            "maxLength": MAX_SDDL,
            "description": "The device-object SDDL string from IoCreateDeviceSecure / WdmlibIoCreateDeviceSecure "
            "(bn_strings), used to decide whether a standard user can open the device. Optional; without it "
            "reachability is unknown and severities are conservative.",
        },
    },
    ["ioctls"],
    description="The IOCTL dispatch table, privileged effects, call graph and device SDDL for one driver, "
    "obtained from Binary Ninja.",
)

_EFFECT_OUT = {
    "type": ["object", "null"],
    "required": ["key", "label", "demands_write", "demands_read"],
    "properties": {
        "key": {"enum": EFFECT_KEYS,
                "description": "Effect-class key of the strongest privileged sink the handler reaches."},
        "label": {**_STR, "description": "Human-readable description of the effect class, for example 'rewrites "
                  "a security descriptor'."},
        "demands_write": {**_BOOL, "description": "True when the effect changes privileged or persistent state "
                          "(a write-class effect)."},
        "demands_read": {**_BOOL, "description": "True when the effect only exposes state (a read-class effect)."},
    },
}

_EVIDENCE_ITEM = {
    "type": "object",
    "required": ["func", "sink"],
    "properties": {
        "func": {**_STR, "description": "Name of the function the privileged sink is observed in."},
        "sink": {**_STR, "description": "Name of the privileged NT/WDK sink routine the function calls."},
    },
}

_FINDING_OUT = {
    "type": "object",
    "required": ["code", "declared_access", "device_type", "function", "method", "is_any_access",
                 "is_method_neither", "handler", "name", "effect", "gap_rights", "reachability", "severity",
                 "evidence"],
    "properties": {
        "code": {**_HEX, "description": "The 32-bit IOCTL control code (CTL_CODE value) as a 0x hex string."},
        "declared_access": {"enum": ACCESS_NAMES,
                            "description": "The RequiredAccess tier the control code declares (bits 14-15)."},
        "device_type": {**_STR, "description": "Decoded FILE_DEVICE_* device-type name from CTL_CODE bits 16-31, "
                        "or a 0xN hex string when the type is unrecognized."},
        "function": {"type": "integer", "minimum": 0, "maximum": 4095,
                     "description": "The CTL_CODE Function number (bits 2-12, 0..4095); NOT a routine - the "
                     "routine is the `handler` field."},
        "method": {"enum": METHOD_NAMES,
                   "description": "CTL_CODE transfer method (bits 0-1): METHOD_BUFFERED, METHOD_IN_DIRECT, "
                   "METHOD_OUT_DIRECT or METHOD_NEITHER."},
        "is_any_access": {**_BOOL, "description": "True when the code declares FILE_ANY_ACCESS (no access "
                          "requirement)."},
        "is_method_neither": {**_BOOL, "description": "True when the code uses METHOD_NEITHER (raw user-mode "
                              "pointers)."},
        "handler": {**_STR, "description": "Name of the handler function the opcode routes to."},
        "name": {**_STR_OR_NULL, "description": "Symbolic opcode name supplied by the caller, or null."},
        "effect": _EFFECT_OUT,
        "gap_rights": {"type": "array", "maxItems": 2, "items": {"enum": ["read", "write"]},
                       "description": "The access rights the handler wields that the declared tier does not "
                       "require (read, write, or both)."},
        "reachability": {"enum": ["standard-user", "admin-only", "unknown"],
                         "description": "Whether a standard user can open the device object: standard-user, "
                         "admin-only, or unknown when no device SDDL was supplied or it could not be parsed."},
        "severity": {"enum": SEVERITIES,
                     "description": "Severity of the divergence (high, medium, low, info), weighted by "
                     "reachability and the strength of the effect."},
        "evidence": {"type": "array", "maxItems": MAX_EVIDENCE, "items": _EVIDENCE_ITEM,
                     "description": "The {func, sink} sinks that attribute the effect to this handler."},
    },
}

_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": _FINDING_OUT}, "total": {"type": "integer", "minimum": 0}},
}

_EXPOSURE_OUT = {
    "type": "object",
    "required": ["level", "reachable", "std_user_read", "std_user_write", "std_user_other", "granted_sids", "notes"],
    "properties": {
        "level": {"enum": ["world", "restricted", "unknown"]},
        "reachable": {"type": ["boolean", "null"]},
        "std_user_read": _BOOL,
        "std_user_write": _BOOL,
        "std_user_other": _BOOL,
        "granted_sids": {"type": "array", "maxItems": MAX_GRANTED_SIDS, "items": _STR},
        "notes": {"type": "array", "maxItems": MAX_NOTES, "items": _STR},
    },
}

DATA_SCHEMA = {
    "type": "object",
    "required": ["summary", "device_exposure", "counts", "findings", "truncated"],
    "properties": {
        "summary": _STR,
        "device_exposure": _EXPOSURE_OUT,
        "counts": {
            "type": "object",
            "required": ["decoded_opcodes", "divergent_opcodes", "by_severity"],
            "properties": {
                "decoded_opcodes": {"type": "integer", "minimum": 0},
                "divergent_opcodes": {"type": "integer", "minimum": 0},
                "by_severity": {"type": "object", "required": SEVERITIES,
                                "properties": {severity: {"type": "integer", "minimum": 0}
                                               for severity in SEVERITIES}},
            },
        },
        "findings": _PAGE,
        "truncated": _BOOL,
    },
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _build_document(analysis: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    """Turn the supplied analysis into the plain mapping ``core.diverge.analyze`` accepts.

    Control codes arrive as an integer or a decimal/0x hex string and are converted to integers; the call graph
    arrives as an edge list and is folded into the caller->callees mapping the core expects. Every other field is
    passed through so the core re-validates it and skips a malformed or out-of-range entry with its own warning.
    """
    ioctls: List[Dict[str, Any]] = []
    for index, item in enumerate(analysis["ioctls"]):
        if index % 1024 == 0:
            ctx.check()
        entry: Dict[str, Any] = {"code": parse_address(item["code"], f"ioctls[{index}].code"), "handler": item["handler"]}
        if item.get("name") is not None:
            entry["name"] = item["name"]
        ioctls.append(entry)
    document: Dict[str, Any] = {"ioctls": ioctls}
    effects = analysis.get("effects")
    if effects is not None:
        document["effects"] = [{"func": item["func"], "sink": item["sink"]} for item in effects]
    edges = analysis.get("call_graph")
    if edges is not None:
        graph: Dict[str, List[str]] = {}
        for edge in edges:
            graph.setdefault(edge["caller"], []).append(edge["callee"])
        document["call_graph"] = graph
    sddl = analysis.get("device_sddl")
    if sddl is not None:
        document["device"] = {"sddl": sddl}
    return document


def _effect_out(effect: Any) -> Optional[Dict[str, Any]]:
    if effect is None:
        return None
    return {"key": effect.key, "label": effect.label, "demands_write": effect.demands_write,
            "demands_read": effect.demands_read}


def _finding_out(entry: Any, ctx: CallContext) -> Dict[str, Any]:
    ctl = entry.ctl
    evidence = list(entry.evidence)
    if len(evidence) > MAX_EVIDENCE:
        ctx.mark_truncated(f"a finding for {hex_address(ctl.raw)} reaches more than {MAX_EVIDENCE} evidence sinks; "
                           "the list was cut")
        evidence = evidence[:MAX_EVIDENCE]
    return {
        "code": hex_address(ctl.raw),
        "declared_access": ctl.access_name,
        "device_type": ctl.device_type_name,
        "function": ctl.function,
        "method": ctl.method_name,
        "is_any_access": ctl.is_any_access,
        "is_method_neither": ctl.is_method_neither,
        "handler": entry.handler,
        "name": entry.name,
        "effect": _effect_out(entry.effect),
        "gap_rights": list(entry.gap_rights),
        "reachability": entry.reachability,
        "severity": entry.severity,
        "evidence": [{"func": func, "sink": sink} for func, sink in evidence],
    }


# ---------------------------------------------------------------------------
# ioctl-access-effect-divergence.scan
# ---------------------------------------------------------------------------


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    diverge = ctx.import_core(PLUGIN_ID, PACKAGE, "diverge")
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    analysis = args["analysis"]
    document = _build_document(analysis, ctx)
    try:
        result = diverge.analyze(document, should_cancel=ctx.should_stop)
    except errors.ParseError as exc:  # the caller supplied inconsistent facts; never analysis_failed
        raise InputError(f"the supplied IOCTL analysis data is malformed: {exc}") from None
    except errors.LimitError as exc:
        raise LimitExceededError(f"the supplied IOCTL analysis data is too large to analyze: {exc}") from None

    findings = result.findings  # strongest severity first, then by control code
    by_severity = {severity: 0 for severity in SEVERITIES}
    for entry in findings:
        by_severity[entry.severity] = by_severity.get(entry.severity, 0) + 1
    finding_items = [_finding_out(entry, ctx) for entry in findings]
    exposure = result.exposure
    data = {
        "summary": report.summary_line(result),
        "device_exposure": {
            "level": exposure.level,
            "reachable": exposure.reachable,
            "std_user_read": exposure.std_user_read,
            "std_user_write": exposure.std_user_write,
            "std_user_other": exposure.std_user_other,
            "granted_sids": list(exposure.granted_sids),
            "notes": list(exposure.notes),
        },
        "counts": {
            "decoded_opcodes": len(result.entries),
            "divergent_opcodes": len(findings),
            "by_severity": by_severity,
        },
        "findings": ctx.page(finding_items, args["offset"], args["limit"]),
        "truncated": result.truncated,
    }
    if result.truncated:
        ctx.mark_truncated("the analysis hit a cap or was cut; counts are lower bounds (see the warnings)")
    if not analysis["ioctls"]:
        ctx.warn("no IOCTL opcodes were supplied, so there is nothing to analyze")
    if analysis.get("device_sddl") is None:
        ctx.warn("no device SDDL was supplied, so device reachability is unknown; severities are reported "
                 "conservatively and a standard-user-reachable divergence may be ranked lower than it is")
    elif exposure.level == "unknown":
        ctx.warn("the supplied device SDDL could not be parsed, so device reachability is unknown; see the notes")
    if result.entries and not findings:
        ctx.warn("no declared-access vs handler-effect divergence was found in the supplied data; effects or "
                 "call-graph edges missing from the input can hide a divergence")
    return ToolResult(data, warnings=list(result.warnings))


TOOLS = [
    define_tool(
        name="ioctl-access-effect-divergence.scan",
        title="Scan IOCTL handlers for declared-access vs wielded-effect divergence",
        description=(
            "Scan a Windows kernel driver's IOCTL dispatch table, supplied by the caller from Binary Ninja, for "
            "opcodes whose declared RequiredAccess tier is weaker than the authority the handler wields: a "
            "write-class effect (security-descriptor write, process creation, privileged handle, physical-memory "
            "map, registry or file write or delete) under a non-write code, or any effect under FILE_ANY_ACCESS. "
            "Decodes each control code, attributes to the handler the strongest effect it reaches through the "
            "supplied call graph, and weights the divergence by whether the device-object SDDL lets a standard "
            "user open the device. Returns the divergent opcodes (strongest first) with their decoded fields, "
            "wielded effect, access gap, reachability, severity and evidence sinks, plus the device exposure and "
            "the decoded/divergent counts. The verdict is relative to the supplied data: effects or edges missing "
            "from the input can hide a divergence."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "bn_callees", "decompile_function", "bn_strings"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first divergent opcode to return (findings are ordered by "
                                        "severity, strongest first)."),
                "limit": limit_schema(50, 1000, "Most divergent opcodes to return (default 50)."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=DATA_SCHEMA,
    )
]
