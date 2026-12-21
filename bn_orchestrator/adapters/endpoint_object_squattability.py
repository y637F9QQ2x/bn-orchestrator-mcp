"""Adapter for the endpoint-object-squattability plugin (Endpoint And Named-Object Squattability Map):
a bn_analysis tool.

The plugin composes two first-writer surfaces a caller read from Binary Ninja into one squattability map:
the RPC endpoint-registration call sites (RpcEpRegister / RpcEpRegisterNoReplace and the
RpcServerUseProtseq[Ep] / RpcServerUseAllProtseqs protocol-sequence binds) and the named-object creation
call sites (named pipe, ALPC/LPC port, event, mutex, section, semaphore, timer, job), each with the
creation-flag and security-descriptor operands the caller resolved by a backward slice or a value-set. The
core correlates an endpoint-mapper registration with the binary-wide protocol-sequence inventory (the
cross-component tell no single call site carries) and classifies each site against three postures:

* ``EPM-dynamic-first-writer`` - a dynamic RPC endpoint registered with no fixed endpoint, so the endpoint
  mapper hands clients the first registrant.
* ``pipe-without-FIRST_PIPE_INSTANCE`` - a named pipe server created without FILE_FLAG_FIRST_PIPE_INSTANCE,
  so a pre-creating process keeps the first instance and its DACL.
* ``port/object-without-SD`` - an ALPC port or named event/section/mutex/semaphore/timer created with a NULL
  or permissive security descriptor in a shared namespace.

The core never parses bytes and reads no file: it consumes the structured facts the caller supplies and
makes every squattability decision, so the one tool is bn_analysis. Addresses and the creation-flag operand
are accepted as an integer or a decimal/``0x`` hex string (a creation-flag operand can exceed the JSON-safe
integer range) and every address is returned as a ``0x`` hex string.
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

PLUGIN_ID = "endpoint-object-squattability"
PACKAGE = "endpoint_object_squattability"

#: Per-surface site caps sized for what a model relays in one call; far below the core's own
#: endpoint_object_squattability.core.model.MAX_SITES (65536), so the schema rejects an oversized list
#: before the core would silently truncate it.
MAX_REGISTRATIONS = 4096
MAX_OBJECTS = 4096
#: Longest callee label accepted (endpoint_object_squattability.core.model.MAX_LABEL).
MAX_LABEL = 256
#: Longest resolved endpoint or object name accepted (endpoint_object_squattability.core.model.MAX_NAME).
MAX_NAME = 1024

#: The core's fixed vocabularies (endpoint_object_squattability.core.model), repeated here for the schemas.
CATEGORIES = ["EPM-dynamic-first-writer", "pipe-without-FIRST_PIPE_INSTANCE", "port/object-without-SD"]
SEVERITIES = ["high", "medium", "low"]
SURFACES = ["endpoint", "object"]
OBJECT_KINDS = ["pipe", "port", "event", "mutex", "section", "semaphore", "timer", "job", "other"]
EP_POSTURES = ["fixed", "dynamic", "unknown"]
SD_POSTURES = ["null", "permissive", "present", "unknown"]
COUNT_FIELDS = ["registrations", "objects", "fixed_endpoints", "dynamic_endpoints"]

# ---------------------------------------------------------------------------
# input schema
# ---------------------------------------------------------------------------

_HEXADDR_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}

REGISTRATION_ITEM = object_schema(
    {
        "api": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_LABEL,
            "description": "Callee label of the registration site (for example RpcEpRegister, "
            "RpcEpRegisterNoReplace, RpcServerUseProtseqEp, RpcServerUseProtseq or RpcServerUseAllProtseqs). "
            "Decoration such as combase.dll! or __imp_ is stripped before matching. From Binary Ninja: the "
            "symbol at the direct call target (bn_callees / decompile_function). Sites whose callee is not a "
            "tracked registration API are ignored.",
        },
        "addr": address_schema("Address of this registration call site (bn_functions / get_il)."),
        "endpoint": {
            "type": "string",
            "maxLength": MAX_NAME,
            "description": "Resolved endpoint string when known (for RpcServerUseProtseqEp), else omit. From "
            "Binary Ninja: the constant the endpoint operand resolves to (bn_possible_values / "
            "bn_backward_slice / bn_strings).",
        },
        "endpoint_posture": {
            "enum": EP_POSTURES,
            "default": "unknown",
            "description": "Whether this site's endpoint is fixed (a well-known string), dynamic (assigned by "
            "the endpoint mapper, no fixed endpoint) or unknown (unresolved). From a value-set over the "
            "endpoint operand (bn_possible_values); default unknown, letting the binary-wide "
            "protocol-sequence inventory decide.",
        },
    },
    ["api", "addr"],
)

OBJECT_ITEM = object_schema(
    {
        "api": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_LABEL,
            "description": "Callee label of the object-creation site (for example CreateNamedPipeW, "
            "NtAlpcCreatePort, CreateEventW, CreateFileMappingW). Decoration is stripped before matching. From "
            "Binary Ninja: the symbol at the direct call target (bn_callees / decompile_function).",
        },
        "addr": address_schema("Address of this object-creation call site (bn_functions / get_il)."),
        "kind": {
            "enum": OBJECT_KINDS,
            "description": "Object kind this site creates. Optional: when omitted it is inferred from the api. "
            "Supply it for an Nt*/Alpc* callee whose kind the api name does not reveal.",
        },
        "flags": address_schema(
            "Resolved creation-flag operand (a named pipe's dwOpenMode), an integer or a decimal/0x hex "
            "string. Omit when the operand could not be resolved to a constant, so the pipe is reported as a "
            "review row rather than a false positive. From bn_possible_values / bn_backward_slice over the "
            "flag operand."
        ),
        "security": {
            "enum": SD_POSTURES,
            "default": "unknown",
            "description": "Security-descriptor posture: null (a NULL descriptor, the token default DACL), "
            "permissive (an explicit NULL DACL granting everyone), present (an explicit non-empty descriptor, "
            "clean) or unknown (unresolved, a review row). From a value-set over the security-descriptor "
            "operand (bn_possible_values / bn_backward_slice); default unknown.",
        },
        "name": {
            "type": "string",
            "maxLength": MAX_NAME,
            "description": "Resolved object name when known (used to classify the namespace: Global\\, Local\\, "
            "an object-manager path). Omit when the name is unresolved. From bn_strings / bn_backward_slice.",
        },
        "anonymous": {
            "type": "boolean",
            "description": "True when the object is definitely unnamed (a NULL name operand), so it is private "
            "and never reported; false when it is definitely named; omit when unknown.",
        },
    },
    ["api", "addr"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "registrations": {
            "type": "array",
            "maxItems": MAX_REGISTRATIONS,
            "description": "Every RPC endpoint-registration and protocol-sequence call site, each {api, addr, "
            "endpoint?, endpoint_posture?}. From Binary Ninja: walk the High Level IL calls (get_il), resolve "
            "each direct callee (bn_callees), keep the RpcEpRegister* and RpcServerUseProtseq* / "
            "RpcServerUseAllProtseqs sites, and resolve the endpoint operand with a value-set or backward "
            "slice. Optional; an empty list yields a clean endpoint surface.",
            "items": REGISTRATION_ITEM,
        },
        "objects": {
            "type": "array",
            "maxItems": MAX_OBJECTS,
            "description": "Every named-object creation call site, each {api, addr, kind?, flags?, security?, "
            "name?, anonymous?}. From Binary Ninja: walk the High Level IL calls (get_il), resolve each direct "
            "callee (bn_callees), keep the tracked creation APIs, and resolve the creation-flag, "
            "security-descriptor and name operands with a value-set or backward slice. Optional; an empty "
            "list yields a clean object surface.",
            "items": OBJECT_ITEM,
        },
    },
    [],
    description="The RPC endpoint-registration and named-object creation sites of one binary, with the "
    "creation-flag and security-descriptor operands resolved, read from Binary Ninja.",
)

# ---------------------------------------------------------------------------
# output schema
# ---------------------------------------------------------------------------

#: The complete closed value set of a row's ``kind`` field. A row comes from one of two classifiers: the
#: object classifier (endpoint_object_squattability.core.objsites) sets ``kind`` to the ObjSite kind, one of
#: OBJECT_KINDS; the endpoint classifier (core.regsites.classify_registrations) emits a row only for an
#: endpoint-mapper registration, so the sole endpoint kinds that reach a row are ``ep_register``
#: (RpcEpRegister) and ``ep_register_no_replace`` (RpcEpRegisterNoReplace).
ROW_KINDS = list(OBJECT_KINDS) + ["ep_register", "ep_register_no_replace"]

_ROW_OUT = {
    "type": "object",
    "required": ["category", "severity", "surface", "message", "addr", "api", "kind"],
    "properties": {
        "category": {"enum": CATEGORIES, "description": "Which first-writer posture this row reports."},
        "severity": {
            "enum": SEVERITIES,
            "description": "Row severity (high, medium or low); rows are returned high first. An inferred "
            "EPM-dynamic verdict is medium and an unresolved-operand review row is low.",
        },
        "surface": {
            "enum": SURFACES,
            "description": "The surface the row belongs to: 'endpoint' (an RPC endpoint registration) or "
            "'object' (a named-object creation site).",
        },
        "message": {
            "type": "string",
            "description": "A single-line human-readable explanation of why the site is first-writer "
            "squattable, naming the site and the operand that drove the verdict.",
        },
        "addr": dict(
            _HEXADDR_OR_NULL,
            description="Address of the call site this row names, as a 0x hex string; null when the row names "
            "no address.",
        ),
        "api": {
            "type": "string",
            "description": "Callee label of the site (for example RpcEpRegister or CreateNamedPipeW), as "
            "supplied in the analysis.",
        },
        "kind": {
            "enum": ROW_KINDS,
            "description": "The object kind when surface=object (one of pipe, port, event, mutex, section, "
            "semaphore, timer, job, other) or the RPC registration kind when surface=endpoint (ep_register for "
            "RpcEpRegister, ep_register_no_replace for RpcEpRegisterNoReplace).",
        },
    },
}

_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": _ROW_OUT}, "total": {"type": "integer", "minimum": 0}},
}

DATA_SCHEMA = {
    "type": "object",
    "required": ["clean", "counts", "by_category", "by_severity", "rows", "truncated"],
    "properties": {
        "clean": {"type": "boolean"},
        "counts": {
            "type": "object",
            "required": COUNT_FIELDS,
            "properties": {field: {"type": "integer", "minimum": 0} for field in COUNT_FIELDS},
        },
        "by_category": {
            "type": "object",
            "required": CATEGORIES,
            "properties": {category: {"type": "integer", "minimum": 0} for category in CATEGORIES},
        },
        "by_severity": {
            "type": "object",
            "required": SEVERITIES,
            "properties": {severity: {"type": "integer", "minimum": 0} for severity in SEVERITIES},
        },
        "rows": _PAGE,
        "truncated": {"type": "array", "items": {"type": "string"}},
    },
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _addr_out(value: Optional[int]) -> Optional[str]:
    """An address as a 0x hex string, or null when a row does not name a site address."""
    return None if value is None else hex_address(value)


def _normalize(analysis: Dict[str, Any]) -> Dict[str, Any]:
    """Convert every address, and each object's creation-flag operand, to an integer for the core.

    Addresses and the flag operand arrive as an integer or a decimal/0x hex string
    (:func:`address_schema`); the core works in integers and re-validates every other field itself (and
    raises its own ParseError on anything malformed), so each present field is passed through untouched.
    """
    raw: Dict[str, Any] = {}
    if "registrations" in analysis:
        regs: List[Dict[str, Any]] = []
        for index, site in enumerate(analysis["registrations"]):
            converted = dict(site)
            converted["addr"] = parse_address(site.get("addr"), f"registrations[{index}].addr")
            regs.append(converted)
        raw["registrations"] = regs
    if "objects" in analysis:
        objs: List[Dict[str, Any]] = []
        for index, site in enumerate(analysis["objects"]):
            converted = dict(site)
            converted["addr"] = parse_address(site.get("addr"), f"objects[{index}].addr")
            if "flags" in site:
                converted["flags"] = parse_address(site["flags"], f"objects[{index}].flags")
            objs.append(converted)
        raw["objects"] = objs
    return raw


# ---------------------------------------------------------------------------
# endpoint-object-squattability.scan
# ---------------------------------------------------------------------------


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    report_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "report")  # .analyze(raw) / .to_summary(report)
    errors_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")  # .ParseError
    ctx.check()
    raw = _normalize(args["analysis"])
    try:
        report = report_mod.analyze(raw)
    except errors_mod.ParseError as exc:  # the caller supplied inconsistent facts; never analysis_failed
        raise InputError(f"the supplied squattability facts are malformed: {exc}") from None
    ctx.check()
    summary = report_mod.to_summary(report)
    for note in summary["truncated"]:
        ctx.warn(note)
    if summary["truncated"]:
        ctx.mark_truncated("an input list or the work budget hit a core cap; " + "; ".join(summary["truncated"]))
    rows = [
        {
            "category": row["category"],
            "severity": row["severity"],
            "surface": row["surface"],
            "message": row["message"],
            "addr": _addr_out(row["addr"]),
            "api": row["api"],
            "kind": row["kind"],
        }
        for row in summary["rows"]  # already ordered high severity first by the core
    ]
    counts = summary["counts"]
    data = {
        "clean": summary["clean"],
        "counts": {field: int(counts[field]) for field in COUNT_FIELDS},
        "by_category": {category: int(summary["by_category"][category]) for category in CATEGORIES},
        "by_severity": {severity: int(summary["by_severity"][severity]) for severity in SEVERITIES},
        "rows": ctx.page(rows, args["offset"], args["limit"]),
        "truncated": list(summary["truncated"]),
    }
    if not raw.get("registrations") and not raw.get("objects"):
        ctx.warn(
            "no endpoint-registration or object-creation sites were supplied, so the map is empty; feed the "
            "RpcEpRegister / RpcServerUseProtseq* and named-object creation sites from Binary Ninja. A site "
            "missing from the supplied data can hide a squattable surface."
        )
    return ToolResult(data)


TOOLS = [
    define_tool(
        name="endpoint-object-squattability.scan",
        title="Map RPC-endpoint and named-object first-writer squattability",
        description=(
            "Compose the RPC endpoint-registration and named-object creation sites a caller read from Binary "
            "Ninja into one first-writer squattability map. Classifies each site against three postures: a "
            "dynamic RPC endpoint registered with no fixed endpoint (EPM-dynamic-first-writer), a named pipe "
            "created without FILE_FLAG_FIRST_PIPE_INSTANCE (pipe-without-FIRST_PIPE_INSTANCE), and an ALPC "
            "port or named event/section/mutex/semaphore/timer created with a NULL or permissive security "
            "descriptor in a shared namespace (port/object-without-SD). An endpoint-mapper registration is "
            "correlated with the binary-wide protocol-sequence inventory. Returns the squattability rows "
            "(each with a severity, a one-line message and the site it names), the inventory counts and the "
            "per-category and per-severity totals. The map is relative to the supplied data: a site missing "
            "from it can hide a squattable surface. Detection only."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "get_il", "bn_callees", "bn_backward_slice", "bn_possible_values",
                    "bn_strings"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first squattability row to return (rows are ordered by "
                                        "severity, high first)."),
                "limit": limit_schema(100, 1000, "Most squattability rows to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=DATA_SCHEMA,
    )
]
