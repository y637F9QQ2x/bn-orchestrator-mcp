"""Adapter for the rpc-callback-triviality plugin (RPC Security-Callback Triviality Verdict): a bn_analysis tool.

The plugin core classifies each RPC interface registration's security callback into a strength class from
the facts a caller read from Binary Ninja: the resolved callback address, the value-set of the status the
callback returns at each return site, the callee inventory, the explicit call-attribute reads and the
branch/guard facts.  The classes, most fail-open first:

* ``always-allow``   - the body has return sites and every one is known to return only RPC_S_OK, so the
  callback authorizes nothing regardless of the caller (the LSM denial-of-service shape, CVE-2022-37998 /
  CVE-2022-37973).
* ``attribute-blind``- the body reads no call attribute or auth client, so its return value rests on nothing
  about the caller's authenticated identity.
* ``real-check``     - the body reads a call attribute or branches on the opnum, the authentication level,
  the client SID or the protocol sequence.

``no-callback`` is reported separately (a registration with no security callback is not automatically
fail-open unless RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH is set).

The core cannot build any of these facts from a file: the resolved callback address comes from
bn_resolve_dispatch, the return value-sets from bn_possible_values, the callee inventory from bn_callees and
the branch facts from bn_guards.  So the single tool is bn_analysis: the caller supplies the structured facts
and the core composes the verdict, never from the bytes.  Addresses are accepted as an integer or a
decimal/``0x`` hex string (a kernel callback address exceeds the JSON-safe integer range) and are returned as
``0x`` hex strings; a return status is an integer or the string ``"RPC_S_OK"``.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..errors import InputError
from .base import (
    SAFE_INTEGER,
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

PLUGIN_ID = "rpc-callback-triviality"
PACKAGE = "rpc_callback_triviality"

#: Bounds sized for what a model relays in one call, each far below the core's own caps (65536
#: registrations / return sites / callees / attribute reads / branches, 4096 values per site), so a verdict
#: from this adapter is never withheld for a truncated input; the core still re-validates every list.
MAX_REGISTRATIONS = 4096  # core.classify.MAX_REGISTRATIONS is 65536
MAX_RETURNS = 4096  # core.returns.MAX_RETURNS is 65536
MAX_VALUES = 1024  # core.returns.MAX_VALUES is 4096
MAX_CALLEES = 4096  # core.attributes.MAX_CALLEES is 65536
MAX_ATTRIBUTE_READS = 4096  # core.attributes.MAX_ATTRIBUTE_READS is 65536
MAX_BRANCHES = 4096  # core.classify.MAX_BRANCHES is 65536
MAX_FLAGS = 256  # core.classify.MAX_FLAGS is 65536
MAX_NAME_CHARS = 1024  # longest identifier (interface, callback name, operand, flag) accepted

#: Most attribute reads returned per row: a callee-derived read for each recognized callee plus every
#: explicit read, so the sum of the two input caps.
MAX_OUT_ATTRIBUTE_READS = MAX_CALLEES + MAX_ATTRIBUTE_READS

#: The core's verdict vocabulary (rpc_callback_triviality.core.model), most fail-open first.
VERDICTS = ["always-allow", "attribute-blind", "real-check", "no-callback"]

#: Branch operand classes counted as a genuine authorization check
#: (rpc_callback_triviality.core.model.AUTHORIZATION_CATEGORIES). The core keeps only branches in one of these
#: classes in a verdict's authorization_branches, so the output category is always one of these four.
AUTHORIZATION_CATEGORIES = ["procnum", "auth_level", "sid", "protseq"]

# ---------------------------------------------------------------------------
# input schemas
# ---------------------------------------------------------------------------

#: A single return status: an integer status or the string "RPC_S_OK" (any 0x/decimal status string the core
#: parses with int(text, 0)).  A status wider than the JSON-safe integer range is given as a hex string.
_STATUS = {
    "type": ["integer", "string"],
    "minimum": 0,
    "maximum": SAFE_INTEGER,
    "maxLength": 64,
    "description": "A return status: an integer (RPC_S_OK is 0) or a string ('RPC_S_OK', '0x6f7').",
}

RETURN_SITE_SCHEMA = object_schema(
    {
        "address": address_schema("Address of this return site (optional). From bn_possible_values on the "
                                  "return operand."),
        "values": {
            "type": "array",
            "maxItems": MAX_VALUES,
            "items": _STATUS,
            "description": "The resolved value-set of the status returned here (bn_possible_values). A site "
            "whose value-set is empty or absent is unresolved and cannot be claimed to return RPC_S_OK.",
        },
        "value": dict(_STATUS, description="A single return status in place of values (optional)."),
        "resolved": {
            "type": "boolean",
            "description": "Whether the value-set is fully resolved (optional; default: true when a non-empty "
            "value-set is given, else false). An unresolved site is never treated as always-allow.",
        },
    },
    [],
)

ATTRIBUTE_READ_SCHEMA = object_schema(
    {
        "name": {"type": "string", "maxLength": MAX_NAME_CHARS,
                 "description": "The callee or struct field that performed the read (for example "
                 "RpcServerInqCallAttributes or RPC_CALL_ATTRIBUTES)."},
        "address": address_schema("Address of the read (optional)."),
        "kind": {"type": "string", "maxLength": MAX_NAME_CHARS,
                 "description": "The attribute category read (optional; inferred from the name when omitted, "
                 "for example call_attributes or auth_client)."},
    },
    [],
)

BRANCH_SCHEMA = object_schema(
    {
        "address": address_schema("Address of the branch/guard (optional). From bn_guards."),
        "operand": {"type": "string", "maxLength": MAX_NAME_CHARS,
                    "description": "The operand the branch tests (optional); its name is classified into "
                    "procnum, auth_level, sid, protseq or other when category is not given."},
        "category": {"type": "string", "maxLength": MAX_NAME_CHARS,
                     "description": "The operand category, when already known (optional): procnum, auth_level, "
                     "sid or protseq counts as a genuine authorization check; anything else is 'other'."},
        "relation": {"type": "string", "maxLength": MAX_NAME_CHARS,
                     "description": "The comparison relation, when known (optional)."},
    },
    [],
)

CALLBACK_BODY_SCHEMA = object_schema(
    {
        "returns": {
            "type": "array",
            "maxItems": MAX_RETURNS,
            "items": RETURN_SITE_SCHEMA,
            "description": "The callback's return sites, each with the value-set of the status it returns "
            "(bn_possible_values on each return operand).",
        },
        "callees": {
            "type": "array",
            "maxItems": MAX_CALLEES,
            "items": {"type": "string", "maxLength": MAX_NAME_CHARS},
            "description": "The names of the functions the callback body calls (bn_callees). A callee that "
            "reads a call attribute or the auth client (RpcServerInqCallAttributes, RpcBindingInqAuthClient "
            "and the like) is recognized by name as an attribute read.",
        },
        "attribute_reads": {
            "type": "array",
            "maxItems": MAX_ATTRIBUTE_READS,
            "items": ATTRIBUTE_READ_SCHEMA,
            "description": "Explicit call-attribute / auth-client reads that are not plain calls (a "
            "RPC_CALL_ATTRIBUTES struct-field read), each {name, address, kind}. Optional; the callees list "
            "already covers attribute-reading calls.",
        },
        "branches": {
            "type": "array",
            "maxItems": MAX_BRANCHES,
            "items": BRANCH_SCHEMA,
            "description": "The branch/guard facts in the callback body, each {operand, category, address, "
            "relation} (bn_guards). A branch on the opnum, the auth level, the client SID or the protocol "
            "sequence is a genuine authorization check.",
        },
    },
    [],
    description="The callback body facts (the deep-verb output for the resolved callback function). Omit for "
    "a registration with no security callback.",
)

REGISTRATION_SCHEMA = object_schema(
    {
        "interface": {"type": "string", "maxLength": MAX_NAME_CHARS,
                      "description": "The interface identity, typically its UUID string (optional)."},
        "interface_name": {"type": "string", "maxLength": MAX_NAME_CHARS,
                           "description": "A human-readable interface name (optional label)."},
        "callback_address": address_schema("The resolved security-callback address (bn_resolve_dispatch). "
                                           "Present with no callback body still counts as a registered "
                                           "callback. Omit together with callback for a no-callback "
                                           "registration."),
        "callback_name": {"type": "string", "maxLength": MAX_NAME_CHARS,
                          "description": "The callback function's name (optional label)."},
        "flags": {
            "type": "array",
            "maxItems": MAX_FLAGS,
            "items": {"type": "string", "maxLength": MAX_NAME_CHARS},
            "description": "The interface registration flags (optional). RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH "
            "makes a no-callback registration a finding.",
        },
        "callback": CALLBACK_BODY_SCHEMA,
    },
    [],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "registrations": {
            "type": "array",
            "maxItems": MAX_REGISTRATIONS,
            "items": REGISTRATION_SCHEMA,
            "description": "One entry per RPC interface registration, each {interface, callback_address, "
            "callback: {returns, callees, branches, ...}, flags}. From Binary Ninja: resolve each "
            "interface's security callback (bn_resolve_dispatch), then run bn_possible_values on its return "
            "operands, bn_callees on its body and bn_guards on its branches.",
        },
    },
    ["registrations"],
    description="The RPC interface registrations and their security-callback body facts, read from Binary "
    "Ninja.",
)

# ---------------------------------------------------------------------------
# output schema
# ---------------------------------------------------------------------------

_HEXADDR_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
_STR_OR_NULL = {"type": ["string", "null"]}

_RETURN_OUT = {
    "type": "object",
    "required": ["address", "values", "resolved"],
    "properties": {
        "address": dict(_HEXADDR_OR_NULL),
        "values": {"type": "array", "maxItems": MAX_VALUES, "items": {"type": "integer"}},
        "resolved": {"type": "boolean"},
    },
}

_ATTRIBUTE_OUT = {
    "type": "object",
    "required": ["address", "name", "kind"],
    "properties": {"address": dict(_HEXADDR_OR_NULL), "name": {"type": "string"}, "kind": {"type": "string"}},
}

_BRANCH_OUT = {
    "type": "object",
    "required": ["address", "operand", "category", "relation"],
    "properties": {
        "address": dict(_HEXADDR_OR_NULL),
        "operand": dict(_STR_OR_NULL),
        "category": {"enum": AUTHORIZATION_CATEGORIES,
                     "description": "The operand class this branch tests. Always one of the authorization "
                     "categories (procnum = the opnum/ProcNum, auth_level = the authentication level, sid = the "
                     "client SID, protseq = the protocol sequence); only branches in one of these classes count "
                     "as a genuine authorization check and are kept here."},
        "relation": dict(_STR_OR_NULL),
    },
}

_ROW_OUT = {
    "type": "object",
    "required": ["interface", "interface_name", "callback_address", "callback_name", "has_callback", "flags",
                 "verdict", "is_trivial", "is_finding", "reads_attributes", "all_returns_allow", "return_count",
                 "deciding_return_count", "deciding_returns", "attribute_reads", "authorization_branches",
                 "reason", "notes"],
    "properties": {
        "interface": dict(_STR_OR_NULL),
        "interface_name": dict(_STR_OR_NULL),
        "callback_address": dict(_HEXADDR_OR_NULL),
        "callback_name": dict(_STR_OR_NULL),
        "has_callback": {"type": "boolean"},
        "flags": {"type": "array", "maxItems": MAX_FLAGS, "items": {"type": "string"}},
        "verdict": {"enum": VERDICTS},
        "is_trivial": {"type": "boolean"},
        "is_finding": {"type": "boolean"},
        "reads_attributes": {"type": "boolean"},
        "all_returns_allow": {"type": "boolean"},
        "return_count": {"type": "integer", "minimum": 0},
        "deciding_return_count": {"type": "integer", "minimum": 0},
        "deciding_returns": {"type": "array", "maxItems": MAX_RETURNS, "items": _RETURN_OUT},
        "attribute_reads": {"type": "array", "maxItems": MAX_OUT_ATTRIBUTE_READS, "items": _ATTRIBUTE_OUT},
        "authorization_branches": {"type": "array", "maxItems": MAX_BRANCHES, "items": _BRANCH_OUT},
        "reason": {"type": "string"},
        "notes": {"type": "array", "items": {"type": "string"}},
    },
}

_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": _ROW_OUT}, "total": {"type": "integer", "minimum": 0}},
}

DATA_SCHEMA = {
    "type": "object",
    "required": ["registration_count", "trivial_count", "finding_count", "counts", "findings_only", "verdicts"],
    "properties": {
        "registration_count": {"type": "integer", "minimum": 0},
        "trivial_count": {"type": "integer", "minimum": 0},
        "finding_count": {"type": "integer", "minimum": 0},
        "counts": {"type": "object", "required": VERDICTS,
                   "properties": {name: {"type": "integer", "minimum": 0} for name in VERDICTS}},
        "findings_only": {"type": "boolean"},
        "verdicts": _PAGE,
    },
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _hex(value: Optional[int]) -> Optional[str]:
    return None if value is None else hex_address(value)


def _normalize(analysis: Dict[str, Any]) -> Dict[str, Any]:
    """Convert every supplied address to an integer for the core; pass every other field through untouched.

    Addresses arrive as an integer or a decimal/``0x`` hex string (:func:`address_schema`), but the core's
    parsers accept only integers, so each one is converted here.  Statuses, names, flags and booleans are
    left for the core to re-validate and raise its own ParseError on.
    """
    registrations: List[Dict[str, Any]] = []
    for index, reg in enumerate(analysis["registrations"]):
        converted = dict(reg)
        if reg.get("callback_address") is not None:  # address_schema => int/str, never null
            converted["callback_address"] = parse_address(reg["callback_address"],
                                                           f"registrations[{index}].callback_address")
        body = reg.get("callback")
        if isinstance(body, dict):
            converted["callback"] = _normalize_body(body, index)
        registrations.append(converted)
    return {"registrations": registrations}


def _normalize_body(body: Dict[str, Any], index: int) -> Dict[str, Any]:
    field = f"registrations[{index}].callback"
    converted = dict(body)
    if isinstance(body.get("returns"), list):
        converted["returns"] = [_with_addr(site, f"{field}.returns[{i}].address")
                                for i, site in enumerate(body["returns"])]
    if isinstance(body.get("attribute_reads"), list):
        converted["attribute_reads"] = [_with_addr(read, f"{field}.attribute_reads[{i}].address")
                                        for i, read in enumerate(body["attribute_reads"])]
    if isinstance(body.get("branches"), list):
        converted["branches"] = [_with_addr(branch, f"{field}.branches[{i}].address")
                                 for i, branch in enumerate(body["branches"])]
    return converted


def _with_addr(entry: Dict[str, Any], field: str) -> Dict[str, Any]:
    """A copy of ``entry`` with its ``address`` converted to an int when present (schema => object)."""
    converted = dict(entry)
    if entry.get("address") is not None:
        converted["address"] = parse_address(entry["address"], field)
    return converted


def _row(verdict: Any, report_mod: Any) -> Dict[str, Any]:
    """One curated result row from a core CallbackVerdict (addresses to hex, is_finding added)."""
    raw = report_mod.verdict_to_dict(verdict)
    return {
        "interface": raw["interface"],
        "interface_name": raw["interface_name"],
        "callback_address": _hex(raw["callback_address"]),
        "callback_name": raw["callback_name"],
        "has_callback": raw["has_callback"],
        "flags": list(raw["flags"]),
        "verdict": raw["verdict"],
        "is_trivial": raw["is_trivial"],
        "is_finding": verdict.is_finding,
        "reads_attributes": raw["reads_attributes"],
        "all_returns_allow": raw["all_returns_allow"],
        "return_count": raw["return_count"],
        "deciding_return_count": raw["deciding_return_count"],
        "deciding_returns": [{"address": _hex(site["address"]), "values": list(site["values"]),
                              "resolved": site["resolved"]} for site in raw["deciding_returns"]],
        "attribute_reads": [{"address": _hex(read["address"]), "name": read["name"], "kind": read["kind"]}
                            for read in raw["attribute_reads"]],
        "authorization_branches": [{"address": _hex(branch["address"]), "operand": branch["operand"],
                                    "category": branch["category"], "relation": branch["relation"]}
                                   for branch in raw["authorization_branches"]],
        "reason": raw["reason"],
        "notes": list(raw["notes"]),
    }


# ---------------------------------------------------------------------------
# rpc-callback-triviality.classify
# ---------------------------------------------------------------------------


def _classify(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    classify_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "classify")  # .classify(data) -> (CallbackVerdict, ...)
    report_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "report")  # .verdict_to_dict(verdict) -> dict
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    ctx.check()
    data = _normalize(args["analysis"])
    try:
        verdicts = classify_mod.classify(data)
    except errors.ParseError as exc:  # the caller supplied inconsistent facts; never analysis_failed
        raise InputError(f"the supplied registration data is malformed: {exc}") from None

    findings_only = args["findings_only"]
    counts = {name: 0 for name in VERDICTS}
    trivial_count = 0
    finding_count = 0
    rows: List[Dict[str, Any]] = []
    for index, verdict in enumerate(verdicts):
        if index % 256 == 0:
            ctx.check()
        counts[verdict.verdict] = counts.get(verdict.verdict, 0) + 1
        if verdict.is_trivial:
            trivial_count += 1
        if verdict.is_finding:
            finding_count += 1
        if findings_only and not verdict.is_finding:
            continue
        rows.append(_row(verdict, report_mod))

    if findings_only and finding_count == 0 and verdicts:
        ctx.warn("no trivial (always-allow or attribute-blind) callback and no fail-open no-callback "
                 "registration was found among the supplied registrations; set findings_only to false to see "
                 "every verdict.")
    data_out = {
        "registration_count": len(verdicts),
        "trivial_count": trivial_count,
        "finding_count": finding_count,
        "counts": {name: counts[name] for name in VERDICTS},
        "findings_only": findings_only,
        "verdicts": ctx.page(rows, args["offset"], args["limit"]),
    }
    return ToolResult(data_out)


TOOLS = [
    define_tool(
        name="rpc-callback-triviality.classify",
        title="Classify RPC security-callback authorization triviality",
        description=(
            "Classify each RPC interface registration's security callback into a strength class from facts "
            "read in Binary Ninja: the resolved callback address, the value-set of the status returned at each "
            "return site, the callee inventory, the call-attribute reads and the branch facts. A callback is "
            "always-allow when every resolved return site returns only RPC_S_OK (it authorizes nothing, the "
            "LSM denial-of-service shape), attribute-blind when it reads no call attribute or auth client, or "
            "real-check when it reads an attribute or branches on the opnum, auth level, client SID or "
            "protocol sequence; a registration with no callback is reported as no-callback. Returns one "
            "verdict per registration with the deciding evidence and the per-class counts. The verdict is "
            "relative to the supplied facts: a partial callee or branch extraction can make a real check look "
            "attribute-blind."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_resolve_dispatch", "bn_possible_values", "bn_callees", "bn_guards", "bn_functions"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "findings_only": {
                    "type": "boolean",
                    "default": False,
                    "description": "When true, return only the findings (trivial callbacks and no-callback "
                    "registrations with RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH); the counts still cover every "
                    "registration. Default false.",
                },
                "offset": offset_schema("Index of the first verdict to return."),
                "limit": limit_schema(50, 1000, "Most verdicts to return (default 50)."),
            },
            ["analysis"],
        ),
        impl=_classify,
        data_schema=DATA_SCHEMA,
    )
]
