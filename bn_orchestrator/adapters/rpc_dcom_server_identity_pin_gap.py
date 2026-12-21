"""Adapter for the rpc-dcom-server-identity-pin-gap plugin (Server Identity Pin Gap): a bn_analysis tool.

The plugin core composes structured RPC/DCOM client analysis into a per-call-site server-identity pin-gap
verdict. A client that issues an outbound RPC or DCOM call and trusts whoever answers, without pinning the
identity of the server it talks to, is a confused deputy (CWE-295, CWE-300, CWE-940, CWE-441): a rogue server
that registers the endpoint first, or wins the Endpoint Mapper race, takes over the real server's identity.
For every client binding or unmarshal site the core correlates three facts the caller reads from Binary
Ninja - the binding family (an RPC client binding or a DCOM unmarshal), the server-identity pin from the
authentication-info / RPC_SECURITY_QOS argument slice, and the guard dominance and reach to a privileged
sink - and emits one named verdict.

The core parses no bytes and reads no file: it consumes the analysis data the caller supplies, so this is a
single ``bn_analysis`` tool. There is no raw_bytes or none tool.

* ``rpc-dcom-server-identity-pin-gap.scan`` (bn_analysis): audit one client module's binding/unmarshal call
  sites and return the per-site pin-gap rows (``core.report.audit_server_pinning`` over
  ``core.dominance.analyze_module``), gaps ranked first.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..errors import InputError
from .base import (
    BN_ANALYSIS,
    CallContext,
    ToolResult,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
)

PLUGIN_ID = "rpc-dcom-server-identity-pin-gap"
PACKAGE = "rpc_dcom_server_identity_pin_gap"

#: More call sites than a model can relay in one call, and far below the core's own 65536-site cap
#: (rpc_dcom_server_identity_pin_gap.core.model.Limits.max_sites), so the core never truncates this input.
MAX_SITES = 20_000
#: Longest identifier (callee, site label, function, sink, SPN) accepted; matches the core's max_name_len
#: (rpc_dcom_server_identity_pin_gap.core.model.Limits.max_name_len), so a schema-valid string never trips
#: the core's own length guard.
MAX_NAME_CHARS = 4096

#: The core's fixed vocabularies (rpc_dcom_server_identity_pin_gap.core.model), repeated here for the schemas.
VERDICTS = ["pin-gap", "likely-pin-gap", "weak-pin", "unresolved", "pinned", "no-sink", "not-applicable"]
BIND_KINDS = ["rpc-binding", "dcom-unmarshal", "other"]
CHANNELS = ["none", "weak", "unknown", "strong"]
#: The AuthnLevel member names row.level.name can carry (core.model.AuthnLevel).
AUTHN_LEVEL_NAMES = ["UNKNOWN", "DEFAULT", "NONE", "CONNECT", "CALL", "PKT", "PKT_INTEGRITY", "PKT_PRIVACY"]

# ---------------------------------------------------------------------------
# input schema
# ---------------------------------------------------------------------------

_NAME = {"type": "string", "minLength": 1, "maxLength": MAX_NAME_CHARS}

SITE_ITEM = object_schema(
    {
        "callee": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_CHARS,
            "description": "Name of the function the client reaches at this call site: an RPC client binding "
            "(RpcBindingFromStringBinding, RpcStringBindingCompose, RpcBindingCreate) or a DCOM unmarshal "
            "(CoUnmarshalInterface, CoGetInstanceFromIStorage, CoGetObject). From Binary Ninja: the symbol at "
            "the call (bn_callees / list_imports). An unrecognized callee is reported not-applicable.",
        },
        "site": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "Optional label for this call site, echoed in the row (for example the call address "
            "\"0x180001200\"). From bn_functions / decompile_function.",
        },
        "function": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "Optional name of the function that contains the call site. From bn_functions.",
        },
        "set_auth_info": {
            "type": "boolean",
            "description": "True when an RpcBindingSetAuthInfo(Ex) call is on the path to the binding. Its "
            "presence (with authn_level / required_server_sid / server_princ_name) marks that an auth-info / "
            "QOS slice was supplied; with none of these an RPC binding is reported unresolved rather than "
            "guessed. From the backward slice (bn_backward_slice).",
        },
        "authn_level": {
            "type": ["integer", "string"],
            "minimum": 0,
            "maximum": 6,
            "maxLength": 64,
            "description": "Requested RPC authentication level as the SDK integer 0 to 6 (RPC_C_AUTHN_LEVEL_*) "
            "or a name/token (\"PKT_PRIVACY\", \"pkt_integrity\", \"none\"). DEFAULT (0) is the runtime default, "
            "not a gap. From the RpcBindingSetAuthInfo / RPC_SECURITY_QOS argument slice (bn_backward_slice).",
        },
        "required_server_sid": {
            "type": "boolean",
            "description": "True when the RPC_SECURITY_QOS names a RequiredServerSid (the server-identity pin). "
            "From the QOS argument slice (bn_backward_slice).",
        },
        "server_princ_name": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "The concrete ServerPrincName / SPN the QOS pins, if any (a non-empty value is a "
            "server-identity pin). From the QOS argument slice (bn_backward_slice).",
        },
        "attacker_reachable": {
            "type": "boolean",
            "description": "DCOM only: whether the unmarshalled OBJREF/moniker source is attacker-reachable. "
            "false marks an in-process or trusted source (reported not-applicable); when omitted the gap is "
            "reported as unconfirmed (likely-pin-gap). From the data-flow into the unmarshal (bn_backward_slice).",
        },
        "exporter_pinned": {
            "type": "boolean",
            "description": "DCOM only: true when the exporter / launch identity is pinned rather than trusting "
            "the wire OBJREF. From the unmarshal argument slice (bn_backward_slice).",
        },
        "privileged_sink": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "Name of the privileged call or returned-handle use the binding reaches, if any (a "
            "non-empty value implies reaches_privileged). From the forward reach (bn_call_paths).",
        },
        "reaches_privileged": {
            "type": "boolean",
            "description": "Whether an unpinned path from this binding reaches a privileged sink. false "
            "downgrades a gap to no-sink; when omitted the gap is reported as unconfirmed. From the forward "
            "reach (bn_call_paths).",
        },
        "pin_dominates_sink": {
            "type": "boolean",
            "description": "Whether the server-identity pin, when present, dominates the privileged call or "
            "returned-handle use. false means the pin is set after the use or off-path (a gap); when omitted "
            "the gap is reported as unconfirmed. From the dominance relation (bn_dominators).",
        },
    },
    ["callee"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "module": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "Optional name of the client module being audited (echoed in the result). From "
            "bn_functions / the loaded view.",
        },
        "sites": {
            "type": "array",
            "maxItems": MAX_SITES,
            "description": "The client binding and DCOM unmarshal call sites of the module, one per entry. From "
            "Binary Ninja: for every outbound binding/unmarshal call, supply {callee, site, function} plus the "
            "auth-info / QOS slice facts (set_auth_info, authn_level, required_server_sid, server_princ_name), "
            "the DCOM reachability facts (attacker_reachable, exporter_pinned) and the reach / dominance facts "
            "(privileged_sink, reaches_privileged, pin_dominates_sink). Every field except callee is optional.",
            "items": SITE_ITEM,
        },
    },
    ["sites"],
    description="One client module's RPC/DCOM binding and unmarshal call sites with their auth-info/QOS, "
    "reachability and dominance facts, obtained from Binary Ninja.",
)

# ---------------------------------------------------------------------------
# output schema
# ---------------------------------------------------------------------------

_BOOL_OR_NULL = {"type": ["boolean", "null"]}
_STR_OR_NULL = {"type": ["string", "null"]}

ROW_OUT = {
    "type": "object",
    "required": ["index", "site", "callee", "bind_kind", "function", "verdict", "score", "is_gap",
                 "authn_level", "authn_level_name", "channel", "identity_pinned", "set_auth_info",
                 "attacker_reachable", "exporter_pinned", "privileged_sink", "reaches_privileged",
                 "pin_dominates_sink", "reasons"],
    "properties": {
        "index": {"type": "integer", "minimum": 0},
        "site": dict(_STR_OR_NULL),
        "callee": {"type": "string"},
        "bind_kind": {"enum": BIND_KINDS},
        "function": dict(_STR_OR_NULL),
        "verdict": {"enum": VERDICTS,
                    "description": "Per-call-site server-identity pin verdict, most to least severe: pin-gap = "
                    "unpinned, attacker-reachable and reaches a privileged sink; likely-pin-gap = gap shape with "
                    "an unconfirmed fact (reachability/reach/dominance omitted); weak-pin = pinned but over a weak "
                    "channel; unresolved = insufficient slice facts to decide; pinned = server identity is pinned; "
                    "no-sink = unpinned but reaches no privileged sink; not-applicable = unrecognized callee or a "
                    "trusted/in-process source."},
        "score": {"type": "integer", "minimum": 0, "maximum": 90,
                   "description": "Severity ranking derived from the verdict (pin-gap 90, likely-pin-gap 60, "
                   "weak-pin 35, unresolved 15, pinned 5, no-sink 2, not-applicable 0); higher means stronger "
                   "pin-gap evidence. Rows are returned ordered by descending score."},
        "is_gap": {"type": "boolean"},
        "authn_level": {"type": "integer", "minimum": -1, "maximum": 6,
                        "description": "Requested RPC authentication level as the SDK integer: -1 = UNKNOWN (level "
                        "absent or unparseable), 0 = DEFAULT (runtime default, not itself a gap), 1..6 = NONE, "
                        "CONNECT, CALL, PKT, PKT_INTEGRITY, PKT_PRIVACY."},
        "authn_level_name": {"enum": AUTHN_LEVEL_NAMES,
                             "description": "Name of authn_level (core.model.AuthnLevel); UNKNOWN = level absent "
                             "or unparseable, DEFAULT = runtime default."},
        "channel": {"enum": CHANNELS,
                    "description": "How well the client authenticates the channel, as a pin precondition: none = "
                    "no RpcBindingSetAuthInfo or explicit RPC_C_AUTHN_LEVEL_NONE; weak = a level below "
                    "PKT_INTEGRITY; strong = PKT_INTEGRITY or PKT_PRIVACY; unknown = the runtime-chosen default or "
                    "an unparseable level (the runtime may upgrade it)."},
        "identity_pinned": {"type": "boolean"},
        "set_auth_info": {"type": "boolean"},
        "attacker_reachable": dict(_BOOL_OR_NULL),
        "exporter_pinned": {"type": "boolean"},
        "privileged_sink": dict(_STR_OR_NULL),
        "reaches_privileged": dict(_BOOL_OR_NULL),
        "pin_dominates_sink": dict(_BOOL_OR_NULL),
        "reasons": {"type": "array", "items": {"type": "string"}},
    },
}

PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": ROW_OUT}, "total": {"type": "integer", "minimum": 0}},
}

DATA_SCHEMA = {
    "type": "object",
    "required": ["module", "sites_seen", "sites_analyzed", "gap_count", "counts", "rows"],
    "properties": {
        "module": dict(_STR_OR_NULL),
        "sites_seen": {"type": "integer", "minimum": 0},
        "sites_analyzed": {"type": "integer", "minimum": 0},
        "gap_count": {"type": "integer", "minimum": 0},
        "counts": {
            "type": "object",
            "required": VERDICTS,
            "properties": {verdict: {"type": "integer", "minimum": 0} for verdict in VERDICTS},
        },
        "rows": PAGE,
    },
}


# ---------------------------------------------------------------------------
# rpc-dcom-server-identity-pin-gap.scan
# ---------------------------------------------------------------------------


def _row_out(row: Dict[str, Any]) -> Dict[str, Any]:
    """One row of ``report_to_dict`` curated for output (empty labels become null)."""
    return {
        "index": row["index"],
        "site": row["site"] or None,
        "callee": row["callee"],
        "bind_kind": row["bind_kind"],
        "function": row["function"] or None,
        "verdict": row["verdict"],
        "score": row["score"],
        "is_gap": row["is_gap"],
        "authn_level": row["authn_level"],
        "authn_level_name": row["authn_level_name"],
        "channel": row["channel"],
        "identity_pinned": row["identity_pinned"],
        "set_auth_info": row["set_auth_info"],
        "attacker_reachable": row["attacker_reachable"],
        "exporter_pinned": row["exporter_pinned"],
        "privileged_sink": row["privileged_sink"] or None,
        "reaches_privileged": row["reaches_privileged"],
        "pin_dominates_sink": row["pin_dominates_sink"],
        "reasons": list(row["reasons"]),
    }


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    report_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "report")  # .audit_server_pinning(data) -> dict
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")  # .ParseError
    ctx.check()
    try:
        result = report_mod.audit_server_pinning(args["analysis"])
    except errors.ParseError as exc:  # the caller supplied malformed facts; never analysis_failed
        raise InputError(f"the supplied analysis is malformed: {exc}") from None
    ctx.check()
    rows: List[Dict[str, Any]] = [_row_out(row) for row in result["rows"]]
    # Rank the gaps first (highest score), then by the original site index: deterministic, and the most
    # severe findings page out first. The original position stays in each row's index field.
    rows.sort(key=lambda row: (-row["score"], row["index"]))
    for warning in result["warnings"]:
        ctx.warn(warning)
    if result["truncated"]:
        ctx.mark_truncated(
            f"the input listed at least {result['sites_seen']} call sites; only the first "
            f"{result['sites_analyzed']} were analyzed"
        )
    if not result["rows"]:
        ctx.warn("no call sites were supplied; add the client binding and unmarshal sites to analysis.sites")
    counts = {verdict: int(result["counts"].get(verdict, 0)) for verdict in VERDICTS}
    data = {
        "module": result["module"] or None,
        "sites_seen": result["sites_seen"],
        "sites_analyzed": result["sites_analyzed"],
        "gap_count": len(result["gap_sites"]),
        "counts": counts,
        "rows": ctx.page(rows, args["offset"], args["limit"]),
    }
    return ToolResult(data)


TOOLS = [
    define_tool(
        name="rpc-dcom-server-identity-pin-gap.scan",
        title="Scan a client module for RPC/DCOM server-identity pin gaps",
        description=(
            "Audit one RPC/DCOM client module's binding and unmarshal call sites for a server-identity pin "
            "gap: a client that issues an outbound call and trusts whoever answers without pinning the server "
            "identity, so a rogue server can take over the real server's place (CWE-295, CWE-300, CWE-940, "
            "CWE-441). For every call site the tool correlates the binding family, the server-identity pin "
            "from the authentication-info / RPC_SECURITY_QOS slice, and the guard dominance and reach to a "
            "privileged sink, all supplied by the caller from Binary Ninja, and emits one named verdict "
            "(pin-gap, likely-pin-gap, weak-pin, unresolved, pinned, no-sink or not-applicable). Returns the "
            "per-site rows ranked gaps first, with the verdict counts and the gap total. The verdict is "
            "relative to the supplied data: a missing callee, slice fact, reach or dominance fact can hide a "
            "gap or a pin. Detection only."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "bn_callees", "bn_backward_slice", "bn_call_paths", "bn_dominators"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first row to return (rows are ranked gaps first)."),
                "limit": limit_schema(100, 1000, "Most rows to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=DATA_SCHEMA,
    )
]
