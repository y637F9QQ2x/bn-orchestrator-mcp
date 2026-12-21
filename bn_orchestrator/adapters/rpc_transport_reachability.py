"""Adapter for the rpc-transport-reachability plugin (RPC Transport Reachability): a bn_analysis tool.

The plugin crosses two enumerations a caller read from Binary Ninja for one RPC server module -- the
recovered ``RpcServerUseProtseq*`` bindings (each call site's API name with its backward-sliced
protocol-sequence and endpoint string arguments) and the registered-interface inventory (UUID, name and
``RPC_IF_*`` flags) -- into a transport-to-interface exposure matrix, and raises a logic-contradiction flag
on each cell and on the whole binding. The join is the research artifact: one bound protseq is a fact and
one interface flag is a fact, but only crossing the two tells you that an interface the author meant to
keep local is answering remote callers.

The core cannot build either enumeration from a file (the call sites and their string arguments come from
Binary Ninja data flow, the interface inventory from the ``RpcServerRegisterIf*`` registrations), so this
is a ``bn_analysis`` tool: the caller supplies the structured facts and the core composes the matrix, never
from the bytes. Detection only: it enumerates exposure and emits no exploit.

One tool exposes the core:

* ``rpc-transport-reachability.scan`` (bn_analysis): build the exposure matrix for one module from the
  supplied ``use_protseq_calls`` and ``interfaces`` and return the summary, the network-exposed interfaces,
  the transport inventory and a page of the flagged cells (``core.build_matrix``).
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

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

PLUGIN_ID = "rpc-transport-reachability"
PACKAGE = "rpc_transport_reachability"

#: Bounds sized for what a model can relay in one call.
#: ``MAX_PROTSEQ_CALLS`` matches the core's Limits.max_protseqs (512); a server binds a handful of
#: transports, so this is generous. ``MAX_INTERFACES`` sits below the core's Limits.max_interfaces (8192):
#: a model relays tens to hundreds of interfaces, not thousands. The core still clamps the rectangular grid
#: (protseqs times interfaces) to its own cell and output-byte budgets and records any truncation.
MAX_PROTSEQ_CALLS = 512
MAX_INTERFACES = 2048
#: Longest identifier (an API name, a protseq string, an endpoint, a UUID, an interface name, a flag token);
#: matches the core's Limits.max_name_len.
MAX_NAME_LEN = 4096
#: Most flag tokens accepted for one interface (matches the core's Limits.max_flags_per_interface).
MAX_FLAGS = 256
#: Upper bound on an integer ``RPC_IF_*`` bit word (the flags are a 9-bit field today; this leaves headroom
#: and stays well inside the JSON-safe integer range).
MAX_FLAG_WORD = 0xFFFFFFFF

#: The core's Flag enum values (core.model.Flag): four cell-level flags then two matrix-level flags. Repeated
#: here so the schema and the counts object need no core import at module load.
FLAG_VALUES = [
    "raw-tcp-no-endpoint-acl",
    "null-session-pipe",
    "unauthenticated-network",
    "local-only-contradiction",
    "multiplexed-transport",
    "binds-all-protseqs",
]
#: The core's Exposure enum values (core.model.Exposure).
EXPOSURE_VALUES = ["local-only", "local-enforced", "network-exposed", "unknown"]
#: The core's Reachability enum values (core.model.Reachability).
REACHABILITY_VALUES = ["local", "network", "unknown"]
#: The core's ProtseqFamily enum values (core.model.ProtseqFamily): the real protocol sequences then the two
#: synthetic families ('all' for RpcServerUseAllProtseqs, 'other' for an unrecognized sequence).
FAMILY_VALUES = ["ncalrpc", "ncacn_np", "ncacn_ip_tcp", "ncacn_http", "ncadg_ip_udp", "ncacn_nb", "ncadg_ipx",
                 "ncacn_spx", "ncacn_at_dsp", "ncacn_vns_spp", "all", "other"]

#: Shared field descriptions (the closed vocabularies live only in the core's enum docstrings).
_FAMILY_DESC = ("The protocol-sequence family (core.model.ProtseqFamily): ncalrpc, ncacn_np, ncacn_ip_tcp, "
                "ncacn_http, ncadg_ip_udp, ncacn_nb, ncadg_ipx, ncacn_spx, ncacn_at_dsp or ncacn_vns_spp; "
                "'all' = a RpcServerUseAllProtseqs[Ex] bind-all (treated as network-reachable); 'other' = an "
                "unrecognized protocol sequence.")
_EXPOSURE_DESC = ("How the interface is exposed over this transport (core.model.Exposure): local-only = a "
                  "local-only transport (ncalrpc), reachable only from the same host; local-enforced = a "
                  "network-capable transport but the interface carries RPC_IF_ALLOW_LOCAL_ONLY, so the runtime "
                  "rejects non-local calls; network-exposed = a network-capable transport and the interface "
                  "does not restrict to local, so it answers remote callers; unknown = the transport's "
                  "reachability is unknown.")
_FLAG_DESC = ("Logic-contradiction flags (core.model.Flag). Cell-level: raw-tcp-no-endpoint-acl (raw TCP with "
              "no endpoint ACL), null-session-pipe (anonymously reachable pipe), unauthenticated-network (an "
              "unauthenticated network reach), local-only-contradiction (a network transport reaches an "
              "ALLOW_LOCAL_ONLY interface). Matrix-level: multiplexed-transport (one interface bound over "
              "several transports), binds-all-protseqs (RpcServerUseAllProtseqs bound every transport).")

# ---------------------------------------------------------------------------
# input schema
# ---------------------------------------------------------------------------

_CALL_ITEM = object_schema(
    {
        "api": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_LEN,
            "description": "The RpcServerUseProtseq* function name at this call site (RpcServerUseProtseqW, "
            "RpcServerUseProtseqEpW, RpcServerUseProtseqIfEx, RpcServerUseAllProtseqs, ...), from "
            "search_functions_by_name / bn_xrefs. The variant decides dynamic vs named endpoint, "
            "interface-scoped and bind-all.",
        },
        "protseq": {
            "type": "string",
            "maxLength": MAX_NAME_LEN,
            "description": "The protocol-sequence string argument (ncalrpc, ncacn_np, ncacn_ip_tcp, "
            "ncacn_http, ncadg_ip_udp, ...), backward-sliced from the call (bn_backward_slice). Optional; "
            "omit it for an RpcServerUseAllProtseqs* call, which binds every transport.",
        },
        "endpoint": {
            "type": "string",
            "maxLength": MAX_NAME_LEN,
            "description": "The endpoint string argument when the API names one (a named pipe such as "
            "\\pipe\\lsarpc, a TCP port, an ALPC port name), backward-sliced from the call. Optional.",
        },
        "reachability": {
            "enum": REACHABILITY_VALUES,
            "description": "Optional override of whether this transport is reachable off the host (local, "
            "network or unknown). When omitted it is derived from the protocol-sequence family.",
        },
        "null_session": {
            "type": "boolean",
            "description": "Optional override: true marks a named-pipe endpoint as anonymously reachable over "
            "a null SMB session. When omitted it is inferred for the documented null-session pipes.",
        },
        "interface_scoped": {
            "type": "boolean",
            "description": "Optional: true when the binding is for a single interface (RpcServerUseProtseqIf*) "
            "rather than process-wide. Derived from the API name when omitted.",
        },
    },
    ["api"],
)

_INTERFACE_ITEM = object_schema(
    {
        "uuid": {
            "type": "string",
            "maxLength": MAX_NAME_LEN,
            "description": "The interface UUID as a string, from the RpcServerRegisterIf* registration. "
            "Optional, but supply the UUID or the name so the interface can be labeled.",
        },
        "name": {
            "type": "string",
            "maxLength": MAX_NAME_LEN,
            "description": "A human-readable interface name (optional, for the label).",
        },
        "flags": {
            "type": ["array", "integer", "string"],
            "maxItems": MAX_FLAGS,
            "items": {"type": "string", "maxLength": MAX_NAME_LEN},
            "maxLength": MAX_NAME_LEN,
            "minimum": 0,
            "maximum": MAX_FLAG_WORD,
            "description": "The interface's RPC_IF_* flags: a list of flag names (RPC_IF_ALLOW_LOCAL_ONLY or "
            "ALLOW_LOCAL_ONLY, RPC_IF_ALLOW_SECURE_ONLY, ...) or the integer bit word. The two flags that "
            "decide exposure are ALLOW_LOCAL_ONLY (0x20, keeps the interface local) and ALLOW_SECURE_ONLY "
            "(0x08, requires authentication). Optional.",
        },
        "allow_local_only": {
            "type": "boolean",
            "description": "Optional direct override of the ALLOW_LOCAL_ONLY flag (wins over the flag list).",
        },
        "secure_only": {
            "type": "boolean",
            "description": "Optional direct override of the ALLOW_SECURE_ONLY flag (wins over the flag list).",
        },
    },
    [],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "module": {
            "type": "string",
            "maxLength": MAX_NAME_LEN,
            "description": "The server module name (optional, for the report only).",
        },
        "use_protseq_calls": {
            "type": "array",
            "maxItems": MAX_PROTSEQ_CALLS,
            "items": _CALL_ITEM,
            "description": "The recovered RpcServerUseProtseq* call sites, one {api, protseq, endpoint, ...} "
            "per binding. From Binary Ninja: find the calls (search_functions_by_name / bn_xrefs) and "
            "backward-slice each protocol-sequence and endpoint string argument (bn_backward_slice). Optional; "
            "an empty list yields an empty matrix.",
        },
        "interfaces": {
            "type": "array",
            "maxItems": MAX_INTERFACES,
            "items": _INTERFACE_ITEM,
            "description": "The registered-interface inventory, one {uuid, name, flags} per interface, from "
            "the RpcServerRegisterIf* registrations and their RPC_IF_* flag words. Optional; an empty list "
            "yields an empty matrix.",
        },
    },
    [],
    description="One RPC server module's RpcServerUseProtseq* bindings and registered-interface inventory, "
    "read from Binary Ninja.",
)

# ---------------------------------------------------------------------------
# output schema
# ---------------------------------------------------------------------------

_STR_OR_NULL = {"type": ["string", "null"]}

_FLAGGED_CELL_OUT = {
    "type": "object",
    "required": ["protseq_index", "interface_index", "transport", "api", "endpoint", "interface", "exposure",
                 "flags", "reasons"],
    "properties": {
        "protseq_index": {"type": "integer", "minimum": 0,
                          "description": "Index of the transport (in protseqs) this cell is for."},
        "interface_index": {"type": "integer", "minimum": 0,
                            "description": "Index of the interface (in the inventory) this cell is for."},
        "transport": {"enum": FAMILY_VALUES, "description": _FAMILY_DESC},
        "api": {**_STR_OR_NULL, "description": "The RpcServerUseProtseq* API that bound the transport, or null."},
        "endpoint": {**_STR_OR_NULL, "description": "The endpoint string the binding named, or null."},
        "interface": {"type": "string", "description": "Human label of the interface (name, else UUID, else "
                      "its index)."},
        "exposure": {"enum": EXPOSURE_VALUES, "description": _EXPOSURE_DESC},
        "flags": {"type": "array", "maxItems": 16, "items": {"enum": FLAG_VALUES}, "description": _FLAG_DESC},
        "reasons": {"type": "array", "maxItems": 32, "items": {"type": "string"},
                    "description": "Short English reasons the cell was flagged."},
    },
}

_PROTSEQ_OUT = {
    "type": "object",
    "required": ["index", "api", "family", "protseq", "endpoint", "reachability", "network_capable",
                 "null_session", "binds_all", "interface_scoped"],
    "properties": {
        "index": {"type": "integer", "minimum": 0, "description": "Position of this binding in the input list."},
        "api": {**_STR_OR_NULL, "description": "The RpcServerUseProtseq* API name at the call site, or null."},
        "family": {"enum": FAMILY_VALUES, "description": _FAMILY_DESC},
        "protseq": {**_STR_OR_NULL, "description": "The raw protocol-sequence string argument, or null (for a "
                    "bind-all call)."},
        "endpoint": {**_STR_OR_NULL, "description": "The endpoint string argument, or null when none was named."},
        "reachability": {"enum": REACHABILITY_VALUES, "description": "Whether a remote caller can reach this "
                         "transport: local, network or unknown (derived from the family unless overridden)."},
        "network_capable": {"type": "boolean", "description": "True when reachability is network."},
        "null_session": {"type": "boolean", "description": "True when a named-pipe endpoint is anonymously "
                         "reachable over a null SMB session."},
        "binds_all": {"type": "boolean", "description": "True for a RpcServerUseAllProtseqs[Ex] bind-all call."},
        "interface_scoped": {"type": "boolean", "description": "True when the binding is for a single interface "
                             "(RpcServerUseProtseqIf*) rather than process-wide."},
    },
}

_INTERFACE_OUT = {
    "type": "object",
    "required": ["index", "uuid", "name", "label", "allow_local_only", "secure_only"],
    "properties": {
        "index": {"type": "integer", "minimum": 0, "description": "Position of this interface in the inventory."},
        "uuid": {**_STR_OR_NULL, "description": "The interface UUID string, or null when none was supplied."},
        "name": {**_STR_OR_NULL, "description": "The interface name, or null when none was supplied."},
        "label": {"type": "string", "description": "Human label of the interface (name, else UUID, else index)."},
        "allow_local_only": {"type": "boolean", "description": "True when the interface carries "
                             "RPC_IF_ALLOW_LOCAL_ONLY (0x20)."},
        "secure_only": {"type": "boolean", "description": "True when the interface carries "
                        "RPC_IF_ALLOW_SECURE_ONLY (0x08)."},
    },
}

_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": _FLAGGED_CELL_OUT}, "total": {"type": "integer", "minimum": 0}},
}

def _counts_schema(values: List[str]) -> Dict[str, Any]:
    """Schema of a counts object: one non-negative integer per fixed enum value."""
    return {
        "type": "object",
        "required": list(values),
        "properties": {value: {"type": "integer", "minimum": 0} for value in values},
    }


DATA_SCHEMA = {
    "type": "object",
    "required": ["module", "protseqs_seen", "protseqs_analyzed", "interfaces_seen", "interfaces_analyzed",
                 "cells_analyzed", "truncated", "summary_flags", "flag_counts", "exposure_counts", "protseqs",
                 "network_exposed_interfaces", "flagged_cells"],
    "properties": {
        "module": dict(_STR_OR_NULL),
        "protseqs_seen": {"type": "integer", "minimum": 0},
        "protseqs_analyzed": {"type": "integer", "minimum": 0},
        "interfaces_seen": {"type": "integer", "minimum": 0},
        "interfaces_analyzed": {"type": "integer", "minimum": 0},
        "cells_analyzed": {"type": "integer", "minimum": 0},
        "truncated": {"type": "boolean"},
        "summary_flags": {"type": "array", "maxItems": 16, "items": {"enum": FLAG_VALUES},
                          "description": "Matrix-level flags raised on the whole transport binding (a subset of "
                          + _FLAG_DESC + ")"},
        "flag_counts": dict(_counts_schema(FLAG_VALUES),
                            description="Count of cells (and the matrix) carrying each Flag value. " + _FLAG_DESC),
        "exposure_counts": dict(_counts_schema(EXPOSURE_VALUES),
                                description="Count of matrix cells at each exposure level. " + _EXPOSURE_DESC),
        "protseqs": {"type": "array", "maxItems": MAX_PROTSEQ_CALLS, "items": _PROTSEQ_OUT},
        "network_exposed_interfaces": {"type": "array", "maxItems": MAX_INTERFACES, "items": _INTERFACE_OUT},
        "flagged_cells": _PAGE,
    },
}

#: Cells examined between two cancellation polls while the counts are tallied.
_POLL_INTERVAL = 4096

# ---------------------------------------------------------------------------
# curation helpers
# ---------------------------------------------------------------------------


def _text_or_none(value: str) -> Optional[str]:
    """An absent value is reported as null, never the empty string the core folds it to."""
    return value if value else None


def _protseq_out(protseq: Any) -> Dict[str, Any]:
    return {
        "index": protseq.index,
        "api": _text_or_none(protseq.api),
        "family": protseq.family.value,
        "protseq": _text_or_none(protseq.raw),
        "endpoint": _text_or_none(protseq.endpoint),
        "reachability": protseq.reachability.value,
        "network_capable": protseq.network_capable,
        "null_session": protseq.null_session,
        "binds_all": protseq.binds_all,
        "interface_scoped": protseq.interface_scoped,
    }


def _interface_out(iface: Any) -> Dict[str, Any]:
    return {
        "index": iface.index,
        "uuid": _text_or_none(iface.uuid),
        "name": _text_or_none(iface.name),
        "label": iface.label,
        "allow_local_only": iface.allow_local_only,
        "secure_only": iface.secure_only,
    }


def _cell_out(report: Any, cell: Any) -> Dict[str, Any]:
    protseq = report.protseqs[cell.protseq_index]
    iface = report.interfaces[cell.interface_index]
    return {
        "protseq_index": cell.protseq_index,
        "interface_index": cell.interface_index,
        "transport": protseq.family.value,
        "api": _text_or_none(protseq.api),
        "endpoint": _text_or_none(protseq.endpoint),
        "interface": iface.label,
        "exposure": cell.exposure.value,
        "flags": [flag.value for flag in cell.flags],
        "reasons": list(cell.reasons),
    }


# ---------------------------------------------------------------------------
# rpc-transport-reachability.scan
# ---------------------------------------------------------------------------


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)  # re-exports build_matrix and ParseError (and LimitError)

    def cancel() -> None:  # the core calls this to abort; ctx.check() raises the precise timeout/cancelled
        ctx.check()

    try:
        report = core.build_matrix(args["analysis"], should_cancel=cancel)
    except core.ParseError as exc:  # the caller supplied inconsistent data; never analysis_failed
        raise InputError(f"the supplied RPC server analysis is malformed: {exc}") from None

    flag_counts = {value: 0 for value in FLAG_VALUES}
    exposure_counts = {value: 0 for value in EXPOSURE_VALUES}
    flagged: List[Any] = []
    for index, cell in enumerate(report.cells):
        if index % _POLL_INTERVAL == 0:
            ctx.check()
        exposure_counts[cell.exposure.value] += 1
        for flag in cell.flags:
            flag_counts[flag.value] += 1
        if cell.is_flagged:
            flagged.append(cell)

    for warning in report.warnings:
        ctx.warn(warning)
    if report.truncated:
        ctx.mark_truncated(
            f"the input was larger than a single call can cross: at least {report.protseqs_seen} call site(s) "
            f"and {report.interfaces_seen} interface(s) were present; only {len(report.protseqs)} transport(s) "
            f"and {len(report.interfaces)} interface(s) were analyzed"
        )
    if not report.protseqs:
        ctx.warn("no RpcServerUseProtseq* call sites were supplied, so no transport could be crossed with the "
                 "interfaces; recover the bindings from Binary Ninja (search_functions_by_name, bn_backward_slice)")
    if not report.interfaces:
        ctx.warn("no interfaces were supplied, so there is nothing to cross the transports with")
    if report.protseqs and report.interfaces and not flagged:
        ctx.warn("no exposure contradiction was found in the supplied data; a call site or interface flag "
                 "missing from the input can hide a real exposure")

    page = ctx.page(flagged, args["offset"], args["limit"])
    page["items"] = [_cell_out(report, cell) for cell in page["items"]]

    data = {
        "module": _text_or_none(report.module),
        "protseqs_seen": report.protseqs_seen,
        "protseqs_analyzed": len(report.protseqs),
        "interfaces_seen": report.interfaces_seen,
        "interfaces_analyzed": len(report.interfaces),
        "cells_analyzed": len(report.cells),
        "truncated": report.truncated,
        "summary_flags": [flag.value for flag in report.summary_flags],
        "flag_counts": flag_counts,
        "exposure_counts": exposure_counts,
        "protseqs": [_protseq_out(protseq) for protseq in report.protseqs],
        "network_exposed_interfaces": [_interface_out(iface) for iface in report.network_exposed_interfaces],
        "flagged_cells": page,
    }
    return ToolResult(data)


TOOLS = [
    define_tool(
        name="rpc-transport-reachability.scan",
        title="Map RPC server transports to interfaces and flag network exposure",
        description=(
            "Cross one RPC server module's recovered RpcServerUseProtseq* bindings with its "
            "registered-interface inventory and RPC_IF_* flags into a transport-to-interface exposure matrix, "
            "and flag the logic contradictions: a network transport reaching an interface the author kept "
            "local-only, raw TCP with no endpoint ACL, an anonymously reachable null-session pipe, or any "
            "unauthenticated network reach. Takes the call sites (API name plus the backward-sliced "
            "protocol-sequence and endpoint string arguments) and the interface inventory from Binary Ninja. "
            "Returns the exposure summary (per-flag and per-exposure counts and the matrix-level flags), the "
            "network-exposed interfaces, the transport inventory, and a page of the flagged cells with the "
            "reasons for each. The verdict is relative to the supplied data: a binding or flag missing from "
            "the input can hide a real exposure. Detection only: it enumerates exposure and emits no exploit."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["search_functions_by_name", "bn_xrefs", "bn_backward_slice", "decompile_function",
                    "bn_strings"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first flagged cell to return."),
                "limit": limit_schema(100, 1000, "Most flagged cells to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=DATA_SCHEMA,
    )
]
