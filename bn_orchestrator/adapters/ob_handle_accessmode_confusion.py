"""Adapter for the ob-handle-accessmode-confusion plugin (Ob-Handle AccessMode Confusion): a bn_analysis tool.

The plugin composes two facts a caller reads from Binary Ninja for each object-manager handle-dereference
call site -- the backward-slice source labels of the handle operand, and the AccessMode operand (its folded
constant and the labels feeding it) -- into a per-site verdict: the handle provably originates in an IOCTL
request input buffer (attacker-origin) AND the AccessMode operand is the hardcoded KernelMode constant rather
than Irp->RequestorMode / ExGetPreviousMode(). The pairing on one call is the chain that skips the
granted-access check on a caller-supplied handle, the standard-user to kernel-access confusion the PREfast
C28126 rule and the Driver Verifier C4/F6 bugcheck describe. Either signal alone is only a primitive.

The core cannot build either fact from a file: the handle backward slice and the AccessMode operand labels are
Binary Ninja data flow, and the call sites come from the calls to ObReferenceObjectByHandle[WithTag] and
ObOpenObjectByPointer. So this is a ``bn_analysis`` tool: the caller supplies the structured facts and the
core composes the verdict over every call site present, never from the bytes. Addresses and the AccessMode
constant are accepted as an integer or a decimal/``0x`` hex string (both can exceed the JSON-safe integer
range) and are returned as ``0x`` hex strings.

One tool exposes the core:

* ``ob-handle-accessmode-confusion.scan`` (bn_analysis): evaluate every supplied Ob-handle dereference call
  site and report the attacker-origin KernelMode confusions among them (``core.confusion.analyze`` over
  ``core.model.parse_driver``).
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

PLUGIN_ID = "ob-handle-accessmode-confusion"
PACKAGE = "ob_handle_accessmode_confusion"

#: Most call sites a model relays in one call; well below the core's own max_call_sites cap (65536) and the
#: whole-document cap (262144), so a schema-valid document never trips the core's hard LimitError and the core
#: still re-caps and reports "at least N".
MAX_CALL_SITES = 20_000
#: Most source labels per operand; matches the core's max_sources_per_site (model.Limits).
MAX_SOURCES = 256
#: Longest function or callee name; matches the core's max_name_length.
MAX_NAME_CHARS = 512
#: Longest source label (a backward-slice expression); matches the core's max_source_length.
MAX_SOURCE_CHARS = 1024
#: Upper bound on the matched input-buffer labels a finding can carry (len of handleorigin.INPUT_BUFFER_LABELS).
MAX_BUFFER_LABELS = 16
#: Upper bound on the matched requestor/previous-mode labels (len of accessmode.PREVIOUS_MODE_LABELS).
MAX_MODE_LABELS = 16

#: The object-manager routines the core models (model.OB_HANDLE_CALLEES); a finding's callee is one of these.
OB_HANDLE_CALLEES = ["ObReferenceObjectByHandle", "ObReferenceObjectByHandleWithTag", "ObOpenObjectByPointer"]
#: The AccessMode classification kinds the core emits (accessmode.AccessMode.kind).
ACCESS_MODE_KINDS = ["kernel_const", "user_const", "requestor_mode", "other_const", "unknown"]

# ---------------------------------------------------------------------------
# input schema
# ---------------------------------------------------------------------------

_LABELS_SCHEMA = {
    "type": "array",
    "maxItems": MAX_SOURCES,
    "items": {"type": "string", "minLength": 1, "maxLength": MAX_SOURCE_CHARS},
}

CALL_SITE_SCHEMA = object_schema(
    {
        "func": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_CHARS,
            "description": "Name of the function that contains this call site (from bn_functions / "
            "decompile_function).",
        },
        "callee": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_NAME_CHARS,
            "description": "Name of the called routine. Only ObReferenceObjectByHandle, "
            "ObReferenceObjectByHandleWithTag and ObOpenObjectByPointer are modeled; a call site with any "
            "other callee is reported as skipped (it has no handle granted-access check to confuse). "
            "ObReferenceObjectByPointer is deliberately not modeled: its first operand is an "
            "already-referenced object pointer, not a handle.",
        },
        "handle_sources": dict(
            _LABELS_SCHEMA,
            description="The backward-slice source labels the handle (or object-pointer) operand traces to. "
            "From Binary Ninja: run bn_backward_slice on the handle operand and list each reached label (for "
            "example Irp->AssociatedIrp.SystemBuffer, Type3InputBuffer, UserBuffer). The core flags the handle "
            "as attacker-origin when a label names an IOCTL request input buffer. Optional.",
        ),
        "access_mode_const": address_schema(
            "Folded constant of the AccessMode (KPROCESSOR_MODE) operand when it is a constant: 0 is "
            "KernelMode (forces the object manager to skip the granted-access check), 1 is UserMode. Omit "
            "when the operand is not a constant. Optional."
        ),
        "access_mode_sources": dict(
            _LABELS_SCHEMA,
            description="The source labels feeding the AccessMode operand, from bn_backward_slice. A label "
            "naming a dynamic requestor/previous-mode read (Irp->RequestorMode, ExGetPreviousMode, "
            "KeGetPreviousMode) wins over any constant and means the site is correctly access-checked. Optional.",
        ),
        "addr": address_schema("Address of this call site (optional label)."),
    },
    ["func", "callee"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "ob_call_sites": {
            "type": "array",
            "maxItems": MAX_CALL_SITES,
            "items": CALL_SITE_SCHEMA,
            "description": "Every object-manager handle-dereference call site, one {func, callee, "
            "handle_sources, access_mode_const, access_mode_sources, addr} per entry. Pass every call to the "
            "modeled routines, not a known subset; calls to other routines may be included and are reported as "
            "skipped. An empty list yields a clean result.",
        },
    },
    ["ob_call_sites"],
    description="The object-manager handle-dereference call sites of one driver, each with the handle "
    "backward slice and the AccessMode operand, read from Binary Ninja.",
)

# ---------------------------------------------------------------------------
# output schema
# ---------------------------------------------------------------------------

_HANDLE_ORIGIN_OUT = {
    "type": "object",
    "required": ["attacker_origin", "matched", "sources"],
    "properties": {
        "attacker_origin": {"type": "boolean"},
        "matched": {"type": "array", "maxItems": MAX_BUFFER_LABELS, "items": {"type": "string"}},
        "sources": {"type": "array", "maxItems": MAX_SOURCES, "items": {"type": "string"}},
    },
}

_ACCESS_MODE_OUT = {
    "type": "object",
    "required": ["kind", "const", "matched_sources"],
    "properties": {
        "kind": {"enum": ACCESS_MODE_KINDS},
        "const": {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"},
        "matched_sources": {"type": "array", "maxItems": MAX_MODE_LABELS, "items": {"type": "string"}},
    },
}

_FINDING_OUT = {
    "type": "object",
    "required": ["func", "callee", "addr", "confused", "handle_origin", "access_mode"],
    "properties": {
        "func": {"type": "string"},
        "callee": {"enum": OB_HANDLE_CALLEES},
        "addr": {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"},
        "confused": {"type": "boolean"},
        "handle_origin": _HANDLE_ORIGIN_OUT,
        "access_mode": _ACCESS_MODE_OUT,
    },
}

_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array", "items": _FINDING_OUT}, "total": {"type": "integer", "minimum": 0}},
}

DATA_SCHEMA = {
    "type": "object",
    "required": ["summary", "site_count", "confusion_count", "truncated", "capped", "findings"],
    "properties": {
        "summary": {"type": "string"},
        "site_count": {"type": "integer", "minimum": 0},
        "confusion_count": {"type": "integer", "minimum": 0},
        "truncated": {"type": "boolean"},
        "capped": {"type": "boolean"},
        "findings": _PAGE,
    },
}

# ---------------------------------------------------------------------------
# implementation
# ---------------------------------------------------------------------------


def _driver_document(analysis: Dict[str, Any]) -> Dict[str, Any]:
    """Convert the supplied analysis to the plain mapping the core's parse_driver accepts.

    Addresses and the AccessMode constant arrive as an integer or a decimal/0x hex string
    (:func:`address_schema`); the core works in integers. Every other field is passed through so the core
    re-validates it and raises its own ParseError on anything inconsistent.
    """
    sites: List[Dict[str, Any]] = []
    for index, site in enumerate(analysis["ob_call_sites"]):
        converted: Dict[str, Any] = {"func": site["func"], "callee": site["callee"]}
        if "handle_sources" in site:
            converted["handle_sources"] = list(site["handle_sources"])
        if "access_mode_sources" in site:
            converted["access_mode_sources"] = list(site["access_mode_sources"])
        if site.get("access_mode_const") is not None:
            converted["access_mode_const"] = parse_address(
                site["access_mode_const"], f"ob_call_sites[{index}].access_mode_const"
            )
        if site.get("addr") is not None:
            converted["addr"] = parse_address(site["addr"], f"ob_call_sites[{index}].addr")
        sites.append(converted)
    return {"ob_call_sites": sites}


def _finding_out(finding: Any) -> Dict[str, Any]:
    """One evaluated call site curated as output."""
    origin = finding.handle_origin
    mode = finding.access_mode
    return {
        "func": finding.func,
        "callee": finding.callee,
        "addr": None if finding.addr is None else hex_address(finding.addr),
        "confused": finding.confused,
        "handle_origin": {
            "attacker_origin": origin.attacker_origin,
            "matched": list(origin.matched),
            "sources": list(origin.sources),
        },
        "access_mode": {
            "kind": mode.kind,
            "const": None if mode.const is None else hex_address(mode.const),
            "matched_sources": list(mode.matched_sources),
        },
    }


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = ctx.import_core(PLUGIN_ID, PACKAGE)  # core package re-exports analyze
    errors_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    report_mod = ctx.import_core(PLUGIN_ID, PACKAGE, "report")  # summary_line
    document = _driver_document(args["analysis"])
    try:
        result = core.analyze(document, should_cancel=ctx.should_stop)
    except errors_mod.ParseError as exc:  # the caller supplied inconsistent facts; never analysis_failed
        raise InputError(f"the supplied Ob-handle analysis data is malformed: {exc}") from None
    except errors_mod.LimitError as exc:  # a hard structural cap the schema could not bound
        raise LimitExceededError(f"the supplied Ob-handle analysis data exceeds a hard cap: {exc}") from None
    ctx.check()  # the core returns partial on cancellation; map a reached deadline to timeout/cancelled
    for warning in result.warnings:
        ctx.warn(warning)
    if result.truncated:
        ctx.mark_truncated(
            "the supplied data hit a parse or evaluation cap, or had entries dropped; counts are lower bounds"
        )
    confusions = result.confusions
    if not confusions:
        ctx.warn(
            "no AccessMode KernelMode confusion on an attacker-origin handle was found in the supplied data; a "
            "handle backward slice or an AccessMode operand missing from the supplied facts can hide one"
        )
    # Confusions first (then supplied order) so a partial page still surfaces the dangerous sites; a stable
    # sort over the original index keeps the result deterministic.
    ordered = sorted(enumerate(result.findings), key=lambda pair: (0 if pair[1].confused else 1, pair[0]))
    rows = [_finding_out(finding) for _, finding in ordered]
    data = {
        "summary": report_mod.summary_line(result),
        "site_count": len(result.findings),
        "confusion_count": len(confusions),
        "truncated": result.truncated,
        "capped": result.capped,
        "findings": ctx.page(rows, args["offset"], args["limit"]),
    }
    return ToolResult(data)


TOOLS = [
    define_tool(
        name="ob-handle-accessmode-confusion.scan",
        title="Find Ob-handle AccessMode KernelMode confusions",
        description=(
            "Compose the facts a caller read from Binary Ninja for each object-manager handle-dereference call "
            "site (ObReferenceObjectByHandle, ObReferenceObjectByHandleWithTag, ObOpenObjectByPointer) -- the "
            "backward-slice source labels of the handle operand and the AccessMode operand (its folded constant "
            "and the labels feeding it) -- into a per-site verdict. A site is a confusion when the handle "
            "provably originates in an IOCTL request input buffer (attacker-origin) AND the AccessMode operand "
            "is the hardcoded KernelMode constant rather than Irp->RequestorMode / ExGetPreviousMode(), so the "
            "object manager skips the granted-access check on a caller-supplied handle (the PREfast C28126 / "
            "Driver Verifier C4-F6 standard-user to kernel-access confusion). Returns one row per evaluated "
            "site (confusions first) with the handle origin and AccessMode classification, plus the site and "
            "confusion counts and a summary. The verdict is relative to the supplied data. Detection only: it "
            "names confused call sites and does not exploit them."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "bn_callees", "bn_backward_slice", "decompile_function"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "offset": offset_schema("Index of the first finding to return (findings are ordered "
                                        "confusions first)."),
                "limit": limit_schema(50, 1000, "Most findings to return (default 50)."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=DATA_SCHEMA,
    )
]
