"""Adapter for the ndr-union-discriminant plugin (NDR Union Discriminant Auditor): raw_bytes and none tools.

The plugin finds every NDR (MIDL) union in a Windows PE's type format strings and emits, for each
``FC_ENCAPSULATED_UNION`` and ``FC_NON_ENCAPSULATED_UNION``, a union arm and discriminant integrity
verdict: a static precondition detector for the RPC and COM union type-confusion bug class.  The core
parses the PE's bytes and reads the format strings itself, so everything it computes is a ``raw_bytes``
or a ``none`` tool; no Binary Ninja analysis is needed.

* ``ndr-union-discriminant.scan`` (raw_bytes) -- loads a PE (``core.pe.load_pe``) and audits its data
  sections (``core.unions.audit_image``): each flagged union with its switch type, decoded arms, case
  values, default arm, type-confusion flags and verdict.
* ``ndr-union-discriminant.scan_bytes`` (none) -- audits a raw byte region a caller already extracted
  (``core.unions.scan_space`` over ``core.pe.AddressSpace.from_bytes``), mapped at a supplied base
  address, so a workflow that pulled the type format string region out of Binary Ninja can get the same
  union verdict without the file on the server's disk.

Both decode the full ``union_arm_selector`` (memory size, every ``(case value, arm type)`` and the
trailing default arm), classify each arm as scalar, pointer, aggregate or empty, and rank findings by a
verdict from ``type-confusion-precondition`` down to ``scalar-union``.  A flagged union is a precondition
to review, not a confirmed vulnerability.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List

from ..errors import AnalysisError
from .base import (
    MAX_ADDRESS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    address_schema,
    define_tool,
    hex_address,
    hex_bytes_schema,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
    parse_hex_bytes,
)

PLUGIN_ID = "ndr-union-discriminant"
PACKAGE = "ndr_union_discriminant"

#: core.fmt_interp.MAX_ARMS: the core decodes at most this many arms from one union.
MAX_ARMS = 512
#: Largest region (in bytes) ndr-union-discriminant.scan_bytes accepts as a hex argument.
MAX_REGION_BYTES = 16 * 1024 * 1024


# ---------------------------------------------------------------------------
# serialization (curated, bounded, JSON-safe)
# ---------------------------------------------------------------------------

def _opt_addr(value: Any) -> Any:
    """``hex_address`` of a value that is a real address, else ``None`` (a crafted offset can be out of range)."""
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_ADDRESS:
        return hex_address(value)
    return None


def _arm(arm: Any) -> Dict[str, Any]:
    """One decoded union arm (or the trailing default arm) as curated JSON."""
    return {
        "position": _opt_addr(arm.position),
        "word": f"0x{arm.word & 0xFFFF:04x}",
        "kind": arm.kind,
        "category": arm.category,
        "case_value": arm.case_value,
        "fc": arm.fc,
        "fc_name": arm.fc_label if arm.fc is not None else None,
        "target": _opt_addr(arm.target),
    }


def _correlation(corr: Any) -> Any:
    if corr is None:
        return None
    return {
        "type": corr.type_name,
        "flag": corr.flag,
        "value_fc": corr.value_fc,
        "operator": corr.operator,
        "operator_name": corr.operator_name,
        "offset": corr.offset,
        "robust": corr.robust,
        "client_settable": corr.client_settable,
    }


def _finding(finding: Any, report: Any) -> Dict[str, Any]:
    return {
        "address": _opt_addr(finding.address),
        "section": finding.section or None,
        "kind": finding.kind,
        "switch_fc": finding.switch_fc,
        "switch_name": finding.switch_name,
        "memory_size": finding.memory_size,
        "arm_count": finding.arm_count,
        "category_counts": finding.category_counts(),
        "flags": list(finding.flags),
        "verdict": finding.verdict,
        "verdict_label": report.verdict_label(finding.verdict),
        "confidence": finding.confidence,
        "client_settable_switch": finding.client_settable_switch,
        "increment": finding.increment,
        "correlation": _correlation(finding.correlation),
        "default": _arm(finding.default),
        "arms": [_arm(arm) for arm in finding.arms],
    }


def _audit(ctx: CallContext, errors: Any, produce: Callable[[], Any]) -> Any:
    """Run a scan, mapping the core's cooperative cancellation to the call's timeout/cancelled error."""
    try:
        return produce()
    except errors.AnalysisCancelled:
        ctx.check()  # raises timeout or cancelled
        raise  # pragma: no cover - a cancellation without a pending stop would be a core defect


def _forward(ctx: CallContext, audit: Any) -> None:
    """Forward the audit's warnings and mark the data truncated when any scan cap was reached."""
    for warning in audit.warnings:
        ctx.warn(warning)
    if audit.findings_capped or audit.candidates_capped or audit.coverage_capped:
        ctx.mark_truncated()


def _result(ctx: CallContext, audit: Any, report: Any, args: Dict[str, Any], head: Dict[str, Any]) -> Dict[str, Any]:
    _forward(ctx, audit)
    findings = [_finding(finding, report) for finding in audit.findings]
    data = dict(head)
    data.update({
        "unions_decoded": audit.unions_decoded,
        "scanned_bytes": audit.scanned_bytes,
        "candidates_examined": audit.candidates_examined,
        "verdict_counts": audit.verdict_counts(),
        "caps": {
            "findings_capped": audit.findings_capped,
            "candidates_capped": audit.candidates_capped,
            "coverage_capped": audit.coverage_capped,
        },
        "findings": ctx.page(findings, args["offset"], args["limit"]),
    })
    return data


# ---------------------------------------------------------------------------
# ndr-union-discriminant.scan (raw_bytes)
# ---------------------------------------------------------------------------

def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary  # loaded by the contract from args["path"] through the secure loader
    binary.require_format("pe")  # unsupported_binary for ELF, Mach-O, DOS-only MZ and raw data
    unions = ctx.import_core(PLUGIN_ID, PACKAGE, "unions")
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    pe = ctx.import_core(PLUGIN_ID, PACKAGE, "pe")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    try:
        image = pe.load_pe(binary.data)
    except errors.ParseError as exc:  # a PE signature, but headers the core cannot parse: the file is malformed
        raise AnalysisError(f"{binary.name} has a PE signature but it cannot be parsed as a PE image: {exc}") from None
    options = unions.AuditOptions(
        scan_all_sections=args["scan_all_sections"],
        report_scalar_unions=args["report_scalar_unions"],
    )
    audit = _audit(ctx, errors, lambda: unions.audit_image(image, options, should_cancel=ctx.should_stop))
    head = {
        "file": {"name": binary.name, "size": binary.size, "sha256": binary.sha256},
        "image": {
            "machine_id": f"0x{image.machine:x}",
            "pointer_size": image.ptrsize,
            "image_base": _opt_addr(image.image_base),
            "sections": len(image.sections),
        },
    }
    return ToolResult(_result(ctx, audit, report, args, head))


# ---------------------------------------------------------------------------
# ndr-union-discriminant.scan_bytes (none)
# ---------------------------------------------------------------------------

def _scan_bytes(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    unions = ctx.import_core(PLUGIN_ID, PACKAGE, "unions")
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    pe = ctx.import_core(PLUGIN_ID, PACKAGE, "pe")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    data = parse_hex_bytes(args["data_hex"], "data_hex")
    base = parse_address(args["base"], "base")
    space = pe.AddressSpace.from_bytes(data, base, "region")
    options = unions.AuditOptions(report_scalar_unions=args["report_scalar_unions"])
    audit = _audit(ctx, errors, lambda: unions.scan_space(space, options, should_cancel=ctx.should_stop))
    ctx.warn("An arm whose descriptor lies outside the supplied bytes is classified as invalid, so a union whose arm "
             "block reaches past the region can be missed; supply the whole type format string region.")
    head = {"region": {"base": hex_address(base), "size": len(data)}}
    return ToolResult(_result(ctx, audit, report, args, head))


# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------

ADDR_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}

#: Closed vocabularies emitted by the core, kept in step with the plugin:
#: core.fmt_interp.Arm.kind / .category, core.unions.VERDICT_SCORES and the flag set built by core.unions._judge.
_ARM_KIND_ENUM = ["empty", "simple", "offset", "no-default", "invalid"]
_ARM_CATEGORY_ENUM = ["scalar", "pointer", "aggregate", "empty", "unknown"]
_VERDICT_ENUM = ["type-confusion-precondition", "pointer-arm-confusion", "missing-default",
                 "missing-default-constant-switch", "mixed-arms-constant-switch", "review", "scalar-union"]
_CONFIDENCE_ENUM = ["high", "medium"]
_FLAG_ENUM = ["inline-discriminant", "client-settable-switch", "callback-switch", "mixed-pointer-scalar",
              "multiple-pointer-arms", "pointer-and-aggregate-arms", "no-default-arm", "empty-default-arm"]

_ARM_KIND_DESC = ("How the arm descriptor decoded: simple = an inline base type; offset = a signed offset to a "
                  "type descriptor; empty = a zero (no type); no-default = the 0xffff marker meaning the union "
                  "has no default arm; invalid = the descriptor did not resolve to a known type.")
_ARM_CATEGORY_DESC = ("The arm type's category: scalar, pointer or aggregate; empty for an empty/no-default arm; "
                      "unknown when the resolved opcode is neither scalar nor pointer nor a known aggregate.")
_VERDICT_DESC = ("The union discriminant-safety verdict, most to least severe: type-confusion-precondition = a "
                 "client-settable switch over arms that mix a pointer and a scalar; pointer-arm-confusion = a "
                 "client-settable switch over multiple pointer arms (or a pointer and an aggregate); "
                 "missing-default = no/empty default arm with a client-settable switch; "
                 "missing-default-constant-switch = no/empty default arm with a constant switch; "
                 "mixed-arms-constant-switch = mixed pointer/scalar arms under a constant switch; "
                 "review = a client-settable switch reaching a pointer/aggregate arm; scalar-union = only scalar "
                 "arms and no other signal.")

ARM_SCHEMA = {
    "type": "object",
    "required": ["position", "word", "kind", "category", "case_value", "fc", "fc_name", "target"],
    "properties": {
        "position": dict(ADDR_OR_NULL, description="Address of the 2-byte arm descriptor word, or null when "
                         "it is out of range."),
        "word": {"type": "string", "pattern": "^0x[0-9a-f]{4}$",
                 "description": "The raw 2-byte arm descriptor word as a 0x hex string."},
        "kind": {"enum": _ARM_KIND_ENUM, "description": _ARM_KIND_DESC},
        "category": {"enum": _ARM_CATEGORY_ENUM, "description": _ARM_CATEGORY_DESC},
        "case_value": {"type": ["integer", "null"], "minimum": 0,
                       "description": "The switch case value this arm handles; null for the trailing default arm."},
        "fc": {"type": ["integer", "null"], "minimum": 0, "maximum": 255,
               "description": "The resolved FC opcode (simple or pointed-at type), or null when unknown."},
        "fc_name": {"type": ["string", "null"],
                    "description": "Symbolic name (FC_*) of the resolved opcode, or null when fc is null."},
        "target": dict(ADDR_OR_NULL, description="Address the arm offset resolves to for an offset arm, else null."),
    },
}

_CORRELATION_OUT = {
    "type": ["object", "null"],
    "required": ["type", "flag", "value_fc", "operator", "operator_name", "offset", "robust", "client_settable"],
    "properties": {
        "type": {"type": "string",
                 "description": "Correlation-type name (FC_*_CONFORMANCE) naming the field class that drives the switch."},
        "flag": {"type": "integer", "minimum": 0, "maximum": 255,
                 "description": "Correlation-type flag byte (the high nibble of the descriptor's first byte)."},
        "value_fc": {"type": "integer", "minimum": 0, "maximum": 255,
                     "description": "FC opcode of the discriminant value (the low nibble of the first byte)."},
        "operator": {"type": "integer", "minimum": 0, "maximum": 255,
                     "description": "The correlation operator byte applied to the discriminant."},
        "operator_name": {"type": "string", "description": "Symbolic name (FC_*) of the operator byte."},
        "offset": {"type": "integer",
                   "description": "Signed offset to the describing field (may be negative)."},
        "robust": {"type": "boolean", "description": "True when read in the 6-byte robust correlation layout."},
        "client_settable": {"type": "boolean",
                            "description": "True when the discriminant is wire-derived (not a constant), so an "
                            "attacker chooses the active arm; the key type-confusion signal."},
    },
}

_CATEGORY_COUNTS = {
    "type": "object",
    "description": "Number of decoded arms in each arm category.",
    "required": list(_ARM_CATEGORY_ENUM),
    "properties": {name: {"type": "integer", "minimum": 0} for name in _ARM_CATEGORY_ENUM},
    "additionalProperties": {"type": "integer", "minimum": 0},
}

_VERDICT_COUNTS = {
    "type": "object",
    "description": "Number of findings per verdict (keys are from the verdict value set; only verdicts that occur appear).",
    "properties": {name: {"type": "integer", "minimum": 0} for name in _VERDICT_ENUM},
    "additionalProperties": {"type": "integer", "minimum": 0},
}

FINDING_SCHEMA = {
    "type": "object",
    "required": ["address", "section", "kind", "switch_fc", "switch_name", "memory_size", "arm_count",
                 "category_counts", "flags", "verdict", "verdict_label", "confidence", "client_settable_switch",
                 "increment", "correlation", "default", "arms"],
    "properties": {
        "address": dict(ADDR_OR_NULL, description="Address of the union format-string record, or null when out of range."),
        "section": {"type": ["string", "null"],
                    "description": "Name of the section the union was found in, or null when unknown."},
        "kind": {"enum": ["encapsulated", "non-encapsulated"],
                 "description": "Whether the union is an FC_ENCAPSULATED_UNION or an FC_NON_ENCAPSULATED_UNION."},
        "switch_fc": {"type": "integer", "minimum": 0, "maximum": 255,
                      "description": "FC opcode of the discriminant (switch) type."},
        "switch_name": {"type": "string", "description": "Symbolic name (FC_*) of the discriminant type."},
        "memory_size": {"type": "integer", "minimum": 0, "description": "In-memory size of the union in bytes."},
        "arm_count": {"type": "integer", "minimum": 0, "description": "Number of cased arms decoded (excludes the default)."},
        "category_counts": _CATEGORY_COUNTS,
        "flags": {"type": "array", "items": {"enum": _FLAG_ENUM},
                  "description": "Type-confusion preconditions this union raises (a subset of the flag set)."},
        "verdict": {"enum": _VERDICT_ENUM, "description": _VERDICT_DESC},
        "verdict_label": {"type": "string", "description": "Human-readable one-line label for the verdict."},
        "confidence": {"enum": _CONFIDENCE_ENUM,
                       "description": "Confidence the decode is a real union: high when an arm resolved through an "
                       "offset or at least two arms were decoded, otherwise medium."},
        "client_settable_switch": {"type": "boolean",
                                   "description": "True when the discriminant is client-settable (an inline or "
                                   "wire-derived switch), so an attacker chooses the active arm."},
        "increment": {"type": ["integer", "null"], "minimum": 0,
                      "description": "Encapsulated-union discriminant increment (high nibble of the switch byte); "
                      "null for a non-encapsulated union."},
        "correlation": _CORRELATION_OUT,
        "default": ARM_SCHEMA,
        "arms": {"type": "array", "maxItems": MAX_ARMS, "items": ARM_SCHEMA,
                 "description": "The decoded cased arms."},
    },
}

FINDINGS_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {
        "items": {"type": "array", "items": FINDING_SCHEMA},
        "total": {"type": "integer", "minimum": 0},
    },
}

CAPS = {
    "type": "object",
    "required": ["findings_capped", "candidates_capped", "coverage_capped"],
    "properties": {
        "findings_capped": {"type": "boolean"},
        "candidates_capped": {"type": "boolean"},
        "coverage_capped": {"type": "boolean"},
    },
}

_COMMON = {
    "unions_decoded": {"type": "integer", "minimum": 0,
                       "description": "Total unions decoded (a lower bound once a cap was hit)."},
    "scanned_bytes": {"type": "integer", "minimum": 0, "description": "Bytes scanned for union candidates."},
    "candidates_examined": {"type": "integer", "minimum": 0,
                            "description": "Candidate byte positions examined for a union opcode."},
    "verdict_counts": _VERDICT_COUNTS,
    "caps": CAPS,
    "findings": FINDINGS_PAGE,
}

SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "image", "unions_decoded", "scanned_bytes", "candidates_examined", "verdict_counts",
                 "caps", "findings"],
    "properties": dict(_COMMON, **{
        "file": {
            "type": "object",
            "required": ["name", "size", "sha256"],
            "properties": {
                "name": {"type": "string", "description": "Base name of the analyzed file."},
                "size": {"type": "integer", "minimum": 0, "description": "Size of the file in bytes."},
                "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$",
                           "description": "SHA-256 of the file as a lowercase hex string."},
            },
        },
        "image": {
            "type": "object",
            "required": ["machine_id", "pointer_size", "image_base", "sections"],
            "properties": {
                "machine_id": {"type": "string", "pattern": "^0x[0-9a-f]+$"},
                "pointer_size": {"enum": [4, 8]},
                "image_base": ADDR_OR_NULL,
                "sections": {"type": "integer", "minimum": 0},
            },
        },
    }),
}

BYTES_DATA_SCHEMA = {
    "type": "object",
    "required": ["region", "unions_decoded", "scanned_bytes", "candidates_examined", "verdict_counts", "caps",
                 "findings"],
    "properties": dict(_COMMON, **{
        "region": {
            "type": "object",
            "required": ["base", "size"],
            "properties": {"base": {"type": "string", "pattern": "^0x[0-9a-f]+$"},
                           "size": {"type": "integer", "minimum": 0}},
        },
    }),
}

_SCAN_ALL_SECTIONS = {
    "type": "boolean",
    "default": False,
    "description": "Also scan executable sections (NDR type format strings normally live in data sections); "
                   "default false.",
}
_REPORT_SCALAR = {
    "type": "boolean",
    "default": False,
    "description": "Also report unions whose arms are all scalars and that carry no other type-confusion signal; "
                   "default false.",
}


TOOLS = [
    define_tool(
        name="ndr-union-discriminant.scan",
        title="Audit NDR union discriminants in a PE",
        description=(
            "Audit a Windows PE's NDR (MIDL) type format strings for union type-confusion preconditions from its "
            "bytes. For each FC_ENCAPSULATED_UNION and FC_NON_ENCAPSULATED_UNION it decodes the switch type, every "
            "arm (case value and scalar/pointer/aggregate/empty type) and the trailing default arm, flags the "
            "preconditions (mixed pointer/scalar arms, a missing or empty default, a client-settable switch), and "
            "returns the findings ranked by a verdict with image facts and scan counts. A flagged union is a place "
            "to review, not a confirmed bug."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "scan_all_sections": dict(_SCAN_ALL_SECTIONS),
                "report_scalar_unions": dict(_REPORT_SCALAR),
                "offset": offset_schema("Index of the first finding to return."),
                "limit": limit_schema(50, 500, "Most findings to return (default 50)."),
            },
            ["path"],
        ),
        impl=_scan,
        data_schema=SCAN_DATA_SCHEMA,
    ),
    define_tool(
        name="ndr-union-discriminant.scan_bytes",
        title="Audit NDR union discriminants in a byte region",
        description=(
            "Audit a raw byte region (hex) of NDR type format strings for union type-confusion preconditions, "
            "mapped at a supplied base address. Use it when a caller has already extracted the type format string "
            "region (for example from Binary Ninja) and wants the same per-union arm and discriminant verdict as "
            "ndr-union-discriminant.scan without a file on disk. Returns the flagged unions ranked by verdict, with "
            "arms, case values and flags, plus scan counts. An arm whose descriptor lies outside the supplied bytes "
            "is treated as invalid, so pass the whole region."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "data_hex": hex_bytes_schema(
                    "The bytes of the region to scan, two hex digits per byte (no 0x, no separators).",
                    MAX_REGION_BYTES,
                ),
                "base": dict(address_schema("Virtual address the first byte of data_hex is mapped at; arm offsets "
                                            "are resolved relative to it. Default 0."), default=0),
                "report_scalar_unions": dict(_REPORT_SCALAR),
                "offset": offset_schema("Index of the first finding to return."),
                "limit": limit_schema(50, 500, "Most findings to return (default 50)."),
            },
            ["data_hex"],
        ),
        impl=_scan_bytes,
        data_schema=BYTES_DATA_SCHEMA,
    ),
]
