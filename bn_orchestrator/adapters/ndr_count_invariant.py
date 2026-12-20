"""Adapter for the ndr-count-invariant plugin (NDR Count-Invariant Checker).

Two tools: ``scan`` (raw_bytes) locates every RPC/COM interface in a PE through the
DCE/RPC transfer-syntax anchor, decodes each NDR20 interface's MIDL format strings,
and applies the count/size memory-safety invariants to every array and counted
struct the procedure parameters reach; ``decode_type_string`` (none) runs the same
bounded NDR type-format-string interpreter and invariants over a raw type format
string supplied in the arguments (for example one lifted from a live process or from
Binary Ninja), with no PE needed.
"""

from __future__ import annotations

from typing import Any, Dict, List

from ..errors import AnalysisError
from .base import (
    PATH_SCHEMA,
    NONE,
    RAW_BYTES,
    CallContext,
    ToolResult,
    define_tool,
    hex_address,
    hex_bytes_schema,
    limit_schema,
    object_schema,
    offset_schema,
    parse_hex_bytes,
)

PLUGIN_ID = "ndr-count-invariant"
PACKAGE = "ndr_count_invariant"

#: ndr_count_invariant.core.errors.MAX_INTERFACES: the core never reports more interfaces than this.
MAX_INTERFACES = 4096
#: Largest type format string accepted by decode_type_string (a real one is a few KiB; this is a hard ceiling).
MAX_TYPE_STRING_BYTES = 1 << 20
#: Most decoded array/struct records decode_type_string builds before it stops (a crafted buffer of array
#: opcodes would otherwise produce one record per byte); a stop is reported, never silent.
MAX_RECORDS = 10000
#: How often the decode loop checks the deadline.
_LOOP_TICK = 1024

_HEXADDR = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
_PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
}

_INTERFACE = {
    "type": "object",
    "required": ["uuid", "version", "syntax", "va", "file_offset", "decoded", "procedures", "note"],
    "properties": {
        "uuid": {"type": "string"},
        "version": {"type": "string"},
        "syntax": {"type": "string"},
        "va": _HEXADDR,
        "file_offset": {"type": "integer", "minimum": 0},
        "decoded": {"type": "boolean"},
        "procedures": {"type": "integer", "minimum": 0},
        "note": {"type": ["string", "null"]},
    },
}

_SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["format", "bits", "interfaces", "findings", "stats", "truncated"],
    "properties": {
        "format": {"type": "string"},
        "bits": {"type": "integer", "minimum": 0},
        "interfaces": {"type": "array", "maxItems": MAX_INTERFACES, "items": _INTERFACE},
        "findings": _PAGE,
        "stats": {"type": "object"},
        "truncated": {"type": "boolean"},
    },
}

_DECODE_DATA_SCHEMA = {
    "type": "object",
    "required": ["records", "record_count", "finding_count", "invariant_counts", "robust"],
    "properties": {
        "records": _PAGE,
        "record_count": {"type": "integer", "minimum": 0},
        "finding_count": {"type": "integer", "minimum": 0},
        "invariant_counts": {"type": "object"},
        "robust": {"type": "boolean"},
    },
}


def _param_or_null(param_index: int) -> Any:
    """A parameter index, or null for the scan-fallback findings that have no parameter (-1)."""
    return None if param_index < 0 else param_index


def _finding_json(finding: Any) -> Dict[str, Any]:
    return {
        "invariant": finding.invariant,
        "severity": finding.severity,
        "interface": finding.interface_uuid or None,
        "proc": finding.proc_num,
        "param": _param_or_null(finding.param_index),
        "type_fc": finding.type_fc,
        "type_offset": finding.type_offset,
        "element_size": finding.element_size,
        "detail": finding.detail,
    }


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary  # loaded by the contract from args["path"] through the secure loader
    binary.require_format("pe")  # unsupported_binary for ELF, Mach-O, a DOS-only MZ, and raw data
    analyze = ctx.import_core(PLUGIN_ID, PACKAGE, "analyze")  # lazily, at call time
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    options = analyze.AnalysisOptions(scan_fallback=bool(args["scan_fallback"]))
    try:
        report = analyze.analyze_bytes(binary.data, options, should_cancel=ctx.should_stop)
    except errors.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    if report.format != "pe":  # the loader saw a PE signature, but the core could not parse the image
        detail = report.warnings[0] if report.warnings else "the PE image could not be parsed"
        raise AnalysisError(f"{binary.name}: {detail}")
    interfaces = [
        {
            "uuid": item.uuid,
            "version": item.version,
            "syntax": item.syntax,
            "va": hex_address(item.va),
            "file_offset": item.file_offset,
            "decoded": item.decoded,
            "procedures": item.proc_count,
            "note": item.note or None,
        }
        for item in report.interfaces
    ]
    findings = [_finding_json(finding) for finding in report.findings]
    if report.truncated:
        ctx.mark_truncated(f"the finding list hit the core's cap; at least {len(findings)} findings exist")
    stats = report.stats
    data = {
        "format": report.format,
        "bits": report.bits,
        "interfaces": interfaces,  # capped by the core at MAX_INTERFACES
        "findings": ctx.page(findings, args["offset"], args["limit"]),  # grows with the input: paginated
        "stats": {
            "interfaces": stats.get("interfaces", len(interfaces)),
            "ndr20": stats.get("ndr20", 0),
            "ndr64": stats.get("ndr64", 0),
            "procedures": stats.get("procedures", 0),
            "findings": stats.get("findings", len(findings)),
            "by_invariant": {str(key): int(value) for key, value in dict(stats.get("by_invariant", {})).items()},
        },
        "truncated": report.truncated,
    }
    return ToolResult(data, warnings=list(report.warnings))


def _record_json(record: Any, invariants: Any) -> Dict[str, Any]:
    """One decoded array/struct record with the count/size findings it raises."""
    kind = "array" if type(record).__name__ == "ArrayType" else "struct"
    if kind == "array":
        findings = invariants.array_findings(record)
    else:
        findings = invariants.struct_findings(record)
    conformance = record.conformance
    variance = record.variance
    return {
        "kind": kind,
        "fc": record.fc,
        "offset": record.offset,
        "element_size": record.element_size,
        "memory_size": getattr(record, "memory_size", None),
        "element_fc": getattr(record, "element_fc", None) or None,
        "conformance": conformance.describe() if conformance is not None else None,
        "variance": variance.describe() if variance is not None else None,
        "findings": [
            {"invariant": item.invariant, "severity": item.severity, "detail": item.detail}
            for item in findings
        ],
    }


def _decode_type_string(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    data = parse_hex_bytes(args["type_string_hex"], "type_string_hex")
    robust = bool(args["robust"])
    fmt = ctx.import_core(PLUGIN_ID, PACKAGE, "fmt")
    invariants = ctx.import_core(PLUGIN_ID, PACKAGE, "invariants")
    decoder = fmt.TypeDecoder(data, robust)
    ctx.check()
    for index, offset in enumerate(fmt.scan_records(data, robust)):
        if index % _LOOP_TICK == 0:
            ctx.check()
        if len(decoder.counted) >= MAX_RECORDS:
            ctx.mark_truncated(f"stopped at the {MAX_RECORDS}-record cap; at least {MAX_RECORDS} array/struct "
                               "records are present")
            break
        try:
            decoder.decode(offset)
        except fmt.LimitError as exc:
            ctx.mark_truncated(f"the type graph hit a work cap ({exc}); the decoded records are partial")
        except fmt.ParseError:
            continue
    records = [_record_json(record, invariants) for record in decoder.counted]
    invariant_counts: Dict[str, int] = {}
    finding_count = 0
    for record in records:
        for finding in record["findings"]:
            finding_count += 1
            invariant_counts[finding["invariant"]] = invariant_counts.get(finding["invariant"], 0) + 1
    return {
        "records": ctx.page(records, args["offset"], args["limit"]),  # grows with the input: paginated
        "record_count": len(records),
        "finding_count": finding_count,
        "invariant_counts": invariant_counts,
        "robust": robust,
    }


TOOLS = [
    define_tool(
        name="ndr-count-invariant.scan",
        title="Scan a PE for NDR count/size invariant violations in RPC interfaces",
        description=(
            "Locate every RPC/COM interface in a Windows PE through its DCE/RPC transfer-syntax anchor, decode "
            "each NDR20 interface's MIDL procedure and type format strings, and apply the NDR count/size "
            "memory-safety invariants (allocation-vs-length field mismatch, element_size * client-count 32-bit "
            "overflow, client-settable transmitted-length bound) to the arrays and counted structs the "
            "parameters reach. Returns the interfaces (UUID, version, NDR20/NDR64 syntax, address, decoded "
            "state) and the potential invariant violations as review leads, not proven bugs. NDR64 interfaces "
            "are detected but not decoded."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "scan_fallback": {
                    "type": "boolean",
                    "default": True,
                    "description": "When an interface's procedures do not decode, scan its type format string "
                    "for array/struct records instead (default true).",
                },
                "offset": offset_schema("Index of the first finding to return."),
                "limit": limit_schema(100, 1000, "Most findings to return."),
            },
            ["path"],
        ),
        impl=_scan,
        data_schema=_SCAN_DATA_SCHEMA,
    ),
    define_tool(
        name="ndr-count-invariant.decode_type_string",
        title="Decode an NDR type format string and check count/size invariants",
        description=(
            "Run the bounded NDR (MIDL -Oicf) type-format-string interpreter over a raw TypeFormatString "
            "supplied as bytes, decode every conformant/varying array and conformant/complex struct it "
            "describes, and apply the NDR count/size memory-safety invariants to each. Use it on a type format "
            "string lifted from a live process or from Binary Ninja when no PE image is at hand. Returns each "
            "decoded record (format character, element size, conformance and variance descriptors) with the "
            "potential invariant violations it raises."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "type_string_hex": hex_bytes_schema(
                    "The NDR type format string (TypeFormatString) bytes, two hex digits per byte, with no 0x "
                    "prefix and no separators (for example 1b000800000000000008).",
                    MAX_TYPE_STRING_BYTES,
                ),
                "robust": {
                    "type": "boolean",
                    "default": False,
                    "description": "Read correlation descriptors in the 6-byte new-correlation (robust) layout "
                    "rather than the 4-byte legacy layout (default false).",
                },
                "offset": offset_schema("Index of the first decoded record to return."),
                "limit": limit_schema(100, 1000, "Most decoded records to return."),
            },
            ["type_string_hex"],
        ),
        impl=_decode_type_string,
        data_schema=_DECODE_DATA_SCHEMA,
    ),
]
