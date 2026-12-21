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


def _page(items_schema: Dict[str, Any]) -> Dict[str, Any]:
    """The uniform envelope page shape (see bn_orchestrator.envelope.page) with a typed ``items`` array."""
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {
            "items": {"type": "array", "items": items_schema,
                      "description": "The items on this page (see the item schema for each item's fields)."},
            "total": {"type": "integer", "minimum": 0,
                      "description": "Total number of items across all pages."},
            "offset": {"type": "integer", "minimum": 0,
                       "description": "Index of the first item on this page."},
            "limit": {"type": "integer", "minimum": 1,
                      "description": "Maximum number of items this page can hold."},
            "returned": {"type": "integer", "minimum": 0,
                         "description": "Number of items actually on this page."},
            "truncated": {"type": "boolean",
                          "description": "True when items outside this page exist (before offset or after it)."},
            "next_offset": {"type": ["integer", "null"], "minimum": 0,
                            "description": "Offset to request the next page, or null when this is the last page."},
        },
    }


#: The three NDR count/size invariants (core.invariants.INVARIANTS); kept in step with the plugin core.
_INVARIANT_ENUM = ["offset-mismatch", "size-multiply-wrap", "client-length-bound"]
_SEVERITY_ENUM = ["high", "medium", "low"]
_INVARIANT_DESC = (
    "Which NDR count/size memory-safety invariant this finding flags: offset-mismatch = allocation count and "
    "transmitted length are driven by different client-settable fields; size-multiply-wrap = element_size * "
    "client count can overflow a 32-bit size computation; client-length-bound = a client-settable length_is "
    "value is used as the transmitted-length copy bound."
)
_SEVERITY_DESC = "Review priority of the finding: high, medium or low."

#: Count of findings per invariant name (keys are the invariant values); documents the known keys and keeps
#: the map open and integer-typed for forward compatibility.
_INVARIANT_COUNTS = {
    "type": "object",
    "description": "Number of findings per invariant name (keys are from the invariant value set).",
    "properties": {name: {"type": "integer", "minimum": 0} for name in _INVARIANT_ENUM},
    "additionalProperties": {"type": "integer", "minimum": 0},
}

_INTERFACE = {
    "type": "object",
    "required": ["uuid", "version", "syntax", "va", "file_offset", "decoded", "procedures", "note"],
    "properties": {
        "uuid": {"type": "string", "description": "Interface UUID in canonical 8-4-4-4-12 form."},
        "version": {"type": "string", "description": "Interface version as major.minor (for example 1.0)."},
        "syntax": {"enum": ["NDR20", "NDR64"],
                   "description": "Transfer syntax of the interface. NDR64 interfaces are detected but not "
                   "decoded (decoded is false)."},
        "va": dict(_HEXADDR, description="Virtual address of the RPC_SERVER_INTERFACE as a 0x hex string."),
        "file_offset": {"type": "integer", "minimum": 0,
                        "description": "File offset of the interface structure in the image."},
        "decoded": {"type": "boolean",
                    "description": "Whether the interface's format strings were interpreted (false for NDR64, "
                    "or when the format-string chain did not resolve)."},
        "procedures": {"type": "integer", "minimum": 0,
                       "description": "Number of procedures (opnums) the interface exposes."},
        "note": {"type": ["string", "null"],
                 "description": "Why the interface was not decoded, or null when it decoded."},
    },
}

_FINDING_OUT = {
    "type": "object",
    "required": ["invariant", "severity", "interface", "proc", "param", "type_fc", "type_offset",
                 "element_size", "detail"],
    "properties": {
        "invariant": {"enum": _INVARIANT_ENUM, "description": _INVARIANT_DESC},
        "severity": {"enum": _SEVERITY_ENUM, "description": _SEVERITY_DESC},
        "interface": {"type": ["string", "null"],
                      "description": "UUID of the interface the finding is in, or null for a scan-fallback "
                      "finding not tied to a located interface."},
        "proc": {"type": "integer", "minimum": 0,
                 "description": "Procedure number (opnum) within the interface the finding is in (0 for a "
                 "scan-fallback finding)."},
        "param": {"type": ["integer", "null"], "minimum": 0,
                  "description": "Zero-based parameter index the flagged type reaches, or null for a "
                  "scan-fallback finding that has no parameter."},
        "type_fc": {"type": "string",
                    "description": "Format character (FC_*) of the flagged array or struct type record."},
        "type_offset": {"type": "integer", "minimum": 0,
                        "description": "Byte offset of the type record in the interface's type format string."},
        "element_size": {"type": "integer", "minimum": 0,
                         "description": "Size in bytes of one array/struct element (0 when unknown)."},
        "detail": {"type": "string",
                   "description": "One-sentence human-readable explanation of the flagged condition."},
    },
}

_RECORD_FINDING = {
    "type": "object",
    "required": ["invariant", "severity", "detail"],
    "properties": {
        "invariant": {"enum": _INVARIANT_ENUM, "description": _INVARIANT_DESC},
        "severity": {"enum": _SEVERITY_ENUM, "description": _SEVERITY_DESC},
        "detail": {"type": "string", "description": "One-sentence explanation of the flagged condition."},
    },
}

_RECORD_OUT = {
    "type": "object",
    "required": ["kind", "fc", "offset", "element_size", "memory_size", "element_fc", "conformance",
                 "variance", "findings"],
    "properties": {
        "kind": {"enum": ["array", "struct"],
                 "description": "Whether this record is a conformant/varying array or a conformant/complex struct."},
        "fc": {"type": "string", "description": "Format character (FC_*) of the type record."},
        "offset": {"type": "integer", "minimum": 0,
                   "description": "Byte offset of this record in the supplied type format string."},
        "element_size": {"type": "integer", "minimum": 0,
                         "description": "Size in bytes of one element (0 when unknown)."},
        "memory_size": {"type": ["integer", "null"], "minimum": 0,
                        "description": "In-memory size of the struct in bytes; null for an array record."},
        "element_fc": {"type": ["string", "null"],
                       "description": "Format character of the array element type, or null when not resolved."},
        "conformance": {"type": ["string", "null"],
                        "description": "Human-readable conformance (size_is/max_is) correlation descriptor, or "
                        "null when the record carries none."},
        "variance": {"type": ["string", "null"],
                     "description": "Human-readable variance (length_is) correlation descriptor, or null when "
                     "the record carries none."},
        "findings": {"type": "array", "items": _RECORD_FINDING,
                     "description": "The count/size invariant violations this record raises (empty when none)."},
    },
}

_STATS = {
    "type": "object",
    "required": ["interfaces", "ndr20", "ndr64", "procedures", "findings", "by_invariant"],
    "properties": {
        "interfaces": {"type": "integer", "minimum": 0, "description": "Interfaces located in the image."},
        "ndr20": {"type": "integer", "minimum": 0,
                  "description": "Located interfaces using the NDR20 transfer syntax."},
        "ndr64": {"type": "integer", "minimum": 0,
                  "description": "Located interfaces using the NDR64 transfer syntax (detected, not decoded)."},
        "procedures": {"type": "integer", "minimum": 0,
                       "description": "Procedures decoded across all interfaces."},
        "findings": {"type": "integer", "minimum": 0, "description": "Total invariant violations found."},
        "by_invariant": _INVARIANT_COUNTS,
    },
}

_SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["format", "bits", "interfaces", "findings", "stats", "truncated"],
    "properties": {
        "format": {"type": "string", "description": "Container format of the analyzed file (always pe)."},
        "bits": {"type": "integer", "minimum": 0, "description": "Image bitness: 32 or 64."},
        "interfaces": {"type": "array", "maxItems": MAX_INTERFACES, "items": _INTERFACE,
                       "description": "Every RPC/COM interface located in the image (capped at the core's limit)."},
        "findings": _page(_FINDING_OUT),
        "stats": _STATS,
        "truncated": {"type": "boolean",
                      "description": "True when the finding list hit the core's cap and more findings exist."},
    },
}

_DECODE_DATA_SCHEMA = {
    "type": "object",
    "required": ["records", "record_count", "finding_count", "invariant_counts", "robust"],
    "properties": {
        "records": _page(_RECORD_OUT),
        "record_count": {"type": "integer", "minimum": 0, "description": "Total decoded array/struct records."},
        "finding_count": {"type": "integer", "minimum": 0,
                          "description": "Total invariant violations across all decoded records."},
        "invariant_counts": _INVARIANT_COUNTS,
        "robust": {"type": "boolean",
                   "description": "Whether correlation descriptors were read in the 6-byte robust layout."},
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
