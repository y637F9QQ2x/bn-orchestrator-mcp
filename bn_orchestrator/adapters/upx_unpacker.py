"""Adapter for the upx-unpacker plugin (UPX Unpacker): two raw_bytes tools.

The plugin works on the on-disk bytes of a file: its Binary Ninja glue
(``upx_unpacker/bn_adapter.py``) reads the raw view and calls
``core.detect.detect_upx(data)`` and ``core.unpack.unpack(data, options,
info=..., should_cancel=...)``.  Nothing in the core needs Binary Ninja
analysis, so both tools read the file through the secure loader and call the
same core entry points with the same data.  Unpacking happens in memory only:
the rebuilt file is described (size, SHA-256, format sniff, a short preview,
original entry point, sections, imports), never written to disk or returned
in bulk.
"""

from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional

from ..errors import AnalysisError, LimitExceededError, UnsupportedBinaryError
from ..loader import FORMAT_EMPTY, sniff_format
from .base import (
    MAX_ADDRESS,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    bytes_preview,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
)

PLUGIN_ID = "upx-unpacker"
PACKAGE = "upx_unpacker"

MIB = 1024 * 1024
#: Default and largest output size, as the plugin's own setting (bn_adapter.DEFAULT_MAX_OUTPUT_MIB / MAX_OUTPUT_MIB).
DEFAULT_MAX_OUTPUT_MIB = 256
MAX_OUTPUT_MIB = 2048
#: upx_unpacker.core.pe.MAX_SECTIONS: the PE parser refuses more section headers than this.
MAX_SECTIONS = 1024
#: upx_unpacker.core.pe_unpack._MAX_DLLS: the import restorer refuses more DLLs than this.
MAX_DLLS = 4096
#: Messages per list (issues, notes) kept in the output; the core produces a handful per file.
MAX_MESSAGES = 100
#: Parts of the original the core can report as rebuilt (relocations, imports, exports, resources, ...).
MAX_RESTORED = 64
#: Evidence tokens of one detection: a fixed vocabulary of about 16 tokens, each reported at most once.
MAX_EVIDENCE = 32
#: Size of a PackHeader (upx_unpacker.core.detect.PACKHEADER_SIZE); used only for the output description.
PACKHEADER_SIZE = 32

NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
NULLABLE_INT = {"type": ["integer", "null"], "minimum": 0}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
}
MESSAGES = {"type": "array", "maxItems": MAX_MESSAGES, "items": {"type": "string"}}
FILE_SCHEMA = {
    "type": "object",
    "required": ["name", "size", "format"],
    "properties": {"name": {"type": "string"}, "size": {"type": "integer", "minimum": 0}, "format": {"type": "string"}},
}

PACKHEADER_SCHEMA = {
    "type": ["object", "null"],
    "required": [
        "offset", "version", "format", "format_name", "method", "method_name", "level", "filter_id", "filter",
        "filter_cto", "compressed_size", "uncompressed_size", "original_file_size", "checksum_ok", "magic_ok",
    ],
    "properties": {
        "offset": {"type": "integer", "minimum": 0, "description": "File offset of the 32-byte PackHeader."},
        "version": {"type": "integer", "minimum": 0, "description": "PackHeader format version (10 or above)."},
        "format": {"type": "integer", "minimum": 0, "description": "UPX format id (decoded in format_name)."},
        "format_name": {"type": "string", "description": "UPX format name, for example win64/pe or linux/elf386."},
        "method": {"type": "integer", "minimum": 0, "description": "Compression method id (decoded in method_name)."},
        "method_name": {"type": "string", "description": "Compression method name, for example NRV2B or LZMA."},
        "level": {"type": "integer", "minimum": 0, "description": "Compression level (0 to 15)."},
        "filter_id": {"type": "integer", "minimum": 0, "description": "Branch-filter id (0 means none)."},
        "filter": {"type": ["string", "null"], "description": "Branch-filter name, or null when filter_id is 0."},
        "filter_cto": {"type": "integer", "minimum": 0, "description": "Branch-filter control byte."},
        "compressed_size": {"type": "integer", "minimum": 0, "description": "Compressed payload length in bytes."},
        "uncompressed_size": {"type": "integer", "minimum": 0, "description": "Uncompressed payload length in bytes."},
        "original_file_size": {"type": "integer", "minimum": 0, "description": "Size of the original file in bytes."},
        "checksum_ok": {"type": "boolean", "description": "Whether the PackHeader checksum validates."},
        "magic_ok": {"type": "boolean", "description": "Whether the 'UPX!' magic is intact (not wiped)."},
    },
}

IDENTIFY_DATA_SCHEMA = {
    "type": "object",
    "required": [
        "file", "packed", "summary", "container", "format", "format_name", "release", "packheader_version",
        "method", "method_name", "confidence", "magic_intact", "big_endian", "unpackable", "unpack_blocker",
        "packheader", "l_info_offset", "p_info", "first_block", "evidence",
    ],
    "properties": {
        "file": FILE_SCHEMA,
        "packed": {"type": "boolean"},
        "summary": {"type": "string"},
        "container": {"type": ["string", "null"], "enum": ["pe", "elf", "unknown", None]},
        "format": NULLABLE_INT,
        "format_name": {"type": ["string", "null"]},
        "release": {"type": ["string", "null"]},
        "packheader_version": NULLABLE_INT,
        "method": NULLABLE_INT,
        "method_name": {"type": ["string", "null"]},
        "confidence": {"type": "integer", "minimum": 0, "maximum": 100},
        "magic_intact": {"type": ["boolean", "null"]},
        "big_endian": {"type": ["boolean", "null"]},
        "unpackable": {"type": "boolean"},
        "unpack_blocker": {"type": ["string", "null"]},
        "packheader": PACKHEADER_SCHEMA,
        "l_info_offset": NULLABLE_INT,
        "p_info": {
            "type": ["object", "null"],
            "required": ["offset", "original_size", "block_size"],
            "properties": {
                "offset": {"type": "integer", "minimum": 0, "description": "File offset of the p_info structure."},
                "original_size": {"type": "integer", "minimum": 0, "description": "Original file size recorded in p_info."},
                "block_size": {"type": "integer", "minimum": 0, "description": "Uncompressed block size recorded in p_info."},
            },
        },
        "first_block": {
            "type": ["object", "null"],
            "required": ["offset", "uncompressed_size", "compressed_size", "method", "method_name", "filter_id"],
            "properties": {
                "offset": {"type": "integer", "minimum": 0, "description": "File offset of the first b_info block."},
                "uncompressed_size": {"type": "integer", "minimum": 0, "description": "Uncompressed size of the block."},
                "compressed_size": {"type": "integer", "minimum": 0, "description": "Compressed size of the block."},
                "method": {"type": "integer", "minimum": 0, "description": "Compression method id of the block."},
                "method_name": {"type": "string", "description": "Compression method name of the block."},
                "filter_id": {"type": "integer", "minimum": 0, "description": "Branch-filter id of the block."},
            },
        },
        "evidence": {
            "type": "array",
            "maxItems": MAX_EVIDENCE,
            "items": {
                "type": "object",
                "required": ["token", "description"],
                "properties": {
                    "token": {"type": "string",
                              "description": "Machine-readable evidence token. One of packheader-magic, "
                              "packheader-checksum-ok, packheader-checksum-mismatch, packheader-magic-wiped, "
                              "section-layout, trailer-packheader, trailer-packheader-magic-wiped, trailer-offset, "
                              "l_info-magic-scan, structure-scan, p_info-implausible, l_info-magic, l_info-checksum-ok, "
                              "first-block-is-elf-header, no-block-chain, or 'section-names:<names>' listing the "
                              "file's UPX section names."},
                    "description": {"type": "string", "description": "Plain-language description of the token."},
                },
            },
        },
    },
}

UNPACK_DATA_SCHEMA = {
    "type": "object",
    "required": [
        "file", "summary", "status", "complete", "container", "format_name", "release", "method", "method_name",
        "filter", "original_entry_point", "image_base", "output", "decompressed_size", "reference_layout",
        "restored", "sections", "import_dlls", "imports", "issues", "notes", "options",
    ],
    "properties": {
        "file": FILE_SCHEMA,
        "summary": {"type": "string"},
        "status": {"type": "string",
                   "description": "Unpack status: 'complete', or 'INCOMPLETE (<n> issue(s))' when the rebuilt file "
                   "differs from the original; either form may be suffixed with ', filter guessed' when the branch "
                   "filter was inferred from the code."},
        "complete": {"type": "boolean"},
        "container": {"type": "string", "enum": ["pe", "elf"]},
        "format_name": {"type": "string"},
        "release": {"type": ["string", "null"]},
        "method": {"type": "integer", "minimum": 0},
        "method_name": {"type": "string"},
        "filter": {"type": "object", "required": ["id", "name", "guessed"],
                   "properties": {
                       "id": {"type": "integer", "minimum": 0, "description": "Branch-filter id (0 means none)."},
                       "name": {"type": ["string", "null"], "description": "Branch-filter name, or null when id is 0."},
                       "guessed": {"type": "boolean",
                                   "description": "True when the filter was inferred from the code (no PackHeader recorded it)."},
                   }},
        "original_entry_point": {
            "type": "object",
            "required": ["address", "rva"],
            "properties": {"address": NULLABLE_HEX, "rva": NULLABLE_HEX},
        },
        "image_base": NULLABLE_HEX,
        "output": {
            "type": "object",
            "required": ["size", "sha256", "format", "preview"],
            "properties": {
                "size": {"type": "integer", "minimum": 0},
                "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "format": {"type": "string"},
                "preview": {
                    "type": "object",
                    "required": ["hex", "size", "truncated"],
                    "properties": {
                        "hex": {"type": "string", "description": "The first bytes of the rebuilt file as hex."},
                        "size": {"type": "integer", "minimum": 0, "description": "Total size of the rebuilt file in bytes."},
                        "truncated": {"type": "boolean", "description": "True when the file has more bytes than the preview shows."},
                    },
                },
            },
        },
        "decompressed_size": {"type": "integer", "minimum": 0},
        "reference_layout": {"type": "boolean"},
        "restored": {"type": "array", "maxItems": MAX_RESTORED, "items": {"type": "string"}},
        "sections": {"type": "array", "maxItems": MAX_SECTIONS, "items": {"type": "string"}},
        "import_dlls": {
            "type": "array",
            "maxItems": MAX_DLLS,
            "items": {"type": "object", "required": ["dll", "iat_rva", "count"],
                      "properties": {
                          "dll": {"type": "string", "description": "Imported DLL or library name."},
                          "iat_rva": {"type": "string", "pattern": "^0x[0-9a-f]+$",
                                      "description": "RVA of this DLL's import address table (0x hex)."},
                          "count": {"type": "integer", "minimum": 0, "description": "Number of symbols imported from this DLL."},
                      }},
        },
        "imports": {
            **PAGE,
            "properties": {"items": {"type": "array", "items": {
                "type": "object",
                "required": ["dll", "name", "ordinal"],
                "properties": {
                    "dll": {"type": "string", "description": "Imported DLL or library name."},
                    "name": {"type": ["string", "null"], "description": "Imported symbol name, or null when imported by ordinal."},
                    "ordinal": {"type": ["integer", "null"], "minimum": 0,
                                "description": "Import ordinal, or null when imported by name (name and ordinal are mutually exclusive)."},
                },
            }}},
        },
        "issues": MESSAGES,
        "notes": MESSAGES,
        "options": {"type": "object", "required": ["max_output_mib", "verify_checksums"],
                    "properties": {
                        "max_output_mib": {"type": "integer", "minimum": 1,
                                           "description": "The max_output_mib argument used for this unpack."},
                        "verify_checksums": {"type": "boolean",
                                             "description": "Whether stored Adler-32 checksums were enforced."},
                    }},
    },
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _file(binary: Any) -> Dict[str, Any]:
    return {"name": binary.name, "size": binary.size, "format": binary.format}


def _refuse_empty(binary: Any) -> None:
    if binary.format == FORMAT_EMPTY:
        raise UnsupportedBinaryError(
            f"{binary.name} is empty; there is nothing to examine for UPX packing",
            details={"format": binary.format},
        )


def _capped(items: List[str], cap: int, what: str, ctx: CallContext) -> List[str]:
    """``items`` as plain strings, at most ``cap`` of them (a longer list is cut and the data marked truncated)."""
    texts = [str(item) for item in items]
    if len(texts) > cap:
        ctx.mark_truncated(f"only the first {cap} of {len(texts)} {what} are listed")
        return texts[:cap]
    return texts


def _packheader(ph: Any, filters: Any) -> Optional[Dict[str, Any]]:
    if ph is None:
        return None
    return {
        "offset": ph.offset,
        "version": ph.version,
        "format": ph.format,
        "format_name": ph.format_name,
        "method": ph.method,
        "method_name": ph.method_name,
        "level": ph.level,
        "filter_id": ph.filter_id,
        "filter": filters.filter_name(ph.filter_id) if ph.filter_id else None,
        "filter_cto": ph.filter_cto,
        "compressed_size": ph.c_len,
        "uncompressed_size": ph.u_len,
        "original_file_size": ph.u_file_size,
        "checksum_ok": ph.checksum_ok,
        "magic_ok": ph.magic_ok,
    }


# ---------------------------------------------------------------------------
# upx-unpacker.identify_packer
# ---------------------------------------------------------------------------

def _identify_packer(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    _refuse_empty(binary)
    detect = ctx.import_core(PLUGIN_ID, PACKAGE, "detect")
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    filters = ctx.import_core(PLUGIN_ID, PACKAGE, "filters")
    codec = ctx.import_core(PLUGIN_ID, PACKAGE, "codecs")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    try:  # never raises for malformed input; None when nothing UPX-like is found
        info = detect.detect_upx(binary.data, should_cancel=ctx.should_stop)
    except errors.CancelledError:
        ctx.check()  # timeout or cancelled
        raise
    summary = report.detection_summary(info)
    if info is None:
        data = {
            "file": _file(binary),
            "packed": False,
            "summary": summary,
            "container": None,
            "format": None,
            "format_name": None,
            "release": None,
            "packheader_version": None,
            "method": None,
            "method_name": None,
            "confidence": 0,
            "magic_intact": None,
            "big_endian": None,
            "unpackable": False,
            "unpack_blocker": "no UPX structures were found",
            "packheader": None,
            "l_info_offset": None,
            "p_info": None,
            "first_block": None,
            "evidence": [],
        }
        return ToolResult(data)
    supported, reason = info.unpack_support()
    pinfo = info.p_info
    block = info.first_block
    evidence = [{"token": str(token), "description": report.describe_evidence(token)} for token in info.evidence]
    if len(evidence) > MAX_EVIDENCE:  # pragma: no cover - the core reports each of its ~16 tokens at most once
        ctx.mark_truncated(f"only the first {MAX_EVIDENCE} of {len(evidence)} evidence items are listed")
        evidence = evidence[:MAX_EVIDENCE]
    warnings: List[str] = []
    if info.confidence < 50:
        warnings.append(
            f"the detection confidence is only {info.confidence}%: just the section layout or names look like UPX, "
            "no UPX structure was found"
        )
    if not info.magic_intact:
        warnings.append("the UPX magic values were wiped or modified, a common anti-unpacking trick")
    data = {
        "file": _file(binary),
        "packed": True,
        "summary": summary,
        "container": info.container,
        "format": info.format or None,
        "format_name": info.format_name if info.format else None,
        "release": info.release or None,
        "packheader_version": info.version or None,
        "method": info.method or None,
        "method_name": info.method_name if info.method else None,
        "confidence": info.confidence,
        "magic_intact": info.magic_intact,
        "big_endian": info.big_endian,
        "unpackable": bool(supported),
        "unpack_blocker": None if supported else reason,
        "packheader": _packheader(info.packheader, filters),
        "l_info_offset": info.l_info_offset,
        "p_info": None if pinfo is None else {
            "offset": pinfo.offset,
            "original_size": pinfo.filesize,
            "block_size": pinfo.blocksize,
        },
        "first_block": None if block is None else {
            "offset": block.offset,
            "uncompressed_size": block.sz_unc,
            "compressed_size": block.sz_cpr,
            "method": block.method,
            "method_name": codec.method_name(block.method),
            "filter_id": block.ftid,
        },
        "evidence": evidence,
    }
    return ToolResult(data, warnings=warnings)


# ---------------------------------------------------------------------------
# upx-unpacker.unpack
# ---------------------------------------------------------------------------

def _unpack(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    _refuse_empty(binary)
    binary.require_format("pe", "elf")  # the core unpacks PE and ELF containers only
    detect = ctx.import_core(PLUGIN_ID, PACKAGE, "detect")
    unpack_module = ctx.import_core(PLUGIN_ID, PACKAGE, "unpack")
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    filters = ctx.import_core(PLUGIN_ID, PACKAGE, "filters")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    import_table = ctx.import_core(PLUGIN_ID, PACKAGE, "imports")
    # The unpacked image is held in memory: never more than the server allows for a file, whatever the request.
    max_output = ctx.within_file_limit(args["max_output_mib"] * MIB, f"max_output_mib={args['max_output_mib']}")
    if binary.size > max_output:  # the plugin applies the same limit to the input it reads (bn_adapter.read_file_bytes)
        raise LimitExceededError(
            f"{binary.name} has {binary.size} bytes, more than max_output_mib ({args['max_output_mib']} MiB) allows; "
            "raise max_output_mib to unpack it",
            details={"size": binary.size, "max_bytes": max_output},
        )
    try:
        info = detect.detect_upx(binary.data, should_cancel=ctx.should_stop)
    except errors.CancelledError:
        ctx.check()  # timeout or cancelled
        raise
    if info is None:
        raise UnsupportedBinaryError(
            f"{binary.name} is not UPX-packed: no UPX structures were found in it",
            details={"format": binary.format},
        )
    options = unpack_module.UnpackOptions(max_output=max_output, verify_checksums=args["verify_checksums"])
    try:
        result = unpack_module.unpack(binary.data, options, info=info, should_cancel=ctx.should_stop)
    except errors.CancelledError:
        ctx.check()  # timeout or cancelled
        raise
    except errors.LimitError as exc:
        raise LimitExceededError(
            f"unpacking {binary.name} would exceed a safety limit ({exc}); raise max_output_mib if the output "
            "limit was hit",
            details={"max_output_mib": args["max_output_mib"]},
        ) from None
    except errors.UnsupportedError as exc:
        raise UnsupportedBinaryError(
            f"{binary.name} is UPX-packed ({info.format_name}, method {info.method_name}) but uses a feature the "
            f"unpacker does not implement: {exc}",
            details={"format_name": info.format_name, "method": info.method_name},
        ) from None
    except errors.ParseError as exc:  # truncated, corrupt or tampered packed data (NotPacked, Decompression, ...)
        raise AnalysisError(
            f"{binary.name} looks UPX-packed ({info.format_name}) but cannot be unpacked; the packed data is "
            f"damaged or was tampered with: {exc}",
            details={"error": type(exc).__name__},
        ) from None

    output = result.data if isinstance(result.data, (bytes, bytearray)) else bytes(result.data)  # no second copy
    imports: List[Dict[str, Any]] = []
    import_dlls: List[Dict[str, Any]] = []
    for entry in result.imports:
        import_dlls.append({"dll": entry.dll, "iat_rva": hex_address(entry.iat_rva), "count": len(entry.names)})
        for name in entry.names:
            ordinal = import_table.ordinal_of(name)  # the core names imports by ordinal "#<number>"
            imports.append({"dll": entry.dll, "name": None if ordinal is not None else name, "ordinal": ordinal})
    if len(import_dlls) > MAX_DLLS:  # pragma: no cover - the core refuses more DLLs than this
        ctx.mark_truncated(f"only the first {MAX_DLLS} of {len(import_dlls)} imported DLLs are listed")
        import_dlls = import_dlls[:MAX_DLLS]
    is_pe = result.container == "pe"
    warnings: List[str] = []
    oep_address: Optional[str] = None
    if 0 <= result.oep_address <= MAX_ADDRESS:
        oep_address = hex_address(result.oep_address)
    else:  # a tampered PE32+ header: image base + entry RVA does not fit in 64 bits
        warnings.append(
            f"the original entry point has no 64-bit address: image base 0x{result.image_base:x} plus entry RVA "
            f"0x{result.oep:x} overflows (the original header was tampered with)"
        )
    if not result.complete:
        warnings.append(
            "the unpacked file differs from the original program (see issues); treat it with care"
        )
    if result.filter_guessed:
        warnings.append(
            "the branch filter was guessed from the code because no PackHeader recorded it; "
            "call and jump targets are only as right as that guess"
        )
    data = {
        "file": _file(binary),
        "summary": report.unpack_summary(result),
        "status": report.unpack_status(result),
        "complete": result.complete,
        "container": result.container,
        "format_name": result.info.format_name,
        "release": result.info.release or None,
        "method": result.method,
        "method_name": result.method_name,
        "filter": {
            "id": result.filter_id,
            "name": filters.filter_name(result.filter_id) if result.filter_id else None,
            "guessed": result.filter_guessed,
        },
        "original_entry_point": {
            "address": oep_address,
            "rva": hex_address(result.oep) if is_pe else None,
        },
        "image_base": hex_address(result.image_base) if is_pe else None,
        "output": {
            "size": len(output),
            "sha256": hashlib.sha256(output).hexdigest(),
            "format": sniff_format(output).format,
            "preview": bytes_preview(output),
        },
        "decompressed_size": result.decompressed_size,
        "reference_layout": result.reference_layout,
        "restored": _capped(result.restored, MAX_RESTORED, "restored parts", ctx),
        "sections": _capped(result.sections, MAX_SECTIONS, "sections", ctx),
        "import_dlls": import_dlls,
        "imports": ctx.page(imports, args["offset"], args["limit"]),
        "issues": _capped(result.issues, MAX_MESSAGES, "issues", ctx),
        "notes": _capped(result.notes, MAX_MESSAGES, "notes", ctx),
        "options": {"max_output_mib": args["max_output_mib"], "verify_checksums": args["verify_checksums"]},
    }
    return ToolResult(data, warnings=warnings)


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="upx-unpacker.identify_packer",
        title="Identify UPX packing in a file",
        description=(
            "Detect whether a file is packed with UPX, from its bytes: PE and ELF files (also with wiped magic "
            "values, damaged sizes or a missing PackHeader), plus a PackHeader scan for other containers. Returns "
            "packed (false with a summary when nothing UPX-like is found), container and UPX format, the UPX "
            "release, compression method, confidence 0-100 with the evidence behind it, whether the plugin can "
            "unpack the file (and why not), and the PackHeader, p_info and first b_info block fields."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema({"path": dict(PATH_SCHEMA)}, ["path"]),
        impl=_identify_packer,
        data_schema=IDENTIFY_DATA_SCHEMA,
    ),
    define_tool(
        name="upx-unpacker.unpack",
        title="Unpack a UPX-packed PE or ELF file in memory",
        description=(
            "Unpack a UPX-packed PE or ELF file in memory (NRV2B/2D/2E, LZMA and DEFLATE; x86, x64, ARM, ARM64, "
            "PowerPC, MIPS and RISC-V filters) and describe the rebuilt file without writing it: status (complete "
            "or the problems that make it differ from the original), original entry point, image base, method and "
            "filter, output size, SHA-256, format and a 64-byte preview, sections, rebuilt parts, and the restored "
            "imports (paginated). Fails with unsupported_binary for files that are not UPX-packed."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "max_output_mib": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_OUTPUT_MIB,
                    "default": DEFAULT_MAX_OUTPUT_MIB,
                    "description": f"Largest input and unpacked output, in MiB (default {DEFAULT_MAX_OUTPUT_MIB}, the "
                    "plugin's default). The server never allows more than its file size limit "
                    "(BN_ORCH_MAX_FILE_BYTES): a larger value is lowered, with a warning.",
                },
                "verify_checksums": {
                    "type": "boolean",
                    "default": False,
                    "description": "Refuse payloads whose stored Adler-32 checksums do not match (default false).",
                },
                "offset": offset_schema("Index of the first import to return."),
                "limit": limit_schema(200, 1000, "Most imports to return (default 200)."),
            },
            ["path"],
        ),
        impl=_unpack,
        data_schema=UNPACK_DATA_SCHEMA,
    ),
]
