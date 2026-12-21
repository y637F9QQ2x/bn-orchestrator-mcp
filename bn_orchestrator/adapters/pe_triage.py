"""Adapter for the pe-triage plugin (PE Anomaly Triage): raw_bytes tools only.

The plugin reads the whole file behind a Binary Ninja view and hands its bytes
to ``pe_triage.core.report.triage`` (see the plugin's ``bn_adapter.run_triage``);
nothing in its core consumes Binary Ninja analysis.  These tools therefore read
the file through the secure loader and call the same core entry points with
the same bytes:

* ``pe-triage.scan``: ``report.triage`` (optionally with a user signature file
  parsed by ``userdb.parse_user_database``, as the plugin's signature setting does);
* ``pe-triage.list_imports``: ``parse_pe`` imports and delay imports, with
  ``imphash.compute_imphash`` and the ``ordinals.ORDINAL_TABLES`` names;
* ``pe-triage.list_exports``: the export directory of ``parse_pe``;
* ``pe-triage.list_resources``: the resource tree of ``parse_pe``, with
  ``resources.parse_version_info``, ``resources.manifest_execution_level``,
  ``entropy.range_entropies`` (as report.triage computes resource entropy) and
  ``overlay.find_embedded_pe``;
* ``pe-triage.parse_rich_header``: ``rich_header.parse_rich_header``; product ids
  are reported as numbers.

There is no packer identification tool.  The plugin no longer bundles packer or
protector byte signatures, decodes UPX's pack header or probes MPRESS and
PECompact versions, and it dropped its table of Rich header product names (all
for licence reasons), so an ``identify_packer`` tool would have no data source.
What the plugin still detects (toolchains, installers, bundlers, UPX by its
section names and ``UPX!`` magic, and matches of a user signature file) is in
the detections of ``pe-triage.scan``.
"""

from __future__ import annotations

import dataclasses
import json
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..errors import AnalysisError, InputError, LimitExceededError
from .base import (
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
)

PLUGIN_ID = "pe-triage"
PACKAGE = "pe_triage"

# Caps taken from the core (checked against it by the tests): the core never reports more.
MAX_SECTIONS = 2048  # pe_parser.MAX_SECTIONS
MAX_TLS_CALLBACKS = 256  # tls.MAX_TLS_CALLBACKS
MAX_ENTRY_HOPS = 4  # entry.MAX_HOPS
MAX_REPORTED_RESOURCES = 64  # report.MAX_REPORTED_RESOURCES
MAX_VERSION_STRINGS = 64  # resources.MAX_VERSION_STRINGS
MAX_CERTIFICATES = 16  # certificate.MAX_CERTIFICATES
MAX_RICH_ENTRIES = 1024  # rich_header.MAX_RICH_ENTRIES
MAX_RESOURCE_TIMESTAMPS = 16  # resources.MAX_TIMESTAMPS
MAX_IMPORT_DLLS = 2 * 4096  # pe_parser.MAX_IMPORT_DESCRIPTORS for the import and the delay-import directory
MAX_OVERLAY_PARTS = 16  # the kinds of structures anomalies.overlay_breakdown can name
MAX_USER_DATABASE_BYTES = 8 * 1024 * 1024  # userdb.MAX_DATABASE_BYTES

# Caps of this adapter for lists whose length the core does not bound tightly.
MAX_DETECTIONS = 256  # the built-in signature set yields a few dozen at most; user signatures can add many
MAX_EVIDENCE = 32  # pieces of evidence shown per detection
MAX_PROBLEMS = 64  # problems shown per parsed table
MAX_FLAG_NAMES = 32  # a 16-bit flags word has at most 16 names plus one hex remainder
# DLL descriptors listed in list_imports.dlls (unpaged).  The core reads up to MAX_IMPORT_DLLS with names of up to
# 512 characters: listing them all can exceed the response limit, so the overview is cut (its functions stay
# reachable through the paginated functions list and the dll filter).  Real images import far fewer DLLs.
MAX_LISTED_DLLS = 1024
# Shares of the server's response limit (Config.max_response_bytes) the unpaged lists may fill as JSON.  Paging
# cannot shrink them, so at a low limit (BN_ORCH_MAX_RESPONSE_BYTES, down to 64 KiB) a crafted file with many
# sections, long names or many user-signature detections would otherwise fail every call with limit_exceeded;
# they are cut instead (meta.truncated, with a warning).
SECTIONS_BUDGET_SHARE = 0.4
DETECTIONS_BUDGET_SHARE = 0.15
DLLS_BUDGET_SHARE = 0.4
VERSION_INFO_BYTES = 0x10000  # bytes of a VERSION or MANIFEST resource decoded, as report.triage does
EMBEDDED_PE_SCAN = 0x200  # bytes at the start of a resource searched for an embedded PE, as report.triage does

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
NULLABLE_STRING = {"type": ["string", "null"]}
NULLABLE_INT = {"type": ["integer", "null"], "minimum": 0}
COUNT = {"type": "integer", "minimum": 0}
SHA = {"type": "string", "pattern": "^[0-9a-f]+$"}


def _page_schema(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {
            "items": {"type": "array", "items": item},
            "total": COUNT,
            "offset": COUNT,
            "limit": COUNT,
            "returned": COUNT,
            "truncated": {"type": "boolean"},
            "next_offset": NULLABLE_INT,
        },
    }


def _closed(properties: Dict[str, Any]) -> Dict[str, Any]:
    """An output object schema whose every property is required."""
    return {"type": "object", "required": sorted(properties), "properties": properties}


#: The closed set of detection categories (pe_triage.core.sigdata CATEGORIES).
CATEGORIES = ["packer", "protector", "compiler", "installer", "bundler", "tool", "user"]

DETECTION = _closed({
    "name": {"type": "string"},
    "category": {"enum": CATEGORIES,
                 "description": "Kind of signature that matched: packer, protector, compiler, installer, bundler, "
                 "tool, or user (a match from the supplied signature_path)."},
    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    "evidence": {"type": "array", "maxItems": MAX_EVIDENCE, "items": {"type": "string"}},
})
DETECTIONS = {"type": "array", "maxItems": MAX_DETECTIONS, "items": DETECTION}
ANOMALY = _closed({"name": {"type": "string"}, "severity": {"enum": ["info", "low", "medium", "high"]},
                   "detail": {"type": "string"}})
SECTION = _closed({
    "index": COUNT,
    "name": {"type": "string"},
    "virtual_address": HEX,
    "virtual_size": COUNT,
    "raw_offset": COUNT,
    "raw_size": COUNT,
    "characteristics": HEX,
    "flags": {"type": "string", "pattern": "^[R-][W-][X-]$"},
    "entropy": {"type": "number", "minimum": 0, "maximum": 8},
})
FLAG_NAMES = {"type": "array", "maxItems": MAX_FLAG_NAMES, "items": {"type": "string"}}
PROBLEMS = {"type": "array", "maxItems": MAX_PROBLEMS, "items": {"type": "string"}}
VERSION_STRINGS = {"type": "array", "maxItems": MAX_VERSION_STRINGS,
                   "items": _closed({"key": {"type": "string"}, "value": {"type": "string"}})}

#: The scan's overlay summary (pe-triage.scan _scan), or null when the file has no overlay.
OVERLAY_SCHEMA = {
    "type": ["object", "null"],
    "required": ["file_offset", "size", "type", "unexplained_bytes", "explained_by"],
    "properties": {
        "file_offset": dict(COUNT, description="File offset where the overlay (data after the last section) begins."),
        "size": dict(COUNT, description="Size of the overlay in bytes."),
        "type": dict(NULLABLE_STRING, description="Detected overlay structure, or null when unrecognized."),
        "unexplained_bytes": dict(COUNT, description="Overlay bytes not attributed to a known structure."),
        "explained_by": {"type": "array", "maxItems": MAX_OVERLAY_PARTS, "items": {"type": "string"},
                         "description": "Names of the structures that account for part of the overlay."},
    },
    "description": "The file's overlay (bytes after the last section), or null when there is none.",
}

#: The scan's Rich-header summary (pe-triage.scan _scan), or null when the file has no Rich header.
SCAN_RICH_SCHEMA = {
    "type": ["object", "null"],
    "required": ["file_offset", "key", "checksum_valid", "padding_valid", "richhash", "entries"],
    "properties": {
        "file_offset": dict(COUNT, description="File offset of the Rich header."),
        "key": dict(HEX, description="The XOR key the header is masked with."),
        "checksum_valid": {"type": "boolean", "description": "True when the stored checksum matches the computed one."},
        "padding_valid": {"type": "boolean", "description": "True when the pre-header padding is intact."},
        "richhash": {"type": ["string", "null"], "pattern": "^[0-9a-f]{32}$",
                     "description": "Rich-header hash (as pefile/VirusTotal compute it), or null when absent."},
        "entries": dict(COUNT, description="Number of tool records in the header (see pe-triage.parse_rich_header)."),
    },
    "description": "Summary of the Microsoft linker's Rich header, or null when there is none.",
}

#: The scan's CLR/.NET summary (pe-triage.scan _scan), or null when the file carries no CLR metadata.
CLR_SCHEMA = {
    "type": ["object", "null"],
    "required": ["runtime_version", "metadata_version", "flags", "problem"],
    "properties": {
        "runtime_version": dict(NULLABLE_STRING, description="CLR runtime version string, or null when absent."),
        "metadata_version": dict(NULLABLE_STRING, description="CLR metadata version string, or null when absent."),
        "flags": dict(FLAG_NAMES, description="Names of the COM descriptor (COR) flags that are set."),
        "problem": dict(NULLABLE_STRING, description="Reason the CLR header could not be parsed, or null when fine."),
    },
    "description": "The .NET/CLR header summary, or null when the file is not a managed assembly.",
}

SCAN_SCHEMA = _closed({
    "file": _closed({
        "name": {"type": "string"},
        "size": COUNT,
        "md5": SHA,
        "sha1": SHA,
        "sha256": SHA,
        "imphash": {"type": ["string", "null"], "pattern": "^[0-9a-f]{32}$"},
        "entropy": {"type": "number", "minimum": 0, "maximum": 8},
    }),
    "pe": _closed({
        "machine": {"type": "string"},
        "pe32_plus": {"type": "boolean"},
        "dll": {"type": "boolean"},
        "subsystem": {"type": "string"},
        "image_base": HEX,
        "entry_point_rva": HEX,
        "entry_section": NULLABLE_STRING,
        "entry_hops": {"type": "array", "maxItems": MAX_ENTRY_HOPS,
                       "items": _closed({"target_rva": HEX,
                                         "kind": {"type": "string",
                                                  "description": "The transfer that was followed at this hop, for "
                                                  "example 'jmp rel32', 'push imm32; ret' or 'jmp [pointer]'."}})},
        "size_of_image": COUNT,
        "timestamp": COUNT,
        "timestamp_text": {"type": "string"},
        "reproducible_build": {"type": "boolean"},
        "linker_version": {"type": "string"},
        "checksum": _closed({"stored": HEX, "computed": NULLABLE_HEX, "matches": {"type": ["boolean", "null"]}}),
        "file_flags": FLAG_NAMES,
        "dll_flags": FLAG_NAMES,
        "pdb_path": NULLABLE_STRING,
        "dotnet": {"type": "boolean"},
        "clr": CLR_SCHEMA,
    }),
    "imports": _closed({"dlls": COUNT, "functions": COUNT, "delay_dlls": COUNT, "delay_functions": COUNT}),
    "exports": _closed({"dll_name": NULLABLE_STRING, "count": COUNT, "forwarded": COUNT}),
    "overlay": OVERLAY_SCHEMA,
    "rich": SCAN_RICH_SCHEMA,
    "version_info": VERSION_STRINGS,
    "manifest_execution_level": NULLABLE_STRING,
    "resources": _closed({
        "count": COUNT,
        "largest": {"type": "array", "maxItems": MAX_REPORTED_RESOURCES, "items": _closed({
            "type": {"type": "string"},
            "name": {"type": "string"},
            "language": COUNT,
            "rva": HEX,
            "size": COUNT,
            "entropy": {"type": "number", "minimum": 0, "maximum": 8},
            "kind": {"type": ["string", "null"], "enum": ["PE image", "high entropy", None],
                     "description": "Notable trait of the resource: 'PE image' (starts with an embedded PE), "
                     "'high entropy' (likely packed or encrypted), or null when neither."},
        })},
    }),
    "certificates": {"type": "array", "maxItems": MAX_CERTIFICATES, "items": _closed({
        "file_offset": COUNT, "length": COUNT, "revision": HEX, "certificate_type": HEX,
    })},
    "score": {"type": "integer", "minimum": 0, "maximum": 100},
    "detections": DETECTIONS,
    "anomalies": _page_schema(ANOMALY),
    "sections": {"type": "array", "maxItems": MAX_SECTIONS, "items": SECTION},
    "tls_callbacks": {"type": "array", "maxItems": MAX_TLS_CALLBACKS, "items": HEX},
    "reference_time": COUNT,
    "entropy_threshold": {"type": "number", "minimum": 0, "maximum": 8},
    "user_signatures": NULLABLE_STRING,
})

IMPORT = _closed({
    "dll": {"type": "string"},
    "name": NULLABLE_STRING,
    "ordinal": NULLABLE_INT,
    "hint": NULLABLE_INT,
    "resolved_name": NULLABLE_STRING,
    "delay_load": {"type": "boolean"},
})
IMPORTS_SCHEMA = _closed({
    "imphash": {"type": ["string", "null"], "pattern": "^[0-9a-f]{32}$"},
    "dll_count": COUNT,
    "function_count": COUNT,
    "delay_dll_count": COUNT,
    "delay_function_count": COUNT,
    "dlls": {"type": "array", "maxItems": MAX_LISTED_DLLS,
             "items": _closed({"name": {"type": "string"}, "functions": COUNT, "delay_load": {"type": "boolean"}})},
    "dll_filter": NULLABLE_STRING,
    "functions": _page_schema(IMPORT),
})

EXPORT = _closed({"ordinal": COUNT, "rva": HEX, "name": NULLABLE_STRING, "forwarder": NULLABLE_STRING})
EXPORTS_SCHEMA = _closed({
    "present": {"type": "boolean"},
    "dll_name": NULLABLE_STRING,
    "directory_rva": NULLABLE_HEX,
    "timestamp": NULLABLE_INT,
    "ordinal_base": NULLABLE_INT,
    "number_of_functions": COUNT,
    "number_of_names": COUNT,
    "forwarded": COUNT,
    "problems": PROBLEMS,
    "exports": _page_schema(EXPORT),
})

RESOURCE = _closed({
    "type": {"type": "string"},
    "name": {"type": "string"},
    "language": COUNT,
    "codepage": COUNT,
    "rva": HEX,
    "size": COUNT,
    "file_offset": NULLABLE_INT,
    "entropy": {"type": ["number", "null"], "minimum": 0, "maximum": 8},
    "embedded_pe": {"type": "boolean"},
})
RESOURCES_SCHEMA = _closed({
    "present": {"type": "boolean"},
    "count": COUNT,
    "timestamps": {"type": "array", "maxItems": MAX_RESOURCE_TIMESTAMPS, "items": COUNT},
    "problems": PROBLEMS,
    "version": _closed({"file_version": NULLABLE_STRING, "product_version": NULLABLE_STRING,
                        "strings": VERSION_STRINGS}),
    "manifest": _closed({"execution_level": NULLABLE_STRING, "ui_access": NULLABLE_STRING}),
    "resources": _page_schema(RESOURCE),
})

RICH_ENTRY = _closed({"tool_id": COUNT, "build": COUNT, "count": COUNT, "comp_id": HEX})
RICH_SCHEMA = _closed({
    "found": {"type": "boolean"},
    "file_offset": NULLABLE_INT,
    "end_offset": NULLABLE_INT,
    "key": NULLABLE_HEX,
    "computed_checksum": NULLABLE_HEX,
    "checksum_valid": {"type": ["boolean", "null"]},
    "padding_valid": {"type": ["boolean", "null"]},
    "richhash": {"type": ["string", "null"], "pattern": "^[0-9a-f]{32}$"},
    "entries": {"type": "array", "maxItems": MAX_RICH_ENTRIES, "items": RICH_ENTRY},
})


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

def _core(ctx: CallContext, module: str) -> Any:
    return ctx.import_core(PLUGIN_ID, PACKAGE, module)


def _text(value: Any) -> Optional[str]:
    """A core string as output: ``None`` for the core's empty-string "absent" convention."""
    return str(value) if value else None


def _capped(ctx: CallContext, items: Sequence[Any], cap: int, what: str) -> List[Any]:
    """``items`` cut to ``cap`` entries; a cut marks the data truncated with a warning naming it."""
    if len(items) > cap:
        ctx.mark_truncated(f"only the first {cap} of {len(items)} {what} are listed")
        return list(items[:cap])
    return list(items)


def _json_size(value: Any) -> int:
    """Bytes of ``value`` as the server's JSON (control characters escaped, UTF-8)."""
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _fitted(ctx: CallContext, items: List[Any], share: float, total: int, what: str) -> List[Any]:
    """The first of the rendered ``items`` whose JSON fits ``share`` of the response limit (``total``: the count
    before any earlier cut); a cut marks the data truncated with a warning naming it."""
    budget = int(ctx.config.limits().max_response_bytes * share)
    used = 0
    for count, item in enumerate(items):
        used += _json_size(item) + 1
        if used > budget:
            ctx.mark_truncated(f"only the first {count} of {total} {what} are listed (response size limit, "
                               "BN_ORCH_MAX_RESPONSE_BYTES)")
            return items[:count]
    return items


def _parse_pe(ctx: CallContext) -> Any:
    """The ``PEInfo`` of the loaded file: unsupported_binary for non-PE files, analysis_failed for damaged ones."""
    binary = ctx.binary
    binary.require_format("pe")
    pe_parser = _core(ctx, "pe_parser")
    errors = _core(ctx, "errors")
    try:
        return pe_parser.parse_pe(binary.data)
    except errors.ParseError as exc:
        raise AnalysisError(f"{binary.name} has a PE signature but its headers cannot be parsed: {exc}") from None


class _SignatureFileConfig:
    """``ctx.config`` while the signature file is read: the loader's size limit lowered to the plugin's
    (``MAX_USER_DATABASE_BYTES``), so a larger file is refused from its size before any byte of it is read."""

    def __init__(self, config: Any) -> None:
        self._config = config

    def __getattr__(self, name: str) -> Any:
        return getattr(self._config, name)

    def load_policy(self) -> Any:
        policy = self._config.load_policy()
        return dataclasses.replace(policy, max_bytes=min(policy.max_bytes, MAX_USER_DATABASE_BYTES))


def _signature_file_too_large(name: str, size: int) -> LimitExceededError:
    return LimitExceededError(
        f"the signature file {name} is {size} bytes; signature files may hold at most {MAX_USER_DATABASE_BYTES} bytes",
        details={"size": size, "max_bytes": MAX_USER_DATABASE_BYTES},
    )


def _user_signatures(args: Dict[str, Any], ctx: CallContext) -> Any:
    """The user signature database named by ``signature_path`` (None when the argument is absent)."""
    path = args.get("signature_path")
    if path is None:
        return None
    userdb = _core(ctx, "userdb")
    errors = _core(ctx, "errors")
    config = ctx.config
    ctx.config = _SignatureFileConfig(config)  # the loader refuses an oversize file from its size, before reading it
    try:
        signature_file = ctx.load(path)
    except LimitExceededError as exc:
        size = exc.details.get("size")
        if size is None or size > config.max_file_bytes:
            raise  # not this cap (too many files), or the server's own file size limit
        raise _signature_file_too_large(path, size) from None
    finally:
        ctx.config = config
    if signature_file.size > MAX_USER_DATABASE_BYTES:  # a file preloaded by an orchestration meta-tool
        raise _signature_file_too_large(signature_file.name, signature_file.size)
    try:
        database = userdb.parse_user_database(signature_file.data, signature_file.name)
    except errors.ParseError as exc:
        raise InputError(f"the signature file {signature_file.name} is not a PEiD or JSON signature database: "
                         f"{exc}") from None
    if database.skipped:
        ctx.warn(database.summary)
    return database


def _detections(ctx: CallContext, detections: Sequence[Any]) -> List[Dict[str, Any]]:
    out = []
    for item in _capped(ctx, detections, MAX_DETECTIONS, "detections"):
        evidence = list(item.evidence)
        if len(evidence) > MAX_EVIDENCE:
            ctx.mark_truncated(f"the evidence of {item.name} is cut to {MAX_EVIDENCE} items")
            evidence = evidence[:MAX_EVIDENCE]
        out.append({"name": item.name, "category": item.category, "confidence": float(item.confidence),
                    "evidence": evidence})
    return _fitted(ctx, out, DETECTIONS_BUDGET_SHARE, len(detections), "detections")


def _version_strings(pairs: Sequence[Any]) -> List[Dict[str, str]]:
    return [{"key": key, "value": value} for key, value in list(pairs)[:MAX_VERSION_STRINGS]]


def _stop_on_cancel(ctx: CallContext) -> Any:
    """A ``progress`` callback for ``report.triage``: raises ``timeout``/``cancelled`` between its phases."""

    def progress(_message: str) -> None:
        ctx.check()

    return progress


SIGNATURE_PATH_SCHEMA = dict(
    PATH_SCHEMA,
    description=(
        "Optional absolute path of a user signature file (PEiD userdb.txt or the plugin's JSON format, at most "
        "8 MiB), read through the same allowed roots as path; its matches are added to the detections."
    ),
)


# ---------------------------------------------------------------------------
# pe-triage.scan
# ---------------------------------------------------------------------------

def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    binary.require_format("pe")
    report_module = _core(ctx, "report")
    errors = _core(ctx, "errors")
    database = _user_signatures(args, ctx)
    now = args.get("now")
    if now is None:
        now = int(time.time())  # wall-clock input: reported back in data.reference_time
    options: Dict[str, Any] = {"now": now, "progress": _stop_on_cancel(ctx), "user_signatures": database}
    if "entropy_threshold" in args:
        options["entropy_threshold"] = args["entropy_threshold"]
    try:
        report = report_module.triage(binary.data, binary.name, **options)
    except errors.ParseError as exc:  # the core reports header damage in report.error; this is a table it could not walk
        raise AnalysisError(f"{binary.name} could not be triaged: {exc}") from None
    if report.error:
        raise AnalysisError(f"{binary.name} has a PE signature but its headers cannot be parsed: {report.error}")
    anomalies = [{"name": item.name, "severity": item.severity, "detail": item.detail} for item in report.anomalies]
    clr = None
    if report.dotnet or report.clr_metadata_version or report.clr_problem:
        clr = {
            "runtime_version": _text(report.clr_runtime),
            "metadata_version": _text(report.clr_metadata_version),
            "flags": list(report.clr_flag_names)[:MAX_FLAG_NAMES],
            "problem": _text(report.clr_problem),
        }
    overlay = None
    if report.overlay_offset is not None:
        overlay = {
            "file_offset": report.overlay_offset,
            "size": report.overlay_size,
            "type": _text(report.overlay_type),
            "unexplained_bytes": report.overlay_unexplained,
            "explained_by": list(report.overlay_explained)[:MAX_OVERLAY_PARTS],
        }
    rich = None
    if report.rich is not None:
        rich = {
            "file_offset": report.rich.offset,
            "key": hex_address(report.rich.key),
            "checksum_valid": report.rich.checksum_valid,
            "padding_valid": report.rich.padding_valid,
            "richhash": report.rich.richhash,
            "entries": len(report.rich.entries),
        }
    computed = report.checksum_computed
    data = {
        "file": {
            "name": report.file_name,
            "size": report.file_size,
            "md5": report.md5,
            "sha1": report.sha1,
            "sha256": report.sha256,
            "imphash": report.imphash or None,
            "entropy": report.file_entropy,
        },
        "pe": {
            "machine": report.machine_name,
            "pe32_plus": report.pe32_plus,
            "dll": report.is_dll,
            "subsystem": report.subsystem_name,
            "image_base": hex_address(report.image_base),
            "entry_point_rva": hex_address(report.entry_point),
            "entry_section": _text(report.entry_section),
            "entry_hops": [{"target_rva": hex_address(target), "kind": kind}
                           for target, kind in report.entry_hops[:MAX_ENTRY_HOPS]],
            "size_of_image": report.size_of_image,
            "timestamp": report.timestamp,
            "timestamp_text": report.timestamp_text,
            "reproducible_build": report.reproducible_build,
            "linker_version": report.linker_version,
            "checksum": {
                "stored": hex_address(report.checksum_stored),
                "computed": hex_address(computed) if computed is not None else None,
                "matches": (computed == report.checksum_stored) if computed is not None else None,
            },
            "file_flags": list(report.file_flags)[:MAX_FLAG_NAMES],
            "dll_flags": list(report.dll_flags)[:MAX_FLAG_NAMES],
            "pdb_path": _text(report.pdb_path),
            "dotnet": report.dotnet,
            "clr": clr,
        },
        "imports": {
            "dlls": report.import_dlls,
            "functions": report.import_functions,
            "delay_dlls": report.delay_import_dlls,
            "delay_functions": report.delay_import_functions,
        },
        "exports": {"dll_name": _text(report.export_name), "count": report.export_count,
                    "forwarded": report.export_forwarded},
        "overlay": overlay,
        "rich": rich,
        "version_info": _version_strings(report.version_info),
        "manifest_execution_level": _text(report.manifest_level),
        "resources": {
            "count": report.resource_count,
            "largest": [  # the core keeps the MAX_REPORTED_RESOURCES largest
                {"type": item.type, "name": item.name, "language": item.language, "rva": hex_address(item.rva),
                 "size": item.size, "entropy": item.entropy, "kind": _text(item.kind)}
                for item in report.resources
            ],
        },
        "certificates": [
            {"file_offset": item.offset, "length": item.length, "revision": hex_address(item.revision),
             "certificate_type": hex_address(item.certificate_type)}
            for item in report.certificates
        ],
        "score": report.score,
        "detections": _detections(ctx, report.detections),
        "anomalies": ctx.page(anomalies, args["offset"], args["limit"]),  # grows with the input: paginated
        "sections": _fitted(ctx, [  # capped by the core at MAX_SECTIONS; unpaged, so cut to the response limit
            {"index": item.index, "name": item.name, "virtual_address": hex_address(item.virtual_address),
             "virtual_size": item.virtual_size, "raw_offset": item.raw_offset, "raw_size": item.raw_size,
             "characteristics": hex_address(item.characteristics), "flags": item.flags, "entropy": item.entropy}
            for item in report.sections
        ], SECTIONS_BUDGET_SHARE, len(report.sections), "sections"),
        "tls_callbacks": [hex_address(value) for value in report.tls_callbacks],  # capped at MAX_TLS_CALLBACKS
        "reference_time": now,
        "entropy_threshold": report.entropy_threshold,
        "user_signatures": _text(report.user_signatures),
    }
    if report.resource_count > len(report.resources):
        ctx.warn(f"resources.largest lists the {len(report.resources)} largest of {report.resource_count} "
                 "resources; pe-triage.list_resources lists them all")
    return ToolResult(data, warnings=list(report.warnings))


# ---------------------------------------------------------------------------
# pe-triage.list_imports
# ---------------------------------------------------------------------------

def _list_imports(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    pe = _parse_pe(ctx)
    imphash = _core(ctx, "imphash")
    ordinals = _core(ctx, "ordinals")
    wanted = args.get("dll")
    wanted_lower = wanted.lower() if wanted is not None else None
    functions: List[Dict[str, Any]] = []
    dlls: List[Dict[str, Any]] = []
    for delay, table in ((False, pe.imports), (True, pe.delay_imports)):
        for dll in table:
            dlls.append({"name": dll.name, "functions": len(dll.functions), "delay_load": delay})
            if wanted_lower is not None and dll.name.lower() != wanted_lower:
                continue
            names = ordinals.ORDINAL_TABLES.get(dll.name.lower())
            for function in dll.functions:
                resolved = None
                if function.name is None and function.ordinal is not None and names is not None:
                    resolved = names.get(function.ordinal)
                functions.append({"dll": dll.name, "name": function.name, "ordinal": function.ordinal,
                                  "hint": function.hint, "resolved_name": resolved, "delay_load": delay})
    if wanted is not None and not any(item["name"].lower() == wanted_lower for item in dlls):
        ctx.warn(f"the file imports nothing from {wanted}")
    for warning in pe.warnings:
        ctx.warn(warning)
    return {
        "imphash": imphash.compute_imphash(pe.import_tuples()) or None,
        "dll_count": len(pe.imports),
        "function_count": pe.import_count,
        "delay_dll_count": len(pe.delay_imports),
        "delay_function_count": pe.delay_import_count,
        "dlls": _fitted(ctx, _capped(ctx, dlls, MAX_LISTED_DLLS,
                                     "importing DLL descriptors (functions and the dll filter cover all)"),
                        DLLS_BUDGET_SHARE, len(dlls),
                        "importing DLL descriptors (functions and the dll filter cover all)"),
        "dll_filter": wanted,
        "functions": ctx.page(functions, args["offset"], args["limit"]),
    }


# ---------------------------------------------------------------------------
# pe-triage.list_exports
# ---------------------------------------------------------------------------

def _list_exports(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    pe = _parse_pe(ctx)
    for warning in pe.warnings:
        ctx.warn(warning)
    directory = pe.exports
    if directory is None:
        return {
            "present": False, "dll_name": None, "directory_rva": None, "timestamp": None, "ordinal_base": None,
            "number_of_functions": 0, "number_of_names": 0, "forwarded": 0, "problems": [],
            "exports": ctx.page([], args["offset"], args["limit"]),
        }
    exports = [{"ordinal": item.ordinal, "rva": hex_address(item.rva), "name": item.name, "forwarder": item.forwarder}
               for item in directory.functions]
    return {
        "present": True,
        "dll_name": _text(directory.name),
        "directory_rva": hex_address(directory.rva),
        "timestamp": directory.time_date_stamp,
        "ordinal_base": directory.ordinal_base,
        "number_of_functions": directory.number_of_functions,
        "number_of_names": directory.number_of_names,
        "forwarded": len(directory.forwarded),
        "problems": _capped(ctx, directory.problems, MAX_PROBLEMS, "export directory problems"),
        "exports": ctx.page(exports, args["offset"], args["limit"]),
    }


# ---------------------------------------------------------------------------
# pe-triage.list_resources
# ---------------------------------------------------------------------------

def _resource_entropies(ctx: CallContext, entropy: Any, data: bytes, entries: Sequence[Any]) -> List[Optional[float]]:
    """Entropy of the file data of every entry (None without file data), each file byte counted once.

    Resource entries of a crafted file may all point at the same large blob; hashing every entry's range on its
    own would cost entries x blob size (a page of 1000 entries over a 32 MiB blob runs into the time limit).
    ``entropy.range_entropies`` -- the core helper ``report.triage`` uses for section and resource entropy --
    counts every byte of overlapping ranges once, so the cost is bounded by the span the entries cover.  The
    values are those of ``entropy.region_entropy`` (the same byte histograms).
    """
    spans: List[Optional[Tuple[int, int]]] = []
    for entry in entries:
        span = None
        if entry.offset is not None:
            end = min(entry.offset + entry.size, len(data))
            if end > entry.offset:
                span = (entry.offset, end)
        spans.append(span)
    present = [span for span in spans if span is not None]
    if not present:
        return [None] * len(spans)
    ctx.check()
    low = min(start for start, _ in present)
    high = max(end for _, end in present)
    values, _ = entropy.range_entropies(memoryview(data)[low:high], [(start - low, end - low) for start, end in present])
    ctx.check()
    found = iter(values)
    return [round(next(found), 3) if span is not None else None for span in spans]


def _list_resources(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    pe = _parse_pe(ctx)
    resources = _core(ctx, "resources")
    entropy = _core(ctx, "entropy")
    overlay = _core(ctx, "overlay")
    for warning in pe.warnings:
        ctx.warn(warning)
    tree = pe.resources
    empty_version = {"file_version": None, "product_version": None, "strings": []}
    if tree is None:
        return {
            "present": False, "count": 0, "timestamps": [], "problems": [], "version": empty_version,
            "manifest": {"execution_level": None, "ui_access": None},
            "resources": ctx.page([], args["offset"], args["limit"]),
        }
    data = binary.data
    version = empty_version
    for entry in tree.of_type(resources.RT_VERSION)[:1]:  # the first VERSION resource, as report.triage reads it
        if entry.offset is not None:
            info = resources.parse_version_info(data[entry.offset:entry.offset + min(entry.size, VERSION_INFO_BYTES)])
            version = {"file_version": _text(info.file_version), "product_version": _text(info.product_version),
                       "strings": _version_strings(info.strings)}
    manifest = {"execution_level": None, "ui_access": None}
    for entry in tree.of_type(resources.RT_MANIFEST)[:1]:
        if entry.offset is not None:
            level, access = resources.manifest_execution_level(
                data[entry.offset:entry.offset + min(entry.size, VERSION_INFO_BYTES)])
            manifest = {"execution_level": _text(level), "ui_access": _text(access)}
    page = ctx.page(list(tree.entries), args["offset"], args["limit"])
    values = _resource_entropies(ctx, entropy, data, page["items"])
    items = []
    for entry, value in zip(page["items"], values):  # entropy and the embedded-PE check only for the returned page
        embedded = False
        if entry.offset is not None:
            end = min(entry.offset + entry.size, len(data))
            embedded = overlay.find_embedded_pe(data[entry.offset:min(end, entry.offset + EMBEDDED_PE_SCAN)],
                                                EMBEDDED_PE_SCAN) is not None
        items.append({
            "type": entry.type_name,
            "name": str(entry.name),
            "language": entry.language,
            "codepage": entry.codepage,
            "rva": hex_address(entry.data_rva),
            "size": entry.size,
            "file_offset": entry.offset,
            "entropy": value,
            "embedded_pe": embedded,
        })
    page["items"] = items
    return {
        "present": True,
        "count": len(tree.entries),
        "timestamps": list(tree.timestamps)[:MAX_RESOURCE_TIMESTAMPS],
        "problems": _capped(ctx, tree.problems, MAX_PROBLEMS, "resource directory problems"),
        "version": version,
        "manifest": manifest,
        "resources": page,
    }


# ---------------------------------------------------------------------------
# pe-triage.parse_rich_header
# ---------------------------------------------------------------------------

def _parse_rich_header(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    binary.require_format("pe", "mz")  # the Rich header lives in the DOS stub area: a DOS header is enough
    rich_header = _core(ctx, "rich_header")
    errors = _core(ctx, "errors")
    try:
        header = rich_header.parse_rich_header(binary.data)
    except errors.ParseError as exc:  # an MZ file shorter than the 64-byte DOS header
        raise AnalysisError(f"{binary.name} starts with MZ but its DOS header is incomplete: {exc}") from None
    if header is None:
        ctx.warn(f"{binary.name} has no Rich header (it was linked by a non-Microsoft linker, or the header was "
                 "wiped)")
        return {"found": False, "file_offset": None, "end_offset": None, "key": None, "computed_checksum": None,
                "checksum_valid": None, "padding_valid": None, "richhash": None, "entries": []}
    entries = [  # numbers only, as the plugin shows them: it bundles no table of product names
        {"tool_id": entry.tool_id, "build": entry.version, "count": entry.count, "comp_id": hex_address(entry.comp_id)}
        for entry in header.entries  # capped by the core at MAX_RICH_ENTRIES
    ]
    if not header.checksum_valid:
        ctx.warn("the Rich header checksum does not match the DOS header and entries: the header was edited or "
                 "transplanted")
    return {
        "found": True,
        "file_offset": header.offset,
        "end_offset": header.end,
        "key": hex_address(header.key),
        "computed_checksum": hex_address(header.computed_checksum),
        "checksum_valid": header.checksum_valid,
        "padding_valid": header.padding_valid,
        "richhash": header.richhash,
        "entries": entries,
    }


# ---------------------------------------------------------------------------
# tool specifications
# ---------------------------------------------------------------------------

def _paged(first: str, default: int, maximum: int, what: str) -> Dict[str, Any]:
    return {
        "offset": offset_schema(f"Index of the first {first} to return (paging; default 0)."),
        "limit": limit_schema(default, maximum, f"Most {what} to return (default {default}, at most {maximum})."),
    }


TOOLS = [
    define_tool(
        name="pe-triage.scan",
        title="Triage a PE file",
        description=(
            "Triage a Windows PE file from its bytes, as the PE Triage plugin does: hashes and imphash, header facts "
            "(machine, subsystem, entry point and its jump chain, timestamp, checksum, flags, PDB path, .NET), "
            "compiler/installer/bundler detections with evidence (no packer byte signatures are built in: UPX only "
            "by its section names and UPX! magic, other packers only via signature_path), structural anomalies with "
            "a 0-100 score, sections with entropy, TLS callbacks, Rich header summary, overlay, version information, "
            "the largest resources and certificates. Anomalies are paginated."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "signature_path": SIGNATURE_PATH_SCHEMA,
                "entropy_threshold": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 8,
                    "description": "Section entropy (bits per byte) reported as packed; default: the plugin's (7.2).",
                },
                "now": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 9007199254740991,
                    "description": "Reference time (Unix seconds) for timestamp plausibility checks; default: now. "
                    "Pin it for reproducible results.",
                },
                **_paged("anomaly", 100, 1000, "anomalies"),
            },
            ["path"],
        ),
        impl=_scan,
        data_schema=SCAN_SCHEMA,
    ),
    define_tool(
        name="pe-triage.list_imports",
        title="List PE imports with the imphash and per-DLL counts",
        description=(
            "List the imported functions of a Windows PE file from its import and delay-import directories: DLL, "
            "name or ordinal, hint, and the name of an ordinal import where the imphash ordinal tables know it "
            "(oleaut32, ws2_32, wsock32). Also returns the imphash and per-DLL counts. Functions are paginated and "
            "can be filtered to one DLL."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "dll": {"type": "string", "minLength": 1, "maxLength": 512,
                        "description": "Only list functions imported from this DLL (case-insensitive, e.g. "
                        "kernel32.dll)."},
                **_paged("function", 200, 2000, "functions"),
            },
            ["path"],
        ),
        impl=_list_imports,
        data_schema=IMPORTS_SCHEMA,
    ),
    define_tool(
        name="pe-triage.list_exports",
        title="List PE exports with the ordinal base and directory problems",
        description=(
            "List the exported functions of a Windows PE file from its export directory: ordinal, RVA, name and "
            "forwarder (for forwarded exports), plus the DLL name, ordinal base, counts and any problems found in "
            "the directory. Exports are paginated; a file without an export directory answers present: false."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema({"path": dict(PATH_SCHEMA), **_paged("export", 200, 2000, "exports")}, ["path"]),
        impl=_list_exports,
        data_schema=EXPORTS_SCHEMA,
    ),
    define_tool(
        name="pe-triage.list_resources",
        title="List the resources of a PE file",
        description=(
            "List the resources of a Windows PE file from its resource directory: type, name, language, code page, "
            "RVA, size and file offset, with the entropy of each listed resource and whether it starts with an "
            "embedded PE image. Also decodes the version information strings and versions and the manifest's "
            "requested execution level. Resources are paginated; a file without resources answers present: false."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema({"path": dict(PATH_SCHEMA), **_paged("resource", 100, 1000, "resources")},
                                   ["path"]),
        impl=_list_resources,
        data_schema=RESOURCES_SCHEMA,
    ),
    define_tool(
        name="pe-triage.parse_rich_header",
        title="Decode the Rich header of a PE file",
        description=(
            "Decode the Rich header that Microsoft's linker writes after the DOS stub: every tool record (numeric "
            "product id, build, object count and the packed comp.id; product ids are not named, as no public table "
            "of their names exists) plus the XOR key, checksum validity and the Rich header hash (richhash, as "
            "pefile and VirusTotal compute it). A file without a Rich header answers found: false."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema({"path": dict(PATH_SCHEMA)}, ["path"]),
        impl=_parse_rich_header,
        data_schema=RICH_SCHEMA,
    ),
]
