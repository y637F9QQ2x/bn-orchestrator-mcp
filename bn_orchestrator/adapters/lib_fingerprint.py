"""Adapter for the lib-fingerprint plugin (Library Fingerprint): statically linked libraries and their versions.

Three tools:

* ``lib-fingerprint.scan`` (``raw_bytes``) scans the bytes of a file for library version banners,
  characteristic strings and constants, source paths, Go build information, Rust crate paths and ESP-IDF
  application descriptors -- what the plugin does with its "Data to scan: raw" setting and what its
  command line does (``Scanner(..., address_space="file")`` fed in overlapping chunks).
* ``lib-fingerprint.scan_symbols`` (``bn_analysis``) matches the symbol names Binary Ninja knows, and the
  texts or numbers that version functions return, against the signatures -- the symbol half of the
  plugin's "Scan binary" (``Scanner.add_symbols``, ``add_version_texts``, ``add_version_numbers``). The
  caller supplies those names and values; nothing is derived from bytes. An optional ``path`` adds a raw
  scan of the same file, so one call can combine both kinds of evidence as the plugin does.
* ``lib-fingerprint.list_signatures`` (``none``) lists the built-in signatures: what the tools can detect
  and the names ``disabled_signatures`` accepts.

Settings are turned into scan options by the core's own ``config.config_from_values`` (the function the
plugin uses for its Binary Ninja settings), so defaults and bounds are the plugin's. A custom signature file
is read through the loader (``signature_path``) and parsed from bytes with ``sigfile.parse_signature_file``,
then merged and filtered with ``signatures.merge_signatures`` / ``select_signatures`` exactly as the
plugin's ``bn_adapter.load_signatures`` does.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from ..envelope import MAX_SAFE_INTEGER
from ..errors import InputError, InternalError, LimitExceededError, UnsupportedBinaryError
from .base import (
    BN_ANALYSIS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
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

PLUGIN_ID = "lib-fingerprint"
PACKAGE = "lib_fingerprint"

#: Bytes fed to the scanner per call and the overlap of consecutive chunks, so that a string on a chunk
#: boundary is still found (``lib_fingerprint.core.__main__.CHUNK_SIZE`` / ``CHUNK_OVERLAP``, the values the
#: plugin's command line and its Binary Ninja adapter use).
CHUNK_SIZE = 64 << 20
CHUNK_OVERLAP = 1 << 20
#: ``lib_fingerprint.core.config``: range of the "Maximum data to scan (MiB)" setting.
MAX_SCAN_MIB_LIMIT = 16384
#: ``lib_fingerprint.core.config.MAX_DISABLED``: most entries of the disabled-signature list.
MAX_DISABLED = 256
#: ``lib_fingerprint.core.models``: per-match caps of the core (versions, evidence lines, hits, details).
MAX_VERSIONS = 64
MAX_EVIDENCE = 512
MAX_NOTES = 64
MAX_SUPERSEDES = 16
MAX_PORTED_BY = 32
#: ``lib_fingerprint.core.scanner.MAX_VERSION_TEXTS``: version texts and numbers the scanner examines.
MAX_VERSION_TEXTS = 4096
#: ``lib_fingerprint.bn_adapter.MAX_VERSION_SYMBOLS``: version functions whose return value the plugin reads.
MAX_VERSION_SYMBOLS = 256
#: Symbols one call accepts: more than a model can usually relay, far below the scanner's 2,000,000.
MAX_SUPPLIED_SYMBOLS = 100_000
MAX_SYMBOL_NAME = 1024  # lib_fingerprint.core.symbols.MAX_SYMBOL_NAME
#: Symbol kinds the plugin uses as evidence (``bn_adapter._DEFINED_SYMBOL_TYPES``): imports name dynamically
#: linked code, not statically linked libraries.
DEFINED_SYMBOL_KINDS = ("FunctionSymbol", "DataSymbol", "LibraryFunctionSymbol")
#: Spellings of those kinds that Binary Ninja front ends print (``SymbolType.FunctionSymbol``, ``Function``,
#: ``function``), folded to the canonical name: lower case, without the enum prefix and the "Symbol" suffix.
_KIND_ALIASES = {kind[: -len("Symbol")].casefold(): kind for kind in DEFINED_SYMBOL_KINDS}
#: Symbols examined between two cancellation / time-limit checks.
SYMBOL_CHECK_INTERVAL = 4096
#: Unpaired UTF-16 surrogates (valid in JSON strings, not encodable as UTF-8).
_SURROGATES = re.compile("[\ud800-\udfff]")
#: Allowed values of a match's / signature's category (``lib_fingerprint.core.models.CATEGORIES``).
CATEGORIES = (
    "compression", "crypto", "network", "text", "database", "image", "media", "ui", "runtime", "system",
    "other", "go-module", "rust-crate",
)

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
NULLABLE_STRING = {"type": ["string", "null"]}
COUNT = {"type": "integer", "minimum": 0}
PAGE_KEYS = ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]


def _page_schema(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": PAGE_KEYS,
        "properties": {"items": {"type": "array", "items": item}, "total": COUNT, "returned": COUNT},
    }


HIT_SCHEMA = {
    "type": "object",
    "required": ["kind", "address_space", "address", "file_offset", "length", "text", "encoding"],
    "properties": {
        "kind": {"enum": ["version", "string", "constant", "buildinfo", "path", "symbol", "identifier"],
                 "description": "The kind of evidence this hit is: 'version' a version banner, 'string' a "
                 "characteristic string, 'constant' a lookup-table constant (such as an AES S-box), 'buildinfo' Go "
                 "build information, 'path' a build or source path, 'symbol' a matched symbol name, 'identifier' "
                 "another identifying token."},
        "address_space": {"enum": ["virtual", "file"]},
        "address": NULLABLE_HEX,
        "file_offset": {"type": ["integer", "null"], "minimum": 0},
        "length": COUNT,
        "text": {"type": "string"},
        "encoding": {"enum": ["utf16le", "utf16be", None]},
    },
}

MATCH_SCHEMA = {
    "type": "object",
    "required": [
        "name", "version", "versions", "confidence", "category", "purl", "cpe",
        "evidence", "evidence_total", "hits", "hits_total", "details", "details_total",
    ],
    "properties": {
        "name": {"type": "string", "minLength": 1},
        "version": NULLABLE_STRING,
        "versions": {"type": "array", "maxItems": MAX_VERSIONS, "items": {"type": "string"}},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "category": {"enum": list(CATEGORIES)},
        "purl": NULLABLE_STRING,
        "cpe": NULLABLE_STRING,
        "evidence": {"type": "array", "maxItems": MAX_EVIDENCE, "items": {"type": "string"}},
        "evidence_total": COUNT,
        "hits": {"type": "array", "maxItems": MAX_EVIDENCE, "items": HIT_SCHEMA},
        "hits_total": COUNT,
        "details": {
            "type": "array",
            "maxItems": MAX_EVIDENCE,
            "items": {
                "type": "object",
                "required": ["key", "value"],
                "properties": {"key": {"type": "string"}, "value": {"type": "string"}},
            },
        },
        "details_total": COUNT,
    },
}

SUMMARY_SCHEMA = {
    "type": "object",
    "required": ["matches", "libraries", "go_modules", "rust_crates", "with_version"],
    "properties": {name: COUNT for name in ("matches", "libraries", "go_modules", "rust_crates", "with_version")},
}

STATS_SCHEMA = {
    "type": "object",
    "required": ["bytes_scanned", "regions", "signatures", "cancelled"],
    "properties": {"bytes_scanned": COUNT, "regions": COUNT, "signatures": COUNT, "cancelled": {"type": "boolean"}},
}

SIGNATURE_SET_SCHEMA = {
    "type": "object",
    "required": ["count", "builtin", "custom", "disabled", "unknown_disabled", "digest"],
    "properties": {
        "count": COUNT,
        "builtin": COUNT,
        "custom": COUNT,
        "disabled": {"type": "array", "maxItems": 2 * MAX_DISABLED + 1024, "items": {"type": "string"}},
        "unknown_disabled": {"type": "array", "maxItems": 2 * MAX_DISABLED + 1024, "items": {"type": "string"}},
        "digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    },
}

SETTINGS_SCHEMA = {
    "type": "object",
    "required": [
        "min_confidence", "min_string_hits", "min_symbol_hits", "constants_alone", "wide_strings",
        "source_paths", "go_buildinfo", "rust_crates", "max_scan_mib",
    ],
    "properties": {
        "min_confidence": {"type": "number", "minimum": 0, "maximum": 1,
                           "description": "Effective minimum confidence (0-1); matches below it were hidden."},
        "min_string_hits": {"type": "integer", "minimum": 1,
                            "description": "Distinct characteristic strings a string-only match needed."},
        "min_symbol_hits": {"type": "integer", "minimum": 1,
                            "description": "Distinct matching symbol names a symbol-only match needed."},
        "constants_alone": {"type": "boolean",
                            "description": "Whether a library seen only through lookup-table constants was reported."},
        "wide_strings": {"type": "boolean", "description": "Whether UTF-16LE text was also searched."},
        "source_paths": {"type": "boolean", "description": "Whether versions were read from build/source paths."},
        "go_buildinfo": {"type": "boolean", "description": "Whether Go build information was decoded."},
        "rust_crates": {"type": "boolean", "description": "Whether Rust crates were reported."},
        "max_scan_mib": {"type": "integer", "minimum": 1, "description": "MiB of the file the scan was limited to."},
    },
}

NOTES_SCHEMA = {"type": "array", "maxItems": MAX_NOTES + 8, "items": {"type": "string"}}
LIMITS_SCHEMA = {"type": "array", "maxItems": MAX_NOTES, "items": {"type": "string"}}

COMMON_REQUIRED = ["address_space", "summary", "matches", "notes", "limits", "stats", "signature_set", "settings"]
COMMON_PROPERTIES = {
    "address_space": {"enum": ["virtual", "file"]},
    "summary": SUMMARY_SCHEMA,
    "matches": _page_schema(MATCH_SCHEMA),
    "notes": NOTES_SCHEMA,
    "limits": LIMITS_SCHEMA,
    "stats": STATS_SCHEMA,
    "signature_set": SIGNATURE_SET_SCHEMA,
    "settings": SETTINGS_SCHEMA,
}

FILE_SCHEMA = {
    "type": "object",
    "required": ["name", "size", "format", "sha256", "scanned_bytes"],
    "properties": {
        "name": {"type": "string"},
        "size": COUNT,
        "format": {"type": "string"},
        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "scanned_bytes": COUNT,
    },
}

SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["file"] + COMMON_REQUIRED,
    "properties": dict(COMMON_PROPERTIES, file=FILE_SCHEMA),
}

VERSION_FUNCTION_SCHEMA = {
    "type": "object",
    "required": ["address", "symbol", "kind", "returns", "value_supplied"],
    "properties": {
        "address": HEX,
        "symbol": {"type": "string"},
        "kind": NULLABLE_STRING,
        "returns": {"enum": ["text", "number"]},
        "value_supplied": {"type": "boolean"},
    },
}

SYMBOLS_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "symbols", "version_functions"] + COMMON_REQUIRED,
    "properties": dict(
        COMMON_PROPERTIES,
        file={"oneOf": [{"type": "null"}, FILE_SCHEMA]},
        symbols={
            "type": "object",
            "required": [
                "supplied", "examined", "skipped_imports", "version_texts_supplied", "version_numbers_supplied",
                "versions_recorded", "unknown_version_symbols",
            ],
            "properties": {
                "supplied": COUNT,
                "examined": COUNT,
                "skipped_imports": COUNT,
                "version_texts_supplied": COUNT,
                "version_numbers_supplied": COUNT,
                "versions_recorded": COUNT,
                "unknown_version_symbols": COUNT,
            },
        },
        version_functions={"type": "array", "maxItems": MAX_VERSION_SYMBOLS, "items": VERSION_FUNCTION_SCHEMA},
    ),
}

SIGNATURE_ITEM_SCHEMA = {
    "type": "object",
    "required": ["name", "category", "extractor", "purl", "cpe", "evidence", "version_symbols", "supersedes",
                 "ported_by"],
    "properties": {
        "name": {"type": "string"},
        "category": {"enum": list(CATEGORIES)},
        "extractor": NULLABLE_STRING,
        "purl": NULLABLE_STRING,
        "cpe": NULLABLE_STRING,
        "evidence": {
            "type": "object",
            "required": ["version_patterns", "error_strings", "constants", "symbols", "symbol_prefixes",
                         "path_names"],
            "properties": {name: COUNT for name in ["version_patterns", "error_strings", "constants", "symbols",
                                                     "symbol_prefixes", "path_names"]},
            "description": "How many of each kind of evidence identify this signature (counts, not the values).",
        },
        "version_symbols": {"type": "array", "items": {"type": "string"}},
        "supersedes": {"type": "array", "maxItems": MAX_SUPERSEDES, "items": {"type": "string"}},
        "ported_by": {"type": "array", "maxItems": MAX_PORTED_BY, "items": {"type": "string"}},
    },
}

LIST_DATA_SCHEMA = {
    "type": "object",
    "required": ["signatures", "builtin_total", "categories", "digest"],
    "properties": {
        "signatures": _page_schema(SIGNATURE_ITEM_SCHEMA),
        "builtin_total": COUNT,
        "categories": {"type": "array", "maxItems": len(CATEGORIES), "items": {"enum": list(CATEGORIES)}},
        "digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    },
}


# ---------------------------------------------------------------------------
# arguments shared by the scanning tools
# ---------------------------------------------------------------------------

def _flag(description: str) -> Dict[str, Any]:
    return {"type": "boolean", "description": description}


#: Tool argument -> (core setting key attribute of lib_fingerprint.core.config, schema).
OPTION_ARGUMENTS: Dict[str, Tuple[str, Dict[str, Any]]] = {
    "min_confidence": ("KEY_MIN_CONFIDENCE", {
        "type": "number", "minimum": 0, "maximum": 1,
        "description": "Matches below this confidence (0-1) are hidden; the notes say how many. Default: the "
        "plugin's 0.3.",
    }),
    "min_string_hits": ("KEY_MIN_STRING_HITS", {
        "type": "integer", "minimum": 1, "maximum": 64,
        "description": "Distinct characteristic strings needed to report a library whose version string was "
        "not found. Default: the plugin's 2.",
    }),
    "min_symbol_hits": ("KEY_MIN_SYMBOL_HITS", {
        "type": "integer", "minimum": 1, "maximum": 64,
        "description": "Distinct matching symbol names needed to report a library by its symbols alone. "
        "Default: the plugin's 3.",
    }),
    "constants_alone": ("KEY_CONSTANTS_ALONE", _flag(
        "Also report libraries seen only through lookup tables such as the AES S-box (default false).")),
    "wide_strings": ("KEY_WIDE_STRINGS", _flag("Also search UTF-16LE text (default true).")),
    "source_paths": ("KEY_SOURCE_PATHS", _flag(
        "Read versions from build paths such as /build/zlib-1.2.13/ and vcpkg, Conan or Nix directories "
        "(default true).")),
    "go_buildinfo": ("KEY_GO_BUILDINFO", _flag(
        "Decode Go build information: toolchain, build settings and module dependencies (default true).")),
    "rust_crates": ("KEY_RUST_CRATES", _flag(
        "Report crates named by Cargo source paths and the Rust toolchain commit (default true).")),
}

DISABLED_SCHEMA = {
    "type": "array",
    "maxItems": MAX_DISABLED,
    "items": {"type": "string", "minLength": 1, "maxLength": 120},
    "description": "Signatures to skip: names as lib-fingerprint.list_signatures shows them (case-insensitive, "
    "for example 'OpenSSL') or categories ('category:crypto').",
}
SIGNATURE_PATH_SCHEMA = dict(
    PATH_SCHEMA,
    description="Optional lib-fingerprint signature file (JSON, format 'lib-fingerprint-signatures', at most "
    "4 MiB): its signatures are added to or replace the built-in ones, and its 'disabled' entries disable "
    "built-ins. Absolute path inside BN_ORCH_ALLOWED_ROOTS.",
)
MAX_EVIDENCE_SCHEMA = {
    "type": "integer", "minimum": 1, "maximum": MAX_EVIDENCE, "default": 16,
    "description": "Most evidence lines, hits and details shown per match (default 16); every match states "
    "its totals.",
}
MAX_SCAN_MIB_SCHEMA = {
    "type": "integer", "minimum": 1, "maximum": MAX_SCAN_MIB_LIMIT,
    "description": "Scan at most this many MiB of the file (default: the plugin's 512); the result says when "
    "data was skipped.",
}


def _option_properties(names: Sequence[str]) -> Dict[str, Dict[str, Any]]:
    properties = {name: dict(OPTION_ARGUMENTS[name][1]) for name in names}
    properties["disabled_signatures"] = dict(DISABLED_SCHEMA)
    properties["signature_path"] = dict(SIGNATURE_PATH_SCHEMA)
    properties["max_evidence"] = dict(MAX_EVIDENCE_SCHEMA)
    properties["offset"] = _offset("Index of the first match to return (paging).")
    properties["limit"] = limit_schema(50, 500, "Most matches to return (default 50, at most 500).")
    return properties


def _offset(description: str) -> Dict[str, Any]:
    """A paging offset bounded so that the page echoing it stays a JSON-safe integer."""
    return dict(offset_schema(description), maximum=MAX_SAFE_INTEGER)


def _safe_text(text: str) -> str:
    """``text`` with unpaired surrogates replaced, for warnings that echo caller-supplied strings."""
    return _SURROGATES.sub("�", text)


def _symbol_kind(kind: Optional[str]) -> Optional[str]:
    """The canonical Binary Ninja symbol type name of a supplied kind (``None`` when it was left out)."""
    if kind is None:
        return None
    text = kind.strip()
    if text.startswith("SymbolType."):
        text = text[len("SymbolType."):]
    folded = text.casefold()
    if folded.endswith("symbol"):
        folded = folded[: -len("symbol")]
    return _KIND_ALIASES.get(folded, text)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

class _Core:
    """The core modules one call needs, imported lazily through the context."""

    def __init__(self, ctx: CallContext) -> None:
        self.config = ctx.import_core(PLUGIN_ID, PACKAGE, "config")
        self.errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
        self.scanner = ctx.import_core(PLUGIN_ID, PACKAGE, "scanner")
        self.sigfile = ctx.import_core(PLUGIN_ID, PACKAGE, "sigfile")
        self.signatures = ctx.import_core(PLUGIN_ID, PACKAGE, "signatures")


def _run_config(core: _Core, args: Dict[str, Any], ctx: CallContext) -> Any:
    """The plugin's RunConfig for the arguments, built by the core's own settings validation."""
    values: Dict[str, Any] = {}
    for name, (key_attr, _schema) in OPTION_ARGUMENTS.items():
        if name in args:
            values[getattr(core.config, key_attr)] = args[name]
    if "max_scan_mib" in args:
        values[core.config.KEY_MAX_SCAN_MIB] = args["max_scan_mib"]
    values[core.config.KEY_DISABLED_SIGNATURES] = list(args.get("disabled_signatures", []))
    run, problems = core.config.config_from_values(values)
    for problem in problems:  # the schema mirrors the core's bounds, so this only reports core-side clean-ups
        ctx.warn(_safe_text(f"setting {problem}"))
    return run


def _signature_set(core: _Core, args: Dict[str, Any], run: Any, ctx: CallContext) -> Tuple[tuple, Dict[str, Any]]:
    """Built-in signatures plus an optional custom file, minus the disabled ones (``bn_adapter.load_signatures``)."""
    builtin = core.signatures.SIGNATURES
    signatures = builtin
    custom: tuple = ()
    names: List[str] = list(run.disabled)
    if "signature_path" in args:
        loaded = ctx.load(args["signature_path"])
        limit = core.sigfile.MAX_SIGNATURE_FILE_BYTES
        if loaded.size > limit:
            raise LimitExceededError(
                f"the signature file {loaded.name} has {loaded.size} bytes; lib-fingerprint reads at most {limit}",
                details={"size": loaded.size, "max_bytes": limit},
            )
        try:
            custom, file_disabled = core.sigfile.parse_signature_file(loaded.data)
            signatures = core.signatures.merge_signatures(builtin, custom)
        except core.errors.ParseError as exc:
            raise InputError(f"the signature file {loaded.name} is not a valid lib-fingerprint signature file: {exc}") from None
        names.extend(file_disabled)
    unknown: tuple = ()
    if names:
        signatures, unknown = core.signatures.select_signatures(signatures, names)
        if unknown:
            ctx.warn(_safe_text("these disabled entries match no signature: " + ", ".join(unknown)))
    used = [name for name in names if name not in unknown]
    info = {
        "count": len(signatures),
        "builtin": len(builtin),
        "custom": len(custom),
        "disabled": used,
        "unknown_disabled": list(unknown),
        "digest": core.sigfile.signature_digest(signatures),
    }
    return signatures, info


def _settings(run: Any) -> Dict[str, Any]:
    options = run.scan
    return {
        "min_confidence": options.min_confidence,
        "min_string_hits": options.min_string_hits,
        "min_symbol_hits": options.min_symbol_hits,
        "constants_alone": options.constants_alone,
        "wide_strings": "utf16le" in options.encodings,
        "source_paths": options.source_paths,
        "go_buildinfo": options.go_buildinfo,
        "rust_crates": options.rust_crates,
        "max_scan_mib": run.max_scan_bytes >> 20,
    }


def _feed_file(scanner: Any, data: bytes, limit: int, space: Optional[str], ctx: CallContext) -> int:
    """Feed ``data[:limit]`` in overlapping chunks (as the plugin's CLI does); return the bytes scanned.

    A cancellation or the time limit raises through ``ctx.check()``.
    """
    end = min(len(data), limit)
    position = 0
    while position < end:
        start = max(0, position - CHUNK_OVERLAP)
        stop = min(position + CHUNK_SIZE, end)
        if not scanner.feed(data[start:stop], start, ctx.should_stop, space=space, new_bytes=stop - position):
            ctx.check()  # the core stops only when should_stop() is true: this raises timeout or cancelled
            raise InternalError("the scanner stopped early without a cancellation")  # pragma: no cover - defect path
        position = stop
    if len(data) > end:
        ctx.mark_truncated(
            f"only the first {limit >> 20} MiB of the {len(data)}-byte file were scanned (max_scan_mib); "
            "libraries in the rest of the file are not reported"
        )
    return end


def _hit(hit: Any, report_space: str) -> Dict[str, Any]:
    space = hit.space or report_space
    return {
        "kind": hit.kind,
        "address_space": space,
        "address": hex_address(hit.offset) if space == "virtual" else None,
        "file_offset": hit.offset if space == "file" else None,
        "length": hit.length,
        "text": hit.text,
        "encoding": hit.encoding or None,
    }


def _match(match: Any, report_space: str, cap: int) -> Tuple[Dict[str, Any], bool]:
    item = {
        "name": match.lib,
        "version": match.version,
        "versions": list(match.versions),
        "confidence": match.confidence,
        "category": match.category,
        "purl": match.purl or None,
        "cpe": match.cpe or None,
        "evidence": list(match.evidence[:cap]),
        "evidence_total": len(match.evidence),
        "hits": [_hit(hit, report_space) for hit in match.hits[:cap]],
        "hits_total": len(match.hits),
        "details": [{"key": key, "value": value} for key, value in match.details[:cap]],
        "details_total": len(match.details),
    }
    cut = max(len(match.evidence), len(match.hits), len(match.details)) > cap
    return item, cut


def _results(scanner: Any, report_space: str, args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    """The common part of a scan result: summary, the page of matches, notes, limits and statistics."""
    matches = scanner.results()
    stats = scanner.stats
    cap = args["max_evidence"]
    items = []
    clipped = False
    for match in matches:
        item, cut = _match(match, report_space, cap)
        items.append(item)
        clipped = clipped or cut
    if clipped:
        ctx.mark_truncated(
            f"some matches have more than {cap} evidence lines, hits or details; raise max_evidence to see them "
            "(the *_total fields give the counts)"
        )
    for limit in stats.limited:
        ctx.mark_truncated(f"the scan reached a limit, so results may be incomplete: {limit}")
    categories = [match.category for match in matches]
    summary = {
        "matches": len(matches),
        "libraries": sum(1 for category in categories if category not in ("go-module", "rust-crate")),
        "go_modules": categories.count("go-module"),
        "rust_crates": categories.count("rust-crate"),
        "with_version": sum(1 for match in matches if match.version),
    }
    return {
        "address_space": report_space,
        "summary": summary,
        "matches": ctx.page(items, args["offset"], args["limit"]),
        "notes": list(stats.notes),
        "limits": list(stats.limited),
        "stats": {
            "bytes_scanned": stats.bytes_scanned,
            "regions": stats.regions,
            "signatures": stats.signatures,
            "cancelled": stats.cancelled,
        },
    }


def _file_info(binary: Any, scanned: int) -> Dict[str, Any]:
    return {
        "name": binary.name,
        "size": binary.size,
        "format": binary.format,
        "sha256": binary.sha256,
        "scanned_bytes": scanned,
    }


# ---------------------------------------------------------------------------
# lib-fingerprint.scan (raw_bytes)
# ---------------------------------------------------------------------------

def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty; there are no bytes to scan", details={"format": "empty"})
    core = _Core(ctx)
    run = _run_config(core, args, ctx)
    signatures, signature_info = _signature_set(core, args, run, ctx)
    scanner = core.scanner.Scanner(signatures, run.scan, address_space="file")
    scanned = _feed_file(scanner, binary.data, run.max_scan_bytes, "file", ctx)
    if scanner.go_pointer_headers():
        ctx.warn(
            "Go build information in the pre-1.18 pointer format needs virtual addresses; read the toolchain "
            "version in Binary Ninja (the module list, if present, was read from the module information)"
        )
    data = _results(scanner, "file", args, ctx)
    if not data["summary"]["matches"]:
        ctx.warn(
            "no statically linked library, Go module or Rust crate was recognised in the file bytes; libraries "
            "without version banners, characteristic strings or source paths (stripped, packed or encrypted "
            "code) are not detectable this way"
        )
    data.update(file=_file_info(binary, scanned), signature_set=signature_info, settings=_settings(run))
    return ToolResult(data)


# ---------------------------------------------------------------------------
# lib-fingerprint.scan_symbols (bn_analysis)
# ---------------------------------------------------------------------------

SYMBOL_ITEM = object_schema(
    {
        "address": address_schema("Address of the symbol (a virtual address)."),
        "name": {"type": "string", "minLength": 1, "maxLength": MAX_SYMBOL_NAME,
                 "description": "The symbol name as Binary Ninja shows it (full name)."},
        "raw_name": {"type": "string", "minLength": 1, "maxLength": MAX_SYMBOL_NAME,
                     "description": "Optional raw (mangled) name, when it differs."},
        "short_name": {"type": "string", "minLength": 1, "maxLength": MAX_SYMBOL_NAME,
                       "description": "Optional short name, when it differs."},
        "kind": {"type": "string", "minLength": 1, "maxLength": 64,
                 "description": "Optional Binary Ninja symbol type name (FunctionSymbol, DataSymbol, "
                 "LibraryFunctionSymbol, ImportedFunctionSymbol, ...); a 'SymbolType.' prefix, the 'Symbol' "
                 "suffix and letter case are ignored. Symbols of other kinds than FunctionSymbol, DataSymbol "
                 "and LibraryFunctionSymbol are skipped like the plugin skips imports; leave it out for "
                 "defined symbols."},
    },
    ["address", "name"],
)

VERSION_TEXT_ITEM = object_schema(
    {
        "address": address_schema("Address of the version function or data symbol."),
        "symbol": {"type": "string", "minLength": 1, "maxLength": MAX_SYMBOL_NAME,
                   "description": "Its name (for example sqlite3_libversion or ZSTD_versionString)."},
        "text": {"type": "string", "maxLength": 1024,
                 "description": "A string the function returns or references (or the data symbol holds); "
                 "texts that do not look like a version are ignored, so every candidate may be passed."},
    },
    ["address", "symbol", "text"],
)

VERSION_NUMBER_ITEM = object_schema(
    {
        "address": address_schema("Address of the numeric version function."),
        "symbol": {"type": "string", "minLength": 1, "maxLength": MAX_SYMBOL_NAME,
                   "description": "Its name (for example ZSTD_versionNumber or BrotliDecoderVersion)."},
        "value": dict(address_schema("A non-pointer constant the function's code uses (its return value): an "
                                     "integer, or a decimal or 0x hex string (needed beyond 2**53-1); implausible "
                                     "values are ignored and the largest plausible one is taken.")),
    },
    ["address", "symbol", "value"],
)

SYMBOLS_ANALYSIS_SCHEMA = object_schema(
    {
        "symbols": {
            "type": "array",
            "maxItems": MAX_SUPPLIED_SYMBOLS,
            "items": SYMBOL_ITEM,
            "description": "Symbols the binary defines: {address, name} for every function of bn_functions "
            "(or search_functions_by_name), every export of list_exports and every named data item of "
            "list_data_items. Leave imports out (or give their kind). Names such as sqlite3_open, "
            "ZSTD_compress, inflateInit_, Go package functions (github.com/x/y.F) and mangled Rust paths are "
            "the evidence.",
        },
        "version_texts": {
            "type": "array",
            "maxItems": MAX_VERSION_TEXTS,
            "items": VERSION_TEXT_ITEM,
            "description": "For version functions (a first call lists them in data.version_functions with "
            "returns 'text'): the strings each one returns, read from decompile_function or the strings "
            "bn_refs_from / get_il show it referencing; for a version data symbol, the string it holds.",
        },
        "version_numbers": {
            "type": "array",
            "maxItems": MAX_VERSION_TEXTS,
            "items": VERSION_NUMBER_ITEM,
            "description": "For numeric version functions (returns 'number' in data.version_functions): the "
            "integer constants in their code, read from fetch_disassembly or get_il.",
        },
    },
    [],
    description="Symbol data obtained from Binary Ninja. At least one of the lists must be non-empty unless "
    "path is given.",
)


def _symbol_records(
    items: Sequence[Dict[str, Any]],
    scanner: Any,
    counters: Dict[str, int],
    wanted: List[Tuple[int, str, Optional[str]]],
    ctx: CallContext,
) -> Iterator[Tuple[int, Tuple[str, ...]]]:
    """``(address, names)`` for ``Scanner.add_symbols``; collects version functions (``bn_adapter._run``).

    Checks for cancellation and the time limit every :data:`SYMBOL_CHECK_INTERVAL` symbols (the core's
    ``add_symbols`` takes no stop callback). A version function supplied more than once (bn_functions and
    list_exports overlap) is listed once; matches beyond :data:`MAX_VERSION_SYMBOLS` are counted in
    ``counters["dropped_version_functions"]``.
    """
    seen: set = set()
    for index, item in enumerate(items):
        if index % SYMBOL_CHECK_INTERVAL == 0:
            ctx.check()
        kind = _symbol_kind(item.get("kind"))
        if kind is not None and kind not in DEFINED_SYMBOL_KINDS:
            counters["skipped_imports"] += 1
            continue
        address = parse_address(item["address"], f"analysis.symbols[{index}].address")
        names: List[str] = []
        for key in ("raw_name", "name", "short_name"):
            name = item.get(key)
            if name and name not in names:
                names.append(name)
        matched = scanner.match_version_symbol(names) if scanner.version_symbol_names else None
        if matched is not None and (address, matched) not in seen:
            seen.add((address, matched))
            if len(wanted) < MAX_VERSION_SYMBOLS:
                wanted.append((address, matched, kind))
            else:
                counters["dropped_version_functions"] = counters.get("dropped_version_functions", 0) + 1
        yield address, tuple(names)


def _scan_symbols(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    analysis = args["analysis"]
    symbols = analysis.get("symbols", [])
    texts = analysis.get("version_texts", [])
    numbers = analysis.get("version_numbers", [])
    has_file = "path" in args
    if not (symbols or texts or numbers or has_file):
        raise InputError(
            "the supplied analysis is empty: give symbols (from bn_functions / list_exports), version_texts or "
            "version_numbers, or a path to scan"
        )
    core = _Core(ctx)
    run = _run_config(core, args, ctx)
    signatures, signature_info = _signature_set(core, args, run, ctx)
    scanner = core.scanner.Scanner(signatures, run.scan, address_space="virtual")
    file_info = None
    if has_file:
        binary = ctx.binary
        if binary.size:
            scanned = _feed_file(scanner, binary.data, run.max_scan_bytes, "file", ctx)
            ctx.warn("hits found in the file bytes are file offsets (address_space 'file'); symbol hits are addresses")
        else:
            scanned = 0
            ctx.warn(f"{binary.name} is empty; only the supplied Binary Ninja data was matched")
        file_info = _file_info(binary, scanned)
        if scanner.go_pointer_headers():
            ctx.warn(
                "Go build information in the pre-1.18 pointer format needs virtual addresses; read the toolchain "
                "version in Binary Ninja"
            )
    counters = {"skipped_imports": 0}
    wanted: List[Tuple[int, str, Optional[str]]] = []
    ctx.check()
    examined = scanner.add_symbols(_symbol_records(symbols, scanner, counters, wanted, ctx), space="virtual")
    ctx.check()
    text_items = [
        (parse_address(item["address"], f"analysis.version_texts[{index}].address"), item["symbol"], item["text"])
        for index, item in enumerate(texts)
    ]
    number_items = [
        (parse_address(item["address"], f"analysis.version_numbers[{index}].address"), item["symbol"],
         parse_address(item["value"], f"analysis.version_numbers[{index}].value"))
        for index, item in enumerate(numbers)
    ]
    unknown = sum(1 for _address, symbol, _value in text_items + number_items
                  if scanner.match_version_symbol(symbol) is None)
    if unknown:
        ctx.warn(f"{unknown} version text(s)/number(s) name no version function of the signatures and were ignored")
    recorded = scanner.add_version_texts(text_items, space="virtual")
    recorded += scanner.add_version_numbers(number_items, space="virtual")
    supplied = {address for address, _symbol, _value in text_items + number_items}
    version_functions = [
        {
            "address": hex_address(address),
            "symbol": name,
            "kind": kind,
            "returns": "number" if scanner.returns_number(name) else "text",
            "value_supplied": address in supplied,
        }
        for address, name, kind in wanted
    ]
    if counters.get("dropped_version_functions"):
        ctx.mark_truncated(
            f"only the first {MAX_VERSION_SYMBOLS} version functions are listed in data.version_functions; "
            f"{counters['dropped_version_functions']} more matched a version symbol"
        )
    pending = [item for item in version_functions if not item["value_supplied"]]
    if pending:
        ctx.warn(
            f"{len(pending)} version function(s) were found without their return value; supply version_texts or "
            "version_numbers for them (see data.version_functions) to read the library versions"
        )
    if symbols and not examined:
        ctx.warn("every supplied symbol was skipped as an import; static libraries are named by defined symbols")
    data = _results(scanner, "virtual", args, ctx)
    if not data["summary"]["matches"]:
        ctx.warn("no library was recognised in the supplied data; symbols missing from it (stripped binaries) "
                 "can hide libraries")
    # The core tracks at most this many Go modules / Rust crates named by symbols and drops the rest silently.
    for count, attr, what in (
        (data["summary"]["go_modules"], "MAX_GO_PACKAGES", "Go modules"),
        (data["summary"]["rust_crates"], "MAX_RUST_SYMBOL_CRATES", "Rust crates"),
    ):
        cap = getattr(core.scanner, attr, None)
        if isinstance(cap, int) and symbols and count >= cap:
            ctx.mark_truncated(
                f"the core tracks at most {cap} {what} named by symbols; more may be present in the supplied data"
            )
    data.update(
        file=file_info,
        symbols={
            "supplied": len(symbols),
            "examined": examined,
            "skipped_imports": counters["skipped_imports"],
            "version_texts_supplied": len(texts),
            "version_numbers_supplied": len(numbers),
            "versions_recorded": recorded,
            "unknown_version_symbols": unknown,
        },
        version_functions=version_functions,
        signature_set=signature_info,
        settings=_settings(run),
    )
    return ToolResult(data)


# ---------------------------------------------------------------------------
# lib-fingerprint.list_signatures (none)
# ---------------------------------------------------------------------------

def _list_signatures(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    signatures_module = ctx.import_core(PLUGIN_ID, PACKAGE, "signatures")
    sigfile = ctx.import_core(PLUGIN_ID, PACKAGE, "sigfile")
    builtin = signatures_module.SIGNATURES
    category = args.get("category")
    query = args.get("query", "").casefold()
    items = []
    for sig in builtin:
        if category is not None and sig.category != category:
            continue
        if query and query not in sig.name.casefold():
            continue
        items.append(
            {
                "name": sig.name,
                "category": sig.category,
                "extractor": sig.extractor or None,
                "purl": sig.purl or None,
                "cpe": sig.cpe or None,
                "evidence": {
                    "version_patterns": len(sig.version_patterns),
                    "error_strings": len(sig.error_strings),
                    "constants": len(sig.constants),
                    "symbols": len(sig.symbols),
                    "symbol_prefixes": len(sig.symbol_prefixes),
                    "path_names": len(sig.path_names),
                },
                "version_symbols": sorted(
                    set(sig.version_symbols) | set(sig.packed_version_symbols) | set(sig.numeric_version_symbols)
                ),
                "supersedes": list(sig.supersedes),
                "ported_by": list(sig.ported_by),
            }
        )
    if not items:
        ctx.warn("no built-in signature matches the filters")
    return {
        "signatures": ctx.page(items, args["offset"], args["limit"]),
        "builtin_total": len(builtin),
        "categories": sorted({sig.category for sig in builtin}),
        "digest": sigfile.signature_digest(builtin),
    }


# ---------------------------------------------------------------------------
# tool specifications
# ---------------------------------------------------------------------------

_SCAN_OPTIONS = [
    "min_confidence", "min_string_hits", "constants_alone", "wide_strings", "source_paths", "go_buildinfo",
    "rust_crates",
]
_SYMBOL_OPTIONS = _SCAN_OPTIONS + ["min_symbol_hits"]

TOOLS = [
    define_tool(
        name="lib-fingerprint.scan",
        title="Detect statically linked libraries in a file",
        description=(
            "Scan the bytes of any file (PE, ELF, Mach-O, firmware) for statically linked libraries and their "
            "versions: version banners, characteristic strings and constants of 120+ libraries (zlib, OpenSSL, "
            "SQLite, libpng, Zstandard, ...), build source paths, Go build information (toolchain and modules) "
            "and Rust crate paths. Returns each match with name, best version, all versions seen, a 0-1 "
            "confidence, category, package URL / CPE for SBOMs, evidence lines and hits at file offsets, plus "
            "scan notes (hidden low-confidence candidates)."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            dict({"path": dict(PATH_SCHEMA), "max_scan_mib": dict(MAX_SCAN_MIB_SCHEMA)},
                 **_option_properties(_SCAN_OPTIONS)),
            ["path"],
        ),
        impl=_scan,
        data_schema=SCAN_DATA_SCHEMA,
    ),
    define_tool(
        name="lib-fingerprint.scan_symbols",
        title="Detect libraries from Binary Ninja symbols",
        description=(
            "Match the symbol names Binary Ninja knows (functions, exports, data) and the values version "
            "functions return against the library signatures: names such as sqlite3_open or ZSTD_compress "
            "identify a library, and the text sqlite3_libversion returns (or the number ZSTD_versionNumber "
            "returns) gives its version. Go packages and Rust crates are derived from function names. Returns "
            "the matches as lib-fingerprint.scan does, plus the version functions found, each saying whether "
            "its return value was supplied; call again with version_texts / version_numbers for the pending "
            "ones. An optional path also scans the file bytes in the same call."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=[
            "bn_functions", "search_functions_by_name", "list_exports", "list_data_items", "decompile_function",
            "bn_refs_from", "get_il", "fetch_disassembly",
        ],
        input_schema=object_schema(
            dict(
                {
                    "analysis": SYMBOLS_ANALYSIS_SCHEMA,
                    "path": dict(
                        PATH_SCHEMA,
                        description="Optional: the same binary on the machine that runs the server, to also scan "
                        "its bytes (file offsets). Absolute path inside BN_ORCH_ALLOWED_ROOTS.",
                    ),
                    "max_scan_mib": dict(MAX_SCAN_MIB_SCHEMA),
                },
                **_option_properties(_SYMBOL_OPTIONS),
            ),
            ["analysis"],
        ),
        impl=_scan_symbols,
        data_schema=SYMBOLS_DATA_SCHEMA,
    ),
    define_tool(
        name="lib-fingerprint.list_signatures",
        title="List the built-in library signatures",
        description=(
            "List the libraries lib-fingerprint can recognise: for each built-in signature its name (the form "
            "disabled_signatures accepts), category, package URL and CPE templates, how many version patterns, "
            "strings, constants, symbols and path names identify it, and the version functions whose return "
            "value gives its version. Optionally filter by category or by a name substring."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "category": {"enum": list(CATEGORIES), "description": "Only signatures of this category."},
                "query": {"type": "string", "maxLength": 80,
                          "description": "Only signatures whose name contains this text (case-insensitive)."},
                "offset": _offset("Index of the first signature to return (paging)."),
                "limit": limit_schema(100, 500, "Most signatures to return (default 100, at most 500)."),
            },
            [],
        ),
        impl=_list_signatures,
        data_schema=LIST_DATA_SCHEMA,
    ),
]
