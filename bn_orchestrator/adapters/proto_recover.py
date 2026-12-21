"""Adapter for the proto-recover plugin (Protobuf Descriptor Recovery): four raw_bytes tools.

The plugin recovers embedded ``FileDescriptorProto`` blobs from ELF, PE and
Mach-O binaries (or raw bytes), rebuilds compilable ``.proto`` files and a
``FileDescriptorSet``, and relates each descriptor to the C++ ``DescriptorTable``
and Go ``goTypes`` tables generated beside it.  The Binary Ninja glue only
copies the view's segments into a ``MemoryImage`` and calls
``core.recover.analyze_image``; the core's own file entry point
``core.recover.analyze_file`` does the same from the file bytes (it maps the
ELF/PE/Mach-O container itself).  So every tool here is ``raw_bytes``: it reads
the file through the secure loader and calls the pure core.

What the plugin can only do inside Binary Ninja (labelling and typing the
descriptor blobs, the DescriptorTable, the default instances and the Go goTypes
array in the open view, writing comments, and the stored-summary metadata) is
view mutation and is not exposed; only the read-only recovery core is.
"""

from __future__ import annotations

import base64
import hashlib
import struct
from typing import Any, Dict, List, Optional

from ..errors import AnalysisError, InputError, LimitExceededError, UnsupportedBinaryError
from .base import (
    MAX_ADDRESS,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    address_schema,
    current_context,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "proto-recover"
PACKAGE = "proto_recover"

#: Largest integer a JSON number holds exactly (the envelope refuses larger ones).
MAX_JSON_INT = (1 << 53) - 1
#: proto_recover.core.descriptor.MAX_BLOB: the core decodes no larger descriptor.
MAX_BLOB = 64 << 20
#: proto_recover.core.recover.RecoverOptions.max_blobs default.
DEFAULT_MAX_BLOBS = 20000
#: Upper bound accepted for the max_blobs argument (well above any real binary; output is paged anyway).
MAX_BLOBS_LIMIT = 1_000_000
#: Default instances listed per C++ table (a crafted table can list up to a million; counts stay complete).
MAX_INSTANCES = 512
#: goTypes elements listed per Go table (a layout can hold thousands; counts stay complete).
MAX_GO_ENTRIES = 512
#: Copies listed per recovered file (counts stay complete).
MAX_COPIES = 256
#: Missing or aliased import paths listed per file (a crafted file can list millions; counts stay complete).
MAX_IMPORTS = 1024
#: C++ DescriptorTable objects listed per file (normally one).
MAX_TABLES = 256
#: Runtime hints the core can report (proto_recover.core.hints.RUNTIMES has 7).
MAX_HINTS = 16

#: proto_recover.core.recover.FLAVORS: which code generator emitted a descriptor.
FLAVORS = ("cpp", "go", "go-legacy", "python", "unknown")
#: proto_recover.core.locate.METHODS: how a copy of a descriptor was found.
METHODS = ("section", "symbol", "marshal", "filename", "gzip", "zlib", "manual")
#: proto_recover.core.descriptor.SYNTAXES.
SYNTAXES = ("proto2", "proto3", "editions")
#: proto_recover.core.golang element kinds (ENUM, MESSAGE, MAP_ENTRY, DEPENDENCY_ENUM, DEPENDENCY_MESSAGE).
GO_ENTRY_KINDS = ("enum", "message", "map entry", "dependency enum", "dependency message")
#: Exceptions the hardened core should never raise but a crafted file might provoke; mapped to analysis_failed.
_CORE_DEFECTS = (ArithmeticError, LookupError, ValueError, RecursionError, struct.error)

# ---------------------------------------------------------------------------
# schema fragments
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
NULLABLE_STR = {"type": ["string", "null"]}
NULLABLE_INT = {"type": ["integer", "null"], "minimum": 0}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
}

FILE_INFO = {
    "type": "object",
    "required": ["name", "size", "format"],
    "properties": {
        "name": {"type": "string", "description": "Base name of the analysed file."},
        "size": {"type": "integer", "minimum": 0, "description": "Size of the file in bytes."},
        "format": {"enum": ["pe", "mz", "elf", "macho", "macho_fat", "raw", "empty"],
                   "description": "Container format the loader detected (pe, elf, macho, "
                   "macho_fat, mz, raw or empty); for raw the addresses below are file offsets."},
    },
}

COUNTS = {
    "type": "object",
    "required": ["messages", "enums", "services", "methods", "extensions", "fields"],
    "properties": {
        "messages": {"type": "integer", "minimum": 0, "description": "Messages defined (map entries excluded)."},
        "enums": {"type": "integer", "minimum": 0, "description": "Enums defined, nested ones included."},
        "services": {"type": "integer", "minimum": 0, "description": "Services defined."},
        "methods": {"type": "integer", "minimum": 0, "description": "RPC methods across all services."},
        "extensions": {"type": "integer", "minimum": 0, "description": "Extension fields, top-level and nested."},
        "fields": {"type": "integer", "minimum": 0, "description": "Fields across all messages."},
    },
}

COPY = {
    "type": "object",
    "required": ["address", "size", "method", "compressed", "region", "symbol", "stream_size", "inner_offset"],
    "properties": {
        "address": dict(HEX, description="Where the blob starts, or where its compressed stream starts, as a "
                        "mapped virtual address (a file offset when the container is raw)."),
        "size": {"type": "integer", "minimum": 0, "description": "Size of the serialized descriptor in bytes."},
        "method": {"enum": list(METHODS),
                   "description": "How this copy was found: section (protodesc_cold section), symbol (a generated "
                   "symbol), marshal (a Python marshal length prefix), filename (a .proto name scan), gzip or zlib "
                   "(a compressed stream), or manual (decoded at a chosen address)."},
        "compressed": {"type": "boolean", "description": "True when the blob was found inside a gzip or zlib stream."},
        "region": dict(NULLABLE_STR, description="Name of the section or segment the copy was found in; null when "
                       "unknown."),
        "symbol": dict(NULLABLE_STR, description="Generated symbol name the copy was found through; null when none."),
        "stream_size": dict(NULLABLE_INT, description="Compressed size of the stream in bytes; null when the copy is "
                            "not compressed."),
        "inner_offset": dict(NULLABLE_INT, description="Offset of the blob inside the decompressed stream; null when "
                             "the copy is not compressed."),
    },
}

INSTANCE = {
    "type": "object",
    "required": ["address", "message", "class", "vtable", "rtti"],
    "properties": {
        "address": dict(HEX, description="Address of the default instance object."),
        "message": {"type": "string", "description": "Proto full name of the message this instance is for."},
        "class": {"type": "string", "description": "C++ class name of the message."},
        "vtable": dict(NULLABLE_HEX, description="Address of the object's vtable; null when it has none."),
        "rtti": {"type": "boolean", "description": "True when C++ RTTI confirmed the class of this instance."},
    },
}

CPP_TABLE = {
    "type": "object",
    "required": ["symbol", "address", "num_messages", "num_deps", "default_instances_total", "default_instances"],
    "properties": {
        "symbol": {"type": "string", "description": "Generated DescriptorTable symbol name (descriptor_table_<id>)."},
        "address": dict(HEX, description="Address of the DescriptorTable object."),
        "num_messages": {"type": "integer", "minimum": 0, "description": "Message count the table declares."},
        "num_deps": {"type": "integer", "minimum": 0, "description": "Dependency count the table declares."},
        "default_instances_total": {"type": "integer", "minimum": 0,
                                     "description": "Default instances named for this table (complete count)."},
        "default_instances": {"type": "array", "maxItems": MAX_INSTANCES, "items": INSTANCE,
                              "description": f"Default instances named (cut at {MAX_INSTANCES}; "
                              "default_instances_total is the complete count)."},
    },
}

GO_TYPE_ENTRY = {
    "type": "object",
    "required": ["kind", "name", "type", "data"],
    "properties": {
        "kind": {"enum": list(GO_ENTRY_KINDS),
                 "description": "What the goTypes element is: enum, message, 'map entry' (a nil slot), "
                 "'dependency enum' or 'dependency message' (a type of another file used here)."},
        "name": {"type": "string", "description": "Proto full name of the enum or message."},
        "type": dict(HEX, description="Address of the Go type descriptor the element points at (0x0 for a nil "
                     "map-entry slot)."),
        "data": dict(HEX, description="Address of the element's data value, an enum zero value (0x0 for a message "
                     "pointer or a nil slot)."),
    },
}

GO_TYPES = {
    "type": ["object", "null"],
    "required": ["symbol", "header", "array", "kinds_checked", "entries_total", "entries"],
    "properties": {
        "symbol": {"type": "string", "description": "Generated goTypes variable name (file_<stem>_goTypes)."},
        "header": dict(HEX, description="Address of the goTypes slice header."),
        "array": dict(HEX, description="Address of the backing array."),
        "kinds_checked": {"type": "boolean", "description": "True when the Go reflect kinds of the type descriptors "
                          "the array points at matched what the layout expects (a stronger match)."},
        "entries_total": {"type": "integer", "minimum": 0, "description": "goTypes elements (complete count)."},
        "entries": {"type": "array", "maxItems": MAX_GO_ENTRIES, "items": GO_TYPE_ENTRY,
                    "description": f"goTypes elements in order (cut at {MAX_GO_ENTRIES}; entries_total is complete)."},
    },
}

FILE_SUMMARY_PROPERTIES = {
    "name": {"type": "string", "description": "The .proto file name recorded in the descriptor."},
    "package": {"type": "string", "description": "Proto package of the file (empty string when none)."},
    "syntax": {"enum": list(SYNTAXES), "description": "Proto syntax (an absent or unknown syntax reads as proto2)."},
    "edition": dict(NULLABLE_STR, description="Edition label (e.g. 2023, 2024, 2026) when syntax is editions; null "
                    "otherwise."),
    "flavor": {"enum": list(FLAVORS),
               "description": "Which code generator emitted the descriptor, inferred from how and where it was "
               "found: cpp (protoc C++), go (protoc-gen-go), go-legacy (golang/protobuf v1), python (Python runtime) "
               "or unknown."},
    "label": {"type": "string", "description": "The name generated code gives this descriptor's data (the C++ "
              "protodef symbol, the Go rawDesc variable, the Python serialized_pb name, or a neutral name)."},
    "well_known": {"type": "boolean", "description": "True for a google/protobuf/... file that ships with protoc."},
    "protoc_provided": {"type": "boolean", "description": "True when protoc provides this file itself (a well-known "
                        "file, or a copy of one under a shorter name); export_proto skips it unless "
                        "include_well_known is set."},
    "conflict": {"type": "boolean", "description": "True when more than one distinct descriptor was recovered under "
                 "this file name."},
    "sha256": {"type": "string", "description": "SHA-256 (hex) of the serialized descriptor bytes of the best copy."},
    "address": dict(HEX, description="Address of the best copy (see copies for every copy)."),
    "method": {"enum": list(METHODS), "description": "How the best copy was found (see copies[].method)."},
    "counts": COUNTS,
    "copies_total": {"type": "integer", "minimum": 0, "description": "Copies of this descriptor found (complete "
                     "count)."},
    "copies": {"type": "array", "maxItems": MAX_COPIES, "items": COPY,
               "description": f"Each place the descriptor was found (cut at {MAX_COPIES}; copies_total is complete)."},
    "missing_imports_total": {"type": "integer", "minimum": 0, "description": "Imports of this file not recovered "
                              "(complete count)."},
    "missing_imports": {"type": "array", "maxItems": MAX_IMPORTS, "items": {"type": "string"},
                        "description": f"Import paths this file depends on that were not found among the recovered "
                        f"files (cut at {MAX_IMPORTS}; missing_imports_total is complete)."},
    "aliased_imports_total": {"type": "integer", "minimum": 0, "description": "Imports recovered under a different "
                              "registered name (complete count)."},
    "aliased_imports": {"type": "array", "maxItems": MAX_IMPORTS,
                        "items": {"type": "array", "items": {"type": "string"}},
                        "description": f"[import path, registered name] pairs for imports found under another name "
                        f"(cut at {MAX_IMPORTS}; aliased_imports_total is complete)."},
    "cpp_tables": {"type": "array", "maxItems": MAX_TABLES, "items": CPP_TABLE,
                   "description": "C++ DescriptorTable objects generated next to this descriptor (empty unless the "
                   "flavor is cpp and tables were requested)."},
    "go_types": dict(GO_TYPES, description="The Go goTypes table generated for this descriptor, or null when none "
                     "(only for the go flavor with tables requested)."),
}
FILE_SUMMARY_REQUIRED = sorted(FILE_SUMMARY_PROPERTIES)
FILE_SUMMARY = {"type": "object", "required": FILE_SUMMARY_REQUIRED, "properties": FILE_SUMMARY_PROPERTIES}

HINT = {
    "type": "object",
    "required": ["runtime", "evidence", "explanation"],
    "properties": {
        "runtime": {"enum": ["protobuf-lite", "nanopb", "protobuf-c", "prost", "swift-protobuf", "objc-protobuf",
                             "pyinstaller"],
                    "description": "A protobuf runtime detected that embeds no descriptors "
                    "(e.g. protobuf-lite, nanopb, protobuf-c, prost)."},
        "evidence": {"type": "array", "items": {"type": "string"}, "description": "The marker strings found."},
        "explanation": {"type": "string", "description": "Why this runtime embeds no serialized descriptors."},
    },
}

RECOVER_DATA = {
    "type": "object",
    "required": ["file", "is_go_binary", "total_files", "files", "hints", "stats"],
    "properties": {
        "file": FILE_INFO,
        "is_go_binary": {"type": "boolean", "description": "True when the image looks like a Go program (a "
                         "gopclntab or Go build info was found)."},
        "total_files": {"type": "integer", "minimum": 0, "description": "Distinct descriptors recovered, before "
                        "paging."},
        "files": dict(PAGE, properties={"items": {"type": "array", "items": FILE_SUMMARY}},
                      description="Recovered descriptors, one per distinct file name, as a page."),
        "hints": {"type": "array", "maxItems": MAX_HINTS, "items": HINT,
                  "description": "Protobuf runtimes detected that embed no descriptors (reported when nothing, or "
                  "only compressed data, was found)."},
        "stats": {"type": "object", "additionalProperties": {"type": "integer"},
                  "description": "Search statistics (counts such as name_hits, streams_tried, blobs, files); the "
                  "exact set of keys may vary."},
    },
}

EXPORT_FILE = {
    "type": "object",
    "required": ["path", "name", "text", "warnings"],
    "properties": {
        "path": {"type": "string", "description": "Relative output path for the file (sanitized; may be placed "
                 "under _conflicts/ or _renamed/ to stay unique and safe)."},
        "name": {"type": "string", "description": "Original descriptor file name."},
        "text": {"type": "string", "description": "The .proto source that protoc compiles back to this descriptor."},
        "warnings": {"type": "array", "items": {"type": "string"},
                     "description": "Caveats about this file (e.g. a custom option whose extension was not "
                     "recovered)."},
    },
}

EXPORT_DATA = {
    "type": "object",
    "required": ["file", "count", "files"],
    "properties": {
        "file": FILE_INFO,
        "count": {"type": "integer", "minimum": 0, "description": "Total .proto files in the export plan before "
                  "paging (protoc's own files are excluded unless include_well_known is set)."},
        "files": dict(PAGE, properties={"items": {"type": "array", "items": EXPORT_FILE}},
                      description="The .proto files to write, as a page; each text may be large."),
    },
}

DESCRIPTOR_SET_DATA = {
    "type": "object",
    "required": ["file", "file_count", "size", "sha256", "data_base64"],
    "properties": {
        "file": FILE_INFO,
        "file_count": {"type": "integer", "minimum": 0, "description": "FileDescriptorProto entries in the set."},
        "size": {"type": "integer", "minimum": 0, "description": "Size of the serialized FileDescriptorSet in bytes."},
        "sha256": {"type": "string", "description": "SHA-256 (hex) of the serialized FileDescriptorSet."},
        "data_base64": {"type": "string", "description": "The serialized FileDescriptorSet, base64-encoded. Decode "
                        "it and pass the bytes to protoc --descriptor_set_in or protoc --decode."},
    },
}

DECODE_FILE = {
    "type": "object",
    "required": FILE_SUMMARY_REQUIRED + ["descriptor"],
    "properties": dict(
        FILE_SUMMARY_PROPERTIES,
        descriptor={"type": "object", "description": "The decoded FileDescriptorProto as a JSON object (field names "
                    "from descriptor.proto, enums by name, bytes base64-encoded, unknown fields under _unknown). "
                    "Integer values beyond the range JSON holds exactly (+-(2**53-1)), such as a 64-bit field "
                    "default or option, are returned as decimal strings."},
    ),
}

DECODE_DATA = {
    "type": "object",
    "required": ["file", "address", "descriptor_file"],
    "properties": {
        "file": FILE_INFO,
        "address": dict(HEX, description="The mapped address that was decoded (echoed back)."),
        "descriptor_file": DECODE_FILE,
    },
}

# ---------------------------------------------------------------------------
# input schema fragments
# ---------------------------------------------------------------------------

MAX_BLOBS_SCHEMA = {
    "type": "integer",
    "minimum": 1,
    "maximum": MAX_BLOBS_LIMIT,
    "default": DEFAULT_MAX_BLOBS,
    "description": f"Stop after finding this many descriptors (default {DEFAULT_MAX_BLOBS}, the plugin's default).",
}
SEARCH_ARGS = {
    "compressed": {"type": "boolean", "default": True,
                   "description": "Search gzip and zlib streams for descriptors (default true)."},
    "symbols": {"type": "boolean", "default": True,
                "description": "Use the binary's symbols as location and relation hints (default true)."},
    "sections": {"type": "boolean", "default": True,
                 "description": "Read protodesc_cold sections (default true)."},
    "filenames": {"type": "boolean", "default": True,
                  "description": "Find descriptors by scanning for .proto file name strings (default true)."},
    "max_blobs": dict(MAX_BLOBS_SCHEMA),
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


class _Core:
    """The core modules a call uses, imported lazily through the contract (never at module import time)."""

    def __init__(self, ctx: CallContext) -> None:
        self.recover = ctx.import_core(PLUGIN_ID, PACKAGE, "recover")
        self.report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
        self.descriptor = ctx.import_core(PLUGIN_ID, PACKAGE, "descriptor")
        self.binfmt = ctx.import_core(PLUGIN_ID, PACKAGE, "binfmt")
        self.locate = ctx.import_core(PLUGIN_ID, PACKAGE, "locate")
        self.errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")


def _hex(value: int) -> str:
    """The output form of an address the core computed from the file.

    A corrupt or hostile header (an image base near 2**64) can push an
    address past 64 bits; it is wrapped modulo 2**64, as the machine's
    pointer arithmetic would, and the call says so once.
    """
    if isinstance(value, int) and not isinstance(value, bool) and not 0 <= value <= MAX_ADDRESS:
        ctx = current_context()
        if ctx is not None:
            ctx.warn("some addresses computed from the file lie outside 0 .. 2**64-1 (corrupt or hostile data); they "
                     "are shown modulo 2**64")
        value &= MAX_ADDRESS
    return hex_address(value)


def _hex_or_null(value: Optional[int]) -> Optional[str]:
    return _hex(value) if value is not None else None


def _core_failure(name: str, exc: BaseException) -> str:
    return (f"the protobuf descriptors of {name} could not be decoded: the proto-recover core failed on it "
            f"({type(exc).__name__}: {str(exc)[:200]}); its container or embedded data is probably corrupt")


def _file_info(ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    return {"name": binary.name, "size": binary.size, "format": binary.format}


def _options(args: Dict[str, Any], core: _Core, *, tables: bool) -> Any:
    return core.recover.RecoverOptions(
        sections=args["sections"], symbols=args["symbols"], filenames=args["filenames"],
        compressed=args["compressed"], tables=tables, max_blobs=args["max_blobs"],
    )


def _analyze(ctx: CallContext, core: _Core, options: Any) -> Any:
    binary = ctx.binary
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there is nothing to search for protobuf descriptors")
    try:
        recovery = core.recover.analyze_file(binary.data, options=options, should_cancel=ctx.should_stop)
    except core.errors.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except core.errors.ParseError as exc:  # documented not to escape analyze_file; translated if it ever does
        raise AnalysisError(f"the protobuf descriptors of {binary.name} could not be decoded: {exc}") from None
    except _CORE_DEFECTS as exc:
        raise AnalysisError(_core_failure(binary.name, exc)) from None
    for warning in recovery.warnings:
        ctx.warn(str(warning))
    return recovery


def _copy(found: Any) -> Dict[str, Any]:
    return {
        "address": _hex(found.address),
        "size": found.size,
        "method": found.method,
        "compressed": bool(found.compressed),
        "region": found.region or None,
        "symbol": found.symbol or None,
        "stream_size": found.stream_size if found.compressed else None,
        "inner_offset": found.inner_offset if found.compressed else None,
    }


def _instance(label: Any) -> Dict[str, Any]:
    return {
        "address": _hex(label.address),
        "message": label.message,
        "class": label.cpp_class,
        "vtable": _hex_or_null(label.vtable),
        "rtti": bool(label.rtti),
    }


def _cpp_table(table: Any, ctx: CallContext) -> Dict[str, Any]:
    instances = table.instances
    if len(instances) > MAX_INSTANCES:
        ctx.mark_truncated(f"default instance lists are cut to their first {MAX_INSTANCES} entries "
                           "(default_instances_total is complete)")
    return {
        "symbol": table.symbol,
        "address": _hex(table.table.address),
        "num_messages": table.table.num_messages,
        "num_deps": table.table.num_deps,
        "default_instances_total": len(instances),
        "default_instances": [_instance(label) for label in instances[:MAX_INSTANCES]],
    }


def _go_types(item: Any, ctx: CallContext) -> Dict[str, Any]:
    match = item.go_types
    entries = match.entries
    if len(entries) > MAX_GO_ENTRIES:
        ctx.mark_truncated(f"goTypes entry lists are cut to their first {MAX_GO_ENTRIES} entries "
                           "(entries_total is complete)")
    return {
        "symbol": item.go_types_label,
        "header": _hex(match.header),
        "array": _hex(match.array),
        "kinds_checked": bool(match.kinds_checked),
        "entries_total": len(entries),
        "entries": [{"kind": entry.kind, "name": entry.name, "type": _hex(rtype), "data": _hex(data)}
                    for entry, rtype, data in entries[:MAX_GO_ENTRIES]],
    }


def _file_summary(item: Any, core: _Core, ctx: CallContext) -> Dict[str, Any]:
    copies = item.copies
    missing = item.missing
    aliases = item.aliases
    tables = item.cpp_tables
    if len(copies) > MAX_COPIES or len(missing) > MAX_IMPORTS or len(aliases) > MAX_IMPORTS or len(tables) > MAX_TABLES:
        ctx.mark_truncated("some per-file lists (copies, imports, tables) are cut to their caps; the *_total counts "
                           "are complete")
    return {
        "name": item.name,
        "package": item.package,
        "syntax": item.syntax,
        "edition": core.descriptor.edition_label(item.file),
        "flavor": item.flavor,
        "label": item.label,
        "well_known": bool(core.descriptor.well_known(item.name)),
        "protoc_provided": bool(item.protoc_provided),
        "conflict": bool(item.conflict),
        "sha256": item.found.digest,
        "address": _hex(item.found.address),
        "method": item.found.method,
        "counts": dict(item.counts),
        "copies_total": len(copies),
        "copies": [_copy(found) for found in copies[:MAX_COPIES]],
        "missing_imports_total": len(missing),
        "missing_imports": [str(name) for name in missing[:MAX_IMPORTS]],
        "aliased_imports_total": len(aliases),
        "aliased_imports": [[str(path), str(alias)] for path, alias in aliases[:MAX_IMPORTS]],
        "cpp_tables": [_cpp_table(table, ctx) for table in tables[:MAX_TABLES]],
        "go_types": _go_types(item, ctx) if item.go_types is not None else None,
    }


def _sanitize(value: Any, big: List[int]) -> Any:
    """``value`` with every integer beyond +-(2**53-1) turned into a decimal string (the envelope refuses them)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if -MAX_JSON_INT <= value <= MAX_JSON_INT:
            return value
        big.append(1)
        return str(value)
    if isinstance(value, list):
        return [_sanitize(item, big) for item in value]
    if isinstance(value, dict):
        return {key: _sanitize(item, big) for key, item in value.items()}
    return value


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------


def _recover(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    recovery = _analyze(ctx, core, _options(args, core, tables=args["tables"]))
    page = ctx.page(recovery.files, args["offset"], args["limit"])
    page["items"] = [_file_summary(item, core, ctx) for item in page["items"]]
    return {
        "file": _file_info(ctx),
        "is_go_binary": bool(recovery.go_binary),
        "total_files": len(recovery.files),
        "files": page,
        "hints": [{"runtime": hint.runtime, "evidence": list(hint.evidence), "explanation": hint.explanation}
                  for hint in recovery.hints[:MAX_HINTS]],
        "stats": {str(key): int(value) for key, value in recovery.stats.items()},
    }


def _export_proto(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    recovery = _analyze(ctx, core, _options(args, core, tables=False))
    try:
        plan = core.recover.export_plan(recovery, short_names=args["short_names"],
                                        include_well_known=args["include_well_known"], source=ctx.binary.name,
                                        should_cancel=ctx.should_stop)
    except core.errors.AnalysisCancelled:
        ctx.check()
        raise
    except _CORE_DEFECTS as exc:
        raise AnalysisError(_core_failure(ctx.binary.name, exc)) from None
    page = ctx.page(plan, args["offset"], args["limit"])
    page["items"] = [{"path": item.path, "name": item.name, "text": item.text, "warnings": list(item.warnings)}
                     for item in page["items"]]
    return {"file": _file_info(ctx), "count": len(plan), "files": page}


def _descriptor_set(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    recovery = _analyze(ctx, core, _options(args, core, tables=False))
    include_well_known = args["include_well_known"]
    try:
        data = core.recover.descriptor_set(recovery, include_well_known=include_well_known)
    except _CORE_DEFECTS as exc:
        raise AnalysisError(_core_failure(ctx.binary.name, exc)) from None
    file_count = sum(1 for item in recovery.files
                     if include_well_known or not core.descriptor.well_known(item.name))
    encoded_chars = ((len(data) + 2) // 3) * 4
    limit = ctx.config.limits().max_string_chars
    if encoded_chars > limit:
        raise LimitExceededError(
            f"the FileDescriptorSet of {ctx.binary.name} is {len(data)} bytes, and its base64 ({encoded_chars} "
            f"characters) is larger than this server returns in one string ({limit}); read the files with "
            "proto-recover.export_proto instead, or set include_well_known to false",
            details={"size": len(data), "encoded_chars": encoded_chars, "max_string_chars": limit})
    return {
        "file": _file_info(ctx),
        "file_count": file_count,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "data_base64": base64.b64encode(data).decode("ascii"),
    }


def _decode_descriptor(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    binary = ctx.binary
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there is nothing to decode")
    address = parse_address(args["address"], "address")
    length = args.get("length")
    try:
        loaded = core.binfmt.load_binary(binary.data)
    except core.errors.ParseError as exc:
        raise AnalysisError(f"the container of {binary.name} could not be mapped: {exc}") from None
    except _CORE_DEFECTS as exc:
        raise AnalysisError(_core_failure(binary.name, exc)) from None
    try:
        found = core.locate.decode_at(loaded.image, address, length=length)
    except core.errors.ParseError as exc:
        raise InputError(f"no protobuf descriptor could be decoded at {_hex(address)} in {binary.name}: {exc}",
                         details={"address": _hex(address)}) from None
    except _CORE_DEFECTS as exc:
        raise AnalysisError(_core_failure(binary.name, exc)) from None
    try:
        recovery = core.recover.recover_one(loaded.image, found, loaded.sections, should_cancel=ctx.should_stop)
    except core.errors.AnalysisCancelled:
        ctx.check()
        raise
    except _CORE_DEFECTS as exc:
        raise AnalysisError(_core_failure(binary.name, exc)) from None
    for warning in recovery.warnings:
        ctx.warn(str(warning))
    item = recovery.files[0]
    summary = _file_summary(item, core, ctx)
    big: List[int] = []
    summary["descriptor"] = _sanitize(item.file.to_dict(), big)
    if big:
        ctx.warn(f"{len(big)} integer value(s) in the descriptor are beyond the range JSON holds exactly; they are "
                 "returned as decimal strings")
    return {"file": _file_info(ctx), "address": _hex(address), "descriptor_file": summary}


TOOLS = [
    define_tool(
        name="proto-recover.recover",
        title="Recover embedded protobuf descriptors",
        description=(
            "Find and decode every embedded protobuf descriptor (serialized FileDescriptorProto) in an ELF, PE or "
            "Mach-O binary (or raw bytes) and summarize what was recovered. Returns one entry per distinct .proto "
            "file name (paged): its package, syntax, flavor (which code generator emitted it), the places it was "
            "found, element counts, unresolved and aliased imports, and the C++ DescriptorTable / Go goTypes tables "
            "generated beside it. Also reports protobuf runtimes that embed no descriptors (hints) and search "
            "statistics. The decoded descriptor trees themselves are not included here: use proto-recover.export_proto "
            "for the .proto source, proto-recover.descriptor_set for a FileDescriptorSet, or "
            "proto-recover.decode_descriptor for one descriptor's full tree."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            dict(
                SEARCH_ARGS,
                path=dict(PATH_SCHEMA),
                tables={"type": "boolean", "default": True,
                        "description": "Find the C++ DescriptorTable with its default instances and the Go goTypes "
                        "table generated next to each descriptor (default true); false is faster."},
                offset=offset_schema("Index of the first recovered file to return."),
                limit=limit_schema(50, 1000, "Most recovered files to return (default 50)."),
            ),
            ["path"],
        ),
        impl=_recover,
        data_schema=RECOVER_DATA,
    ),
    define_tool(
        name="proto-recover.export_proto",
        title="Export recovered descriptors as .proto source",
        description=(
            "Recover the embedded protobuf descriptors of a binary and rewrite them as compilable .proto source "
            "files, the text the plugin writes to a directory. Each file carries a relative output path (sanitized "
            "and made unique), the original descriptor name, the .proto text that protoc compiles back to the same "
            "descriptor, and any per-file caveats. protoc's own google/protobuf/*.proto files are skipped unless "
            "include_well_known is set. The list is paged; each text may be large."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            dict(
                SEARCH_ARGS,
                path=dict(PATH_SCHEMA),
                short_names={"type": "boolean", "default": True,
                             "description": "Use a short output file name instead of the full descriptor path "
                             "(default true)."},
                include_well_known={"type": "boolean", "default": False,
                                    "description": "Also write protoc's own google/protobuf/*.proto files (default "
                                    "false; imports resolve to protoc's copies)."},
                offset=offset_schema("Index of the first .proto file to return."),
                limit=limit_schema(20, 500, "Most .proto files to return (default 20); each text may be large."),
            ),
            ["path"],
        ),
        impl=_export_proto,
        data_schema=EXPORT_DATA,
    ),
    define_tool(
        name="proto-recover.descriptor_set",
        title="Export a protobuf FileDescriptorSet",
        description=(
            "Recover the embedded protobuf descriptors of a binary and emit them as one serialized FileDescriptorSet, "
            "base64-encoded. Decode data_base64 to the raw bytes and pass them to protoc --descriptor_set_in or "
            "protoc --decode. Dependencies come before the files that import them. protoc's own google/protobuf/* "
            "files are included by default so imports resolve. Fails with limit_exceeded when the set is too large to "
            "return in one response: use proto-recover.export_proto then."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            dict(
                SEARCH_ARGS,
                path=dict(PATH_SCHEMA),
                include_well_known={"type": "boolean", "default": True,
                                    "description": "Include protoc's own google/protobuf/* files in the set (default "
                                    "true; protoc --decode needs them to resolve imports)."},
            ),
            ["path"],
        ),
        impl=_descriptor_set,
        data_schema=DESCRIPTOR_SET_DATA,
    ),
    define_tool(
        name="proto-recover.decode_descriptor",
        title="Decode one protobuf descriptor at an address",
        description=(
            "Decode the single protobuf descriptor blob at a given mapped address (the plugin's Decode Descriptor "
            "Here). The address is a mapped virtual address as reported in a recover copies[].address (a file offset "
            "when the container is raw). Returns the file summary of that one descriptor plus its full decoded "
            "FileDescriptorProto tree. Fails with invalid_input when no descriptor decodes at the address."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "address": address_schema("Mapped virtual address of the descriptor blob (a recover "
                                          "copies[].address; a file offset when the container is raw)."),
                "length": {"type": "integer", "minimum": 1, "maximum": MAX_BLOB,
                           "description": "Exact length of the blob in bytes when known; by default the end is found "
                           f"by decoding. {MAX_BLOB} is the core's blob-size cap."},
            },
            ["path", "address"],
        ),
        impl=_decode_descriptor,
        data_schema=DECODE_DATA,
    ),
]
