"""Adapter for the syscall-resolver plugin (Windows Syscall Resolver).

The plugin finds Windows system-call stubs in machine code (direct, indirect,
hooked, run-time-SSN and Hell's Gate-style resolvers; x64, x86 and WoW64) and
names their system service numbers (SSNs) from per-build SSN tables.  Since
plugin 1.0.1 no SSN table is bundled: tables are built from the target system's
own ``ntdll.dll`` / ``win32u.dll`` or read from SSN database files the user
wrote, so every name here comes from a file the caller passes.  The core works
on bytes, so most tools are ``raw_bytes``:

* ``syscall-resolver.scan`` reads a PE file (or a raw code blob), picks the
  regions the plugin scans inside Binary Ninja (the executable sections, at
  their virtual addresses) and runs ``scanner.scan_syscalls`` on them in the
  same overlapping chunks, merging the findings as the plugin does; the SSNs
  are named from the table in ``ssn_table_path``.
* ``syscall-resolver.parse_ssn_table`` runs ``syscall_dll.analyze_syscall_dll``
  on an ``ntdll.dll`` / ``win32u.dll`` and returns its SSN table.
* ``syscall-resolver.scan_regions`` (``bn_analysis``) scans bytes the caller
  read from a Binary Ninja view (the plugin's "scan this function" command),
  for views whose bytes differ from the file on disk (unpacked, patched,
  memory dumps).  It never disassembles or lifts anything.
* ``syscall-resolver.resolve_syscalls`` and ``syscall-resolver.list_builds``
  (``raw_bytes``) query the SSN table in ``path``: a syscall DLL or an SSN
  database file.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..errors import (
    AnalysisError,
    InputError,
    LimitExceededError,
    UnsupportedBinaryError,
)
from .base import (
    BN_ANALYSIS,
    MAX_ADDRESS,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    address_schema,
    bytes_preview,
    check_json_density,
    define_tool,
    gunzip_capped,
    hex_address,
    hex_bytes_schema,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
    parse_hex_bytes,
)

PLUGIN_ID = "syscall-resolver"
PACKAGE = "syscall_resolver"

#: syscall_resolver.bn_adapter.CHUNK_SIZE: the plugin reads view ranges in chunks of this size, consecutive
#: chunks overlapping by core.stubs.CONTEXT_SPAN, and merges the findings (bn_adapter.dedupe_by_address).
CHUNK_SIZE = 16 * 1024 * 1024
#: syscall_resolver.plugin.MAX_FINDINGS: a scan stops collecting findings after the chunk that reaches this many
#: (the core's MAX_STUBS caps one scan_syscalls call, i.e. one chunk, not the whole scan).
MAX_FINDINGS = 250_000
MAX_SECTIONS = 96  # syscall_resolver.core.pe_exports.MAX_SECTIONS: the core rejects PE files with more
MAX_SSN = 0xFFFF  # syscall_resolver.core.ssn_table.MAX_SSN
MAX_NAMES = 16  # candidate names listed per finding / SSN (the rest are counted)
MAX_BUILDS_LISTED = 16  # build ids listed per name / SSN (the rest are counted)
MAX_DETAIL_ITEMS = 64  # mismatches, conflicts and gap-filled names listed by parse_ssn_table
MAX_QUERY_SSNS = 512
MAX_QUERY_NAMES = 64
MAX_BN_REGIONS = 64
MAX_BN_REGION_BYTES = 1024 * 1024
#: Total bytes one scan reads from a PE file, relative to its size: sections that overlap each other cannot
#: multiply the work beyond this.
SCAN_BUDGET_FACTOR = 2
MAX_BUILD_QUERY = 128

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
#: Lowercase hex digits, as ``bytes.hex()`` emits for a byte preview (an even number, possibly empty).
HEX_DIGITS_PATTERN = "^[0-9a-f]*$"
_PAGE_KEYS = ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]


def _page_schema(item: Dict[str, Any]) -> Dict[str, Any]:
    """The uniform envelope page ({items, total, offset, limit, returned, truncated, next_offset}) whose
    ``items`` are ``item`` objects."""
    return {
        "type": "object",
        "required": list(_PAGE_KEYS),
        "properties": {
            "items": {"type": "array", "items": item, "description": "The items on this page."},
            "total": {"type": "integer", "minimum": 0, "description": "Total number of items across all pages."},
            "offset": {"type": "integer", "minimum": 0, "description": "Index of the first item on this page."},
            "limit": {"type": "integer", "minimum": 1, "description": "Page size that was applied."},
            "returned": {"type": "integer", "minimum": 0, "description": "Number of items on this page."},
            "truncated": {"type": "boolean",
                          "description": "True when items before offset, or after this page, were not returned."},
            "next_offset": {"type": ["integer", "null"], "minimum": 0,
                            "description": "Offset to request the next page, or null when this is the last page."},
        },
    }


NUMBERING_VALUES = ["x64", "wow64", "x86"]
ARCH_VALUES = ["x64", "x86"]
#: The complete set of stub kinds the core reports (syscall_resolver.core.stubs KIND_* constants).
KIND_VALUES = ["direct", "indirect", "hooked", "dynamic", "hells_gate", "sysenter", "int2e", "wow64"]
SYSCALL_NAME = {"type": "string", "pattern": "^[A-Za-z_][A-Za-z0-9_]{0,255}$"}

#: The analysed file's identity ({name, format}); format is the loader's container detection.
FILE = {
    "type": "object",
    "required": ["name", "format"],
    "properties": {
        "name": {"type": "string", "description": "File name (basename) of the analysed file."},
        "format": {"type": "string",
                   "description": "Container format the loader detected (for example 'pe', 'raw' or 'empty')."},
    },
}

#: One SSN-table source the database was built from (syscall_resolver._table_database).
SOURCE = {
    "type": "object",
    "required": ["kind", "name", "builds", "entries", "detail"],
    "properties": {
        "kind": {"enum": ["file"], "description": "Where the SSN table came from; always 'file' here."},
        "name": {"type": "string", "description": "File name the SSN table was read from."},
        "builds": {"type": "integer", "minimum": 0, "description": "Number of Windows builds the source contributed."},
        "entries": {"type": "integer", "minimum": 0, "description": "Total SSN entries across the source's builds."},
        "detail": {"type": "string",
                   "description": "Human-readable summary of the source (version, numbering, method)."},
    },
}

#: The build support behind one name or SSN (syscall_resolver._builds_listing): a count plus a capped list of ids.
_BUILDS_LISTING_PROPERTIES = {
    "build_count": {"type": "integer", "minimum": 0, "description": "Number of builds that agree on this mapping."},
    "builds": {"type": "array", "maxItems": MAX_BUILDS_LISTED, "items": {"type": "string"},
               "description": f"Build ids that agree (at most {MAX_BUILDS_LISTED}; build_count gives the full count)."},
}

FINDING = {
    "type": "object",
    "required": ["address", "region", "file_offset", "kind", "ssn", "name", "names", "names_total", "ambiguous",
                 "confidence", "table_arch", "agreeing_builds", "detail", "bytes", "annotation"],
    "properties": {
        "address": dict(HEX, description="Virtual address of the stub."),
        "region": {"type": "string", "description": "Name of the scanned region the stub was found in."},
        "file_offset": {"type": ["integer", "null"], "minimum": 0,
                        "description": "File offset of the stub, or null when the bytes have no file backing."},
        "kind": {"enum": KIND_VALUES,
                 "description": "Stub kind: direct/indirect syscall, hooked ntdll stub, dynamic (run-time SSN), "
                 "hells_gate (SSN resolver), or the x86 gates sysenter/int2e/wow64."},
        "ssn": {"type": ["integer", "null"], "minimum": 0, "maximum": MAX_SSN,
                "description": "System service number of the stub, or null when it is computed at run time."},
        "name": {"type": ["string", "null"],
                 "description": "Best candidate name for the SSN, or null when unresolved or no table was given."},
        "names": {"type": "array", "maxItems": MAX_NAMES, "items": {"type": "string"},
                  "description": f"Candidate names for the SSN (at most {MAX_NAMES}; names_total is the full count)."},
        "names_total": {"type": "integer", "minimum": 0, "description": "Total number of candidate names."},
        "ambiguous": {"type": "boolean", "description": "True when the SSN names differ across the table's builds."},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1,
                       "description": "Heuristic confidence of the match, 0..1 (higher is stronger)."},
        "table_arch": {"type": ["string", "null"], "enum": NUMBERING_VALUES + [None],
                       "description": "SSN numbering of the table the name came from, or null when unresolved."},
        "agreeing_builds": {"type": "integer", "minimum": 0,
                            "description": "Number of table builds that agree on the resolved name."},
        "detail": {"type": "string", "description": "Short description of the decoded stub (the matched instruction)."},
        "bytes": {
            "type": "object",
            "required": ["hex", "size", "truncated"],
            "properties": {
                "hex": {"type": "string", "pattern": HEX_DIGITS_PATTERN,
                        "description": "First bytes of the stub as lowercase hex."},
                "size": {"type": "integer", "minimum": 0, "description": "Total size of the matched bytes."},
                "truncated": {"type": "boolean", "description": "True when hex shows only a prefix of the bytes."},
            },
            "description": "A short preview of the matched instruction bytes.",
        },
        "annotation": {"type": "string",
                       "description": "The comment line the plugin would place at the stub in Binary Ninja."},
    },
}

REGION = {
    "type": "object",
    "required": ["name", "address", "size", "file_offset"],
    "properties": {
        "name": {"type": "string", "description": "Name of the scanned region (a PE section name, or 'file')."},
        "address": dict(HEX, description="Virtual address of the region's first byte."),
        "size": {"type": "integer", "minimum": 0, "description": "Number of bytes scanned in the region."},
        "file_offset": {"type": ["integer", "null"], "minimum": 0,
                        "description": "File offset of the region, or null when the bytes have no file backing."},
    },
}

DATABASE = {
    "type": "object",
    "required": ["builds", "entries", "build_filter", "selected_builds", "sources"],
    "properties": {
        "builds": {"type": "integer", "minimum": 0,
                   "description": "Total number of Windows builds in the loaded SSN database."},
        "entries": {"type": "integer", "minimum": 0,
                    "description": "Total number of SSN entries across all builds."},
        "build_filter": {"type": ["string", "null"],
                         "description": "The build filter that was applied, or null when every build was used."},
        "selected_builds": {"type": "integer", "minimum": 0,
                            "description": "Number of builds selected after the filter."},
        "sources": {"type": "array", "maxItems": 1, "items": SOURCE,
                    "description": "The SSN-table sources the database was built from (at most one here)."},
    },
}

SUMMARY = {
    "type": "object",
    "required": ["findings", "by_kind", "resolved", "unresolved", "runtime_ssn", "ambiguous"],
    "properties": {
        "findings": {"type": "integer", "minimum": 0, "description": "Total number of stubs found."},
        "by_kind": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 1},
                    "description": "Count of findings per kind, keyed by the stub kind (see a finding's 'kind')."},
        "resolved": {"type": "integer", "minimum": 0, "description": "Stubs whose SSN was named from the table."},
        "unresolved": {"type": "integer", "minimum": 0,
                       "description": "Stubs with a known SSN that no selected build of the table names."},
        "runtime_ssn": {"type": "integer", "minimum": 0,
                        "description": "Stubs whose SSN is computed at run time (no static SSN)."},
        "ambiguous": {"type": "integer", "minimum": 0,
                      "description": "Stubs whose SSN maps to different names across builds."},
    },
}

#: machine is image.arch: "x64", "x86", or null for a PE whose machine is neither (scanned as the requested arch).
_IMAGE = {
    "type": ["object", "null"],
    "required": ["machine", "image_base", "base", "mapped", "executable_only"],
    "properties": {
        "machine": {"type": ["string", "null"], "enum": ARCH_VALUES + [None],
                    "description": "The PE machine as an architecture (x64/x86), or null for a non-x64/x86 machine."},
        "image_base": dict(HEX, description="The PE's preferred image base."),
        "base": dict(HEX, description="Base address the sections were scanned at (the supplied base or image_base)."),
        "mapped": {"type": "boolean", "description": "True when the PE was read as a mapped memory image."},
        "executable_only": {"type": "boolean", "description": "True when only executable sections were scanned."},
    },
    "description": "PE image facts, or null when the input was a raw code blob (not a PE).",
}
_ARCH = {"enum": ARCH_VALUES, "description": "Architecture the code was scanned as (x64 or x86)."}
_MIN_CONFIDENCE = {"type": "number", "minimum": 0, "maximum": 1,
                   "description": "Confidence floor that was applied; findings below it were dropped."}

SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "arch", "image", "regions", "database", "min_confidence", "summary", "findings"],
    "properties": {
        "file": FILE,
        "arch": _ARCH,
        "image": _IMAGE,
        "regions": {"type": "array", "maxItems": MAX_SECTIONS, "items": REGION,
                    "description": "The regions that were scanned (PE sections at their virtual addresses)."},
        "database": DATABASE,
        "min_confidence": _MIN_CONFIDENCE,
        "summary": SUMMARY,
        "findings": _page_schema(FINDING),
    },
}

SCAN_REGIONS_DATA_SCHEMA = {
    "type": "object",
    "required": ["arch", "regions", "database", "min_confidence", "summary", "findings"],
    "properties": {
        "arch": _ARCH,
        "regions": {"type": "array", "maxItems": MAX_BN_REGIONS, "items": REGION,
                    "description": "The supplied byte ranges that were scanned."},
        "database": DATABASE,
        "min_confidence": _MIN_CONFIDENCE,
        "summary": SUMMARY,
        "findings": _page_schema(FINDING),
    },
}


def _capped_group(item: Dict[str, Any]) -> Dict[str, Any]:
    """A {total, items} group whose ``items`` list is capped at MAX_DETAIL_ITEMS (total gives the full count)."""
    return {
        "type": "object",
        "required": ["total", "items"],
        "properties": {
            "total": {"type": "integer", "minimum": 0, "description": "Total number of entries before the cap."},
            "items": {"type": "array", "maxItems": MAX_DETAIL_ITEMS, "items": item,
                      "description": f"The first {MAX_DETAIL_ITEMS} entries."},
        },
    }


#: An export whose decoded SSN differs from its sorted-Zw position (name, both SSNs); syscall_dll.mismatches.
_MISMATCH = {
    "type": "object",
    "required": ["name", "sorted_ssn", "stub_ssn"],
    "properties": {
        "name": {"type": "string", "description": "Export name that disagrees."},
        "sorted_ssn": {"type": "integer", "minimum": 0, "description": "SSN from the Zw* address order."},
        "stub_ssn": {"type": "integer", "minimum": 0, "description": "SSN decoded from the stub (the one used)."},
    },
}

#: Two exports that decode to one SSN (the SSN, the kept and dropped names); syscall_dll.conflicts.
_CONFLICT = {
    "type": "object",
    "required": ["ssn", "kept", "dropped"],
    "properties": {
        "ssn": {"type": "integer", "minimum": 0, "maximum": MAX_SSN, "description": "The SSN two exports decode to."},
        "kept": {"type": "string", "description": "The name kept for the SSN."},
        "dropped": {"type": "string", "description": "The name dropped for the SSN."},
    },
}

#: One {ssn, name} row of a parsed SSN table (syscall_resolver._parse_ssn_table).
_SSN_ENTRY = {
    "type": "object",
    "required": ["ssn", "name"],
    "properties": {
        "ssn": {"type": "integer", "minimum": 0, "maximum": MAX_SSN, "description": "The system service number."},
        "name": {"type": "string", "description": "The Nt*/Zw* name mapped to the SSN."},
    },
}

SSN_TABLE_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "syscall_table_found", "dll_name", "file_version", "build_id", "numbering", "machine",
                 "method", "decoded_stubs", "stub_kinds", "filled_from_sorted", "mismatches", "conflicts",
                 "ssns"],
    "properties": {
        "file": FILE,
        "syscall_table_found": {"type": "boolean",
                                "description": "True when the file yielded an SSN table (is a syscall DLL)."},
        "dll_name": {"type": ["string", "null"],
                     "description": "Internal DLL name from the export directory, or null when absent."},
        "file_version": {"type": ["string", "null"],
                         "description": "File version from the version resource, or null when absent."},
        "build_id": {"type": "string", "description": "Build id derived for the table (version plus numbering)."},
        "numbering": {"enum": NUMBERING_VALUES,
                      "description": "SSN numbering of the table: x64, wow64 or x86."},
        "machine": {"enum": ARCH_VALUES, "description": "The DLL's PE machine as an architecture (x64 or x86)."},
        "method": {"enum": ["stubs", "stubs+sorted-zw", "sorted-zw", "none"],
                   "description": "How SSNs were obtained: decoded stubs, stubs plus sorted-Zw fill-in, "
                   "sorted-Zw order alone, or none."},
        "decoded_stubs": {"type": "integer", "minimum": 0, "description": "Number of export stubs decoded to an SSN."},
        "stub_kinds": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 1},
                       "description": "Count of decoded stubs per stub kind, keyed by kind."},
        "filled_from_sorted": _capped_group(
            {"type": "string",
             "description": "Export name whose SSN came from Zw* address order, not from a decoded stub."}),
        "mismatches": _capped_group(_MISMATCH),
        "conflicts": _capped_group(_CONFLICT),
        "ssns": _page_schema(_SSN_ENTRY),
    },
}

#: One queried-SSN row (syscall_resolver._resolve_syscalls): the names it maps to, with their build support.
_RESOLVE_SSN_ROW = {
    "type": "object",
    "required": ["ssn", "name", "names", "names_total", "agreement", "builds_considered"],
    "properties": {
        "ssn": {"type": "integer", "minimum": 0, "maximum": MAX_SSN,
                "description": "The requested system service number."},
        "name": {"type": ["string", "null"],
                 "description": "Most-agreed name for the SSN, or null when no selected build defines it."},
        "names": {
            "type": "array",
            "maxItems": MAX_NAMES,
            "items": {
                "type": "object",
                "required": ["name", "build_count", "builds"],
                "properties": {"name": {"type": "string", "description": "A candidate name for the SSN."},
                               **_BUILDS_LISTING_PROPERTIES},
            },
            "description": f"Candidate names, most-agreed first (at most {MAX_NAMES}; names_total is the full count).",
        },
        "names_total": {"type": "integer", "minimum": 0, "description": "Total number of distinct candidate names."},
        "agreement": {"type": "number", "minimum": 0, "maximum": 1,
                      "description": "Fraction of considered builds that agree with the top name (0 when unresolved)."},
        "builds_considered": {"type": "integer", "minimum": 0,
                              "description": "Number of selected builds that define this SSN."},
    },
}

#: One queried-name row (syscall_resolver._resolve_syscalls): the SSNs it maps to, with their build support.
_RESOLVE_NAME_ROW = {
    "type": "object",
    "required": ["name", "canonical_name", "ssns", "ssns_total"],
    "properties": {
        "name": {"type": "string", "description": "The requested syscall name."},
        "canonical_name": {"type": "string",
                           "description": "Canonical form of the name (Nt* and Zw* folded together)."},
        "ssns": {
            "type": "array",
            "maxItems": MAX_NAMES,
            "items": {
                "type": "object",
                "required": ["ssn", "build_count", "builds"],
                "properties": {"ssn": {"type": "integer", "minimum": 0, "maximum": MAX_SSN,
                                       "description": "An SSN this name maps to."},
                               **_BUILDS_LISTING_PROPERTIES},
            },
            "description": f"SSNs this name maps to (at most {MAX_NAMES}; ssns_total is the full count).",
        },
        "ssns_total": {"type": "integer", "minimum": 0, "description": "Total number of distinct SSNs for this name."},
    },
}

RESOLVE_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "numbering", "database", "ssns", "names"],
    "properties": {
        "file": FILE,
        "numbering": {"enum": NUMBERING_VALUES,
                      "description": "SSN numbering the lookups used: x64, wow64 or x86."},
        "database": DATABASE,
        "ssns": {"type": "array", "maxItems": MAX_QUERY_SSNS, "items": _RESOLVE_SSN_ROW,
                 "description": "One row per requested SSN."},
        "names": {"type": "array", "maxItems": MAX_QUERY_NAMES, "items": _RESOLVE_NAME_ROW,
                  "description": "One row per requested name."},
    },
}

#: One build row (syscall_resolver._list_builds).
_BUILD_ROW = {
    "type": "object",
    "required": ["build_id", "numbering", "entries", "source"],
    "properties": {
        "build_id": {"type": "string", "description": "Build id; use it as the build filter of the other tools."},
        "numbering": {"enum": NUMBERING_VALUES, "description": "SSN numbering of this build: x64, wow64 or x86."},
        "entries": {"type": "integer", "minimum": 0, "description": "Number of SSN entries in this build."},
        "source": {"type": ["string", "null"], "description": "Where the build came from, or null when unrecorded."},
    },
}

LIST_BUILDS_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "source", "numbering", "total_builds", "entries", "ambiguous_ssns", "builds"],
    "properties": {
        "file": FILE,
        "source": SOURCE,
        "numbering": {"enum": NUMBERING_VALUES + [None],
                      "description": "The numbering filter that was applied, or null when every numbering was listed."},
        "total_builds": {"type": "integer", "minimum": 0, "description": "Total number of builds in the file."},
        "entries": {"type": "integer", "minimum": 0, "description": "Total SSN entries across all builds."},
        "ambiguous_ssns": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0},
                           "description": "Count of SSNs with different names across builds, keyed by numbering."},
        "builds": _page_schema(_BUILD_ROW),
    },
}


# ---------------------------------------------------------------------------
# core access
# ---------------------------------------------------------------------------

class _Core:
    """The core modules one call uses, imported lazily through the contract."""

    def __init__(self, ctx: CallContext) -> None:
        self.errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
        self.stubs = ctx.import_core(PLUGIN_ID, PACKAGE, "stubs")
        self.pe_exports = ctx.import_core(PLUGIN_ID, PACKAGE, "pe_exports")
        self.ssn_table = ctx.import_core(PLUGIN_ID, PACKAGE, "ssn_table")
        self.scanner = ctx.import_core(PLUGIN_ID, PACKAGE, "scanner")
        self.syscall_dll = ctx.import_core(PLUGIN_ID, PACKAGE, "syscall_dll")
        self.report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")


def _check_pe_size(core: _Core, binary: Any) -> None:
    if binary.size > core.pe_exports.MAX_PE_BYTES:
        raise LimitExceededError(
            f"{binary.name} is {binary.size} bytes; the plugin parses PE files of at most "
            f"{core.pe_exports.MAX_PE_BYTES} bytes",
            details={"max_bytes": core.pe_exports.MAX_PE_BYTES},
        )


def _parse_pe(core: _Core, binary: Any, mapped: bool) -> Any:
    _check_pe_size(core, binary)
    try:
        return core.pe_exports.parse_pe_image(binary.data, mapped=mapped)
    except core.errors.ParseError as exc:
        raise AnalysisError(f"{binary.name} has a PE signature but its headers cannot be parsed: {exc}") from None


def _analyze_dll(core: _Core, binary: Any, mapped: bool) -> Tuple[Any, Any]:
    """``(PEImage, SyscallDllTable)`` of a syscall DLL file; the format checks come first."""
    binary.require_format("pe")
    image = _parse_pe(core, binary, mapped)
    if image.arch is None:
        raise UnsupportedBinaryError(
            f"{binary.name} is a PE file for machine {image.machine:#06x}; SSN tables are read from x64 and x86 "
            "DLLs only"
        )
    try:
        table = core.syscall_dll.analyze_syscall_dll(binary.data, mapped=mapped)
    except core.errors.ParseError as exc:
        raise AnalysisError(f"the export directory of {binary.name} cannot be parsed: {exc}") from None
    return image, table


def _ssn_text(core: _Core, blob: bytes) -> bytes:
    """The JSON text of an SSN database file, decompressed as ``SsnDatabase.from_gzip_bytes`` does, except that
    at most ``MAX_GZIP_MEMBERS`` (64) gzip members are read (the text is then checked before
    ``SsnDatabase.from_json_bytes`` parses it)."""
    if blob[:2] != b"\x1f\x8b":
        return blob
    limit = core.ssn_table.MAX_DB_BYTES
    if len(blob) > limit:
        raise core.errors.ParseError(f"compressed SSN database is larger than {limit:#x} bytes")
    try:
        text = gunzip_capped(blob, limit)
    except ValueError as exc:
        raise core.errors.ParseError(f"invalid gzip data: {exc}") from None
    if len(text) > limit:
        raise core.errors.ParseError(f"decompressed SSN database exceeds {limit:#x} bytes")
    return text


def _table_database(core: _Core, binary: Any, what: str) -> Tuple[Any, Dict[str, Any]]:
    """An SSN table file as the plugin's 'Load SSN Table' command reads it: a syscall DLL or an SSN database.

    ``what`` names the argument the file came from in error messages.
    """
    if binary.format == "pe":
        _image, table = _analyze_dll(core, binary, mapped=False)
        if not table.ssns:
            raise InputError(
                f"{what}: {binary.name} holds no system-call stubs or Zw* exports; pass ntdll.dll, "
                "win32u.dll or an SSN database file"
            )
        try:
            db = core.syscall_dll.tables_to_database([table], on_conflict="override")
        except ValueError as exc:  # an export name or build id the SSN database format does not admit
            raise AnalysisError(f"{what}: the SSN table of {binary.name} cannot be used: {exc}") from None
        detail = (f"{table.dll_name or binary.name} {table.file_version or '(no version resource)'}: "
                  f"{len(table.ssns)} SSNs as build {table.build_id} ({table.arch} numbering, method {table.method})")
    else:
        head = binary.data[:2]
        if head != b"\x1f\x8b" and binary.data.lstrip()[:1] != b"{":
            raise UnsupportedBinaryError(
                f"{what}: {binary.name} is neither a PE file (ntdll.dll / win32u.dll) nor an SSN database "
                "(JSON, optionally gzip-compressed)"
            )
        try:
            text = _ssn_text(core, binary.data)
            # a valid database has two objects per build; empty brackets would parse into gigabytes
            check_json_density(text, f"{what}: {binary.name}", 4 * core.ssn_table.MAX_BUILDS + 64)
            db = core.ssn_table.SsnDatabase.from_json_bytes(text)
        except core.errors.ParseError as exc:
            raise AnalysisError(f"{what}: {binary.name} is not a valid SSN database: {exc}") from None
        detail = f"SSN database with {len(db)} builds"
    source = {"kind": "file", "name": binary.name, "builds": len(db), "entries": db.entry_count, "detail": detail}
    return db, source


def _database(core: _Core, ctx: CallContext, args: Dict[str, Any]) -> Tuple[Any, List[Dict[str, Any]]]:
    """The SSN table of ``ssn_table_path``, or an empty one: the plugin bundles none since 1.0.1."""
    table_path = args.get("ssn_table_path")
    if table_path is None:
        return core.ssn_table.SsnDatabase(), []
    db, source = _table_database(core, ctx.load(table_path), "ssn_table_path")
    return db, [source]


def _build_filter(args: Dict[str, Any]) -> Optional[str]:
    build = args.get("build")
    if build is None or not build.strip():
        return None
    return build.strip()


def _database_summary(db: Any, build: Optional[str], selected: Sequence[str],
                      sources: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {"builds": len(db), "entries": db.entry_count, "build_filter": build, "selected_builds": len(selected),
            "sources": sources}


# ---------------------------------------------------------------------------
# scanning (shared by scan and scan_regions)
# ---------------------------------------------------------------------------

class _Region:
    __slots__ = ("name", "address", "data", "file_offset")

    def __init__(self, name: str, address: int, data: bytes, file_offset: Optional[int]) -> None:
        self.name = name
        self.address = address
        self.data = data
        self.file_offset = file_offset

    def describe(self) -> Dict[str, Any]:
        return {"name": self.name, "address": hex_address(self.address), "size": len(self.data),
                "file_offset": self.file_offset}


def _preference(core: _Core, result: Any) -> Tuple[int, float]:
    """bn_adapter._preference: a known SSN beats ``dynamic``, which beats ``hells_gate``; then confidence."""
    rank = {core.stubs.KIND_HELLS_GATE: 2, core.stubs.KIND_DYNAMIC: 1}
    return -rank.get(result.kind, 0), result.confidence


def _dedupe(core: _Core, findings: List[Tuple[Any, _Region]]) -> List[Tuple[Any, _Region]]:
    """bn_adapter.dedupe_by_address: one finding per address, none overlapping, sorted by address."""
    best: Dict[int, Tuple[Any, _Region]] = {}
    for item in findings:
        current = best.get(item[0].address)
        if current is None or _preference(core, item[0]) > _preference(core, current[0]):
            best[item[0].address] = item
    kept: List[Tuple[Any, _Region]] = []
    for address in sorted(best):
        item = best[address]
        if kept and kept[-1][0].address + len(kept[-1][0].instruction_bytes) > address:
            if _preference(core, item[0]) > _preference(core, kept[-1][0]):
                kept[-1] = item
            continue
        kept.append(item)
    return kept


def _scan(core: _Core, ctx: CallContext, regions: List[_Region], arch: str, db: Any, build: Optional[str],
          args: Dict[str, Any]) -> List[Tuple[Any, _Region]]:
    """Scan every region in overlapping chunks (as the plugin's ScanTask) and merge the findings."""
    overlap = core.stubs.CONTEXT_SPAN
    findings: List[Tuple[Any, _Region]] = []
    for region in regions:
        size = len(region.data)
        position = 0
        while position < size:
            ctx.check()
            read_start = max(0, position - overlap)
            read_end = min(size, position + CHUNK_SIZE)
            chunk = region.data[read_start:read_end]
            try:
                results = core.scanner.scan_syscalls(
                    chunk, arch, db, build, base=region.address + read_start,
                    recover_hooked=args["recover_hooked"], find_resolvers=args["find_resolvers"],
                )
            except core.errors.ParseError as exc:  # a hard cap of the core: the plugin skips the chunk too
                ctx.mark_truncated(f"skipped {len(chunk)} bytes at {hex_address(region.address + read_start)} "
                                   f"({region.name}): {exc}")
                results = []
            findings.extend((result, region) for result in results)
            position = read_end
            if len(findings) >= MAX_FINDINGS:  # as the plugin's ScanTask: stop after the chunk that reaches the cap
                ctx.mark_truncated(f"stopped after {len(findings)} findings at "
                                   f"{hex_address(region.address + read_start)} ({region.name})")
                return _dedupe(core, findings)
    return _dedupe(core, findings)


def _finding(core: _Core, result: Any, region: _Region) -> Dict[str, Any]:
    file_offset = None
    if region.file_offset is not None:
        file_offset = region.file_offset + (result.address - region.address)
    return {
        "address": hex_address(result.address),
        "region": region.name,
        "file_offset": file_offset,
        "kind": result.kind,
        "ssn": result.ssn if result.ssn_known else None,
        "name": result.name,
        "names": list(result.names[:MAX_NAMES]),
        "names_total": len(result.names),
        "ambiguous": result.ambiguous,
        "confidence": result.confidence,
        "table_arch": result.table_arch,
        "agreeing_builds": len(result.builds),
        "detail": result.detail,
        "bytes": bytes_preview(result.instruction_bytes),
        "annotation": core.report.format_comment(result),
    }


def _summary(results: Sequence[Any]) -> Dict[str, Any]:
    by_kind: Dict[str, int] = {}
    for result in results:
        by_kind[result.kind] = by_kind.get(result.kind, 0) + 1
    return {
        "findings": len(results),
        "by_kind": dict(sorted(by_kind.items())),
        "resolved": sum(1 for r in results if r.names),
        "unresolved": sum(1 for r in results if r.ssn_known and not r.names),
        "runtime_ssn": sum(1 for r in results if not r.ssn_known),
        "ambiguous": sum(1 for r in results if r.ambiguous),
    }


def _scan_result(core: _Core, ctx: CallContext, args: Dict[str, Any], regions: List[_Region], arch: str,
                 db: Any, sources: List[Dict[str, Any]], *, where: str) -> Dict[str, Any]:
    build = _build_filter(args)
    try:
        selected = core.scanner.select_builds(db, build)
    except ValueError as exc:
        raise InputError(f"build: {exc}") from None
    selected = db.builds() if selected is None else selected
    merged = _scan(core, ctx, regions, arch, db, build, args)
    kept = [(result, region) for result, region in merged if result.confidence >= args["min_confidence"]]
    results = [result for result, _region in kept]
    summary = _summary(results)
    if not results:
        ctx.warn(f"no system-call stubs were found in {where}")
    if summary["unresolved"] and sources:
        ctx.warn(f"{summary['unresolved']} stubs have an SSN that no selected build of the SSN table defines; "
                 "pass ssn_table_path with the target system's ntdll.dll (or win32u.dll) to name them")
    elif summary["unresolved"]:
        ctx.warn(f"{summary['unresolved']} stubs have an SSN but no SSN table was given, and the plugin bundles "
                 "none: pass ssn_table_path with the target system's ntdll.dll (or win32u.dll) or an SSN database "
                 "file to name them")
    if summary["ambiguous"]:
        ctx.warn(f"{summary['ambiguous']} SSNs have different names in different builds; pass build to choose "
                 "the target's build")
    # Only the returned page is formatted: an annotation and a byte preview per finding of the whole scan would
    # cost memory and time for items that are dropped anyway.
    findings = ctx.page(kept, args["offset"], args["limit"])
    findings["items"] = [_finding(core, result, region) for result, region in findings["items"]]
    return {
        "arch": arch,
        "regions": [region.describe() for region in regions],
        "database": _database_summary(db, build, selected, sources),
        "min_confidence": args["min_confidence"],
        "summary": summary,
        "findings": findings,
    }


def _check_span(address: int, size: int, what: str, error: type = InputError) -> None:
    """Refuse a region that does not fit in the 64-bit address space (``address`` itself may already be past it)."""
    if address + max(size, 1) - 1 > MAX_ADDRESS:
        raise error(f"{what} at {address:#x} (+{size:#x} bytes) runs past the end of the 64-bit address space")


def _pe_regions(core: _Core, ctx: CallContext, binary: Any, image: Any, base: int,
                executable_only: bool, base_supplied: bool) -> List[_Region]:
    """The sections the plugin scans in a Binary Ninja view of this PE (view_ranges), with their file bytes."""
    sections = list(image.sections)
    if executable_only:
        executable = [section for section in sections if section.executable]
        if executable or not sections:
            sections = executable
        else:
            ctx.warn("the image has no executable section; all sections were scanned")
    regions: List[_Region] = []
    budget = max(SCAN_BUDGET_FACTOR * binary.size, CHUNK_SIZE)
    for section in sections:
        span = image.rva_span(section.virtual_address)
        if span is None:
            continue  # no file data (uninitialized data, or the section lies outside the file)
        file_offset, available = span  # rva_span only returns spans with at least one byte
        size = min(available, section.virtual_size or available)
        if size > budget:
            ctx.mark_truncated(f"sections overlap each other: stopped before section {section.name or '(unnamed)'} "
                               f"after scanning {SCAN_BUDGET_FACTOR} times the file size")
            break
        budget -= size
        address = base + section.virtual_address
        # A hostile image base is a property of the file (analysis_failed); a base the caller chose is input.
        _check_span(address, size, f"section {section.name or '(unnamed)'}",
                    InputError if base_supplied else AnalysisError)
        regions.append(_Region(section.name or "(unnamed)", address, binary.data[file_offset:file_offset + size],
                               file_offset))
    if not regions:
        ctx.warn("no section of the image has file data to scan")
    return regions


def _scan_file(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    if binary.format not in ("pe", "raw"):
        if binary.format == "empty":
            raise UnsupportedBinaryError(f"{binary.name} is empty")
        raise UnsupportedBinaryError(
            f"{binary.name} is a {binary.format} file; Windows system-call stubs are scanned in PE files and in raw "
            "code blobs (shellcode, memory dumps)"
        )
    core = _Core(ctx)
    requested = args.get("arch")
    image_info = None
    if binary.format == "pe":
        image = _parse_pe(core, binary, args["mapped"])
        arch = image.arch
        if arch is None:
            if requested is None:
                raise UnsupportedBinaryError(
                    f"{binary.name} is a PE file for machine {image.machine:#06x}, not x64 or x86; pass arch to "
                    "scan its code as x64 or x86 code anyway"
                )
            arch = requested
        elif requested is not None and requested != arch:
            ctx.warn(f"the PE machine is {arch} but the code was scanned as {requested}, as requested")
            arch = requested
        base_supplied = args.get("base") is not None
        base = parse_address(args["base"], "base") if base_supplied else image.image_base
        regions = _pe_regions(core, ctx, binary, image, base, args["executable_only"], base_supplied)
        image_info = {
            "machine": image.arch,
            "image_base": hex_address(image.image_base),
            "base": hex_address(base),
            "mapped": args["mapped"],
            "executable_only": args["executable_only"],
        }
    else:
        if requested is None:
            raise InputError(f"{binary.name} is not a PE file; pass arch (x64 or x86) to scan it as raw code")
        arch = requested
        if args["mapped"]:
            ctx.warn("mapped only applies to PE files and was ignored")
        base = parse_address(args["base"], "base") if args.get("base") is not None else 0
        _check_span(base, binary.size, "the file")
        regions = [_Region("file", base, binary.data, 0)]
    db, sources = _database(core, ctx, args)
    data = _scan_result(core, ctx, args, regions, arch, db, sources, where="the scanned regions of the file")
    data = {"file": {"name": binary.name, "format": binary.format}, "image": image_info, **data}
    return data


def _scan_supplied(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    analysis = args["analysis"]
    arch = core.stubs.normalize_arch(analysis["arch"])  # the schema only admits names the core accepts
    regions: List[_Region] = []
    for index, item in enumerate(analysis["regions"]):
        address = parse_address(item["address"], f"analysis.regions[{index}].address")
        data = parse_hex_bytes(item["data_hex"], f"analysis.regions[{index}].data_hex")
        _check_span(address, len(data), f"analysis.regions[{index}]")
        regions.append(_Region(f"region[{index}]", address, data, None))
    db, sources = _database(core, ctx, args)
    return _scan_result(core, ctx, args, regions, arch, db, sources, where="the supplied bytes")


# ---------------------------------------------------------------------------
# parse_ssn_table
# ---------------------------------------------------------------------------

def _limited(items: Sequence[Any]) -> Dict[str, Any]:
    return {"total": len(items), "items": list(items[:MAX_DETAIL_ITEMS])}


def _parse_ssn_table(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    core = _Core(ctx)
    image, table = _analyze_dll(core, binary, args["mapped"])
    warnings: List[str] = []
    if not table.ssns:
        warnings.append(f"{binary.name} has no Nt*/Zw* system-call stubs or Zw* exports: it is not a system-call "
                        "DLL such as ntdll.dll or win32u.dll")
    elif table.method == "sorted-zw":
        warnings.append("no stub could be decoded (hooked or unusual stubs): the SSNs come from the address order "
                        "of the Zw* exports alone")
    if table.mismatches:
        warnings.append(f"{len(table.mismatches)} exports decode to an SSN that differs from their sorted-Zw "
                        "position; the decoded stubs were used")
    entries = [{"ssn": ssn, "name": name} for ssn, name in sorted(table.ssns.items())]
    data = {
        "file": {"name": binary.name, "format": binary.format},
        "syscall_table_found": bool(table.ssns),
        "dll_name": table.dll_name,
        "file_version": table.file_version,
        "build_id": table.build_id,
        "numbering": table.arch,
        "machine": image.arch,
        "method": table.method,
        "decoded_stubs": table.decoded_stubs,
        "stub_kinds": dict(sorted(table.stub_kinds.items())),
        "filled_from_sorted": _limited(list(table.filled_from_sorted)),
        "mismatches": _limited([{"name": name, "sorted_ssn": sorted_ssn, "stub_ssn": stub_ssn}
                                for name, sorted_ssn, stub_ssn in table.mismatches]),
        "conflicts": _limited([{"ssn": ssn, "kept": kept, "dropped": dropped}
                               for ssn, kept, dropped in table.conflicts]),
        "ssns": ctx.page(entries, args["offset"], args["limit"]),
    }
    return ToolResult(data, warnings=warnings)


# ---------------------------------------------------------------------------
# resolve_syscalls / list_builds
# ---------------------------------------------------------------------------

def _builds_listing(builds: Sequence[str]) -> Dict[str, Any]:
    return {"build_count": len(builds), "builds": list(builds[:MAX_BUILDS_LISTED])}


def _resolve_syscalls(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    if not args["ssns"] and not args["names"]:
        raise InputError("pass at least one SSN in ssns or one syscall name in names")
    ssns = []
    for index, value in enumerate(args["ssns"]):
        number = parse_address(value, f"ssns[{index}]")
        if number > MAX_SSN:
            raise InputError(f"ssns[{index}] is {number:#x}; SSNs are 16-bit numbers (at most {MAX_SSN:#x})")
        ssns.append(number)
    core = _Core(ctx)
    binary = ctx.binary
    db, source = _table_database(core, binary, "path")
    numbering = args["numbering"]
    build = _build_filter(args)
    selected = db.builds(numbering) if build is None else db.match_builds(build, numbering)
    if not selected:
        known = ", ".join(db.builds(numbering)) or "none"
        what = f"matches build {build!r}" if build is not None else "exists"
        raise InputError(f"no {numbering} SSN table {what} in {binary.name}; known {numbering} builds: {known}")
    ssn_rows = []
    for ssn in ssns:
        resolution = db.resolve(ssn, arch=numbering, builds=selected)
        ssn_rows.append({
            "ssn": ssn,
            "name": resolution.names[0] if resolution.names else None,
            "names": [{"name": name, **_builds_listing(resolution.support[name])}
                      for name in resolution.names[:MAX_NAMES]],
            "names_total": len(resolution.names),
            "agreement": round(resolution.agreement, 4),
            "builds_considered": resolution.considered,
        })
    name_rows = []
    for name in args["names"]:
        found = db.ssns_for(name, build, numbering)
        grouped: Dict[int, List[str]] = {}
        for build_id in selected:
            if build_id in found:
                grouped.setdefault(found[build_id], []).append(build_id)
        listed = sorted(grouped.items())
        name_rows.append({
            "name": name,
            "canonical_name": core.ssn_table.canonical_name(name),
            "ssns": [{"ssn": ssn, **_builds_listing(builds)} for ssn, builds in listed[:MAX_NAMES]],
            "ssns_total": len(listed),
        })
    unknown = [row["ssn"] for row in ssn_rows if not row["names_total"]]
    if unknown:
        ctx.warn(f"{len(unknown)} SSNs are not defined by any selected {numbering} build of {binary.name}")
    missing = [row["name"] for row in name_rows if not row["ssns"]]
    if missing:
        ctx.warn(f"{len(missing)} names are not system calls of any selected {numbering} build of {binary.name}")
    return {
        "file": {"name": binary.name, "format": binary.format},
        "numbering": numbering,
        "database": _database_summary(db, build, selected, [source]),
        "ssns": ssn_rows,
        "names": name_rows,
    }


def _list_builds(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    binary = ctx.binary
    db, source = _table_database(core, binary, "path")
    numbering = args.get("numbering")
    rows = []
    for build_id in db.builds(numbering):
        info = db.info(build_id)
        rows.append({"build_id": build_id, "numbering": info.arch, "entries": len(db[build_id]),
                     "source": info.source or None})
    arches = [numbering] if numbering is not None else list(core.ssn_table.TABLE_ARCHES)
    return {
        "file": {"name": binary.name, "format": binary.format},
        "source": source,
        "numbering": numbering,
        "total_builds": len(db),
        "entries": db.entry_count,
        "ambiguous_ssns": {arch: len(db.ambiguities(arch)) for arch in arches},
        "builds": ctx.page(rows, args["offset"], args["limit"]),
    }


# ---------------------------------------------------------------------------
# tool definitions
# ---------------------------------------------------------------------------

_BUILD_ARGUMENT = {
    "type": "string",
    "maxLength": MAX_BUILD_QUERY,
    "description": "Resolve names only against these builds of the SSN table: an exact build id "
    "(10.0.26100.9818-x64), a version prefix (10.0.26100), a full version, a build number (26100) or "
    "build.revision (26100.9818). Default: every build. See syscall-resolver.list_builds.",
}
_TABLE_PATH_ARGUMENT = dict(
    PATH_SCHEMA,
    description="The SSN table that names the SSNs: the target system's ntdll.dll or win32u.dll, or an SSN "
    "database file (JSON, optionally gzip-compressed). The plugin bundles no SSN table, so without it SSNs are "
    "reported without names. Absolute path inside BN_ORCH_ALLOWED_ROOTS.",
)
_SSN_SOURCE_PATH = dict(
    PATH_SCHEMA,
    description="The SSN table to query: the target system's ntdll.dll or win32u.dll (one build), or an SSN "
    "database file (JSON, optionally gzip-compressed; any number of builds). The plugin bundles no SSN table. "
    "Absolute path inside BN_ORCH_ALLOWED_ROOTS.",
)
_SCAN_OPTIONS = {
    "build": _BUILD_ARGUMENT,
    "min_confidence": {"type": "number", "minimum": 0, "maximum": 1, "default": 0.0,
                       "description": "Drop findings below this confidence (0..1, default 0: keep all)."},
    "recover_hooked": {"type": "boolean", "default": True,
                       "description": "Infer the SSNs of inline-hooked x64 stubs from clean neighbours (default true)."},
    "find_resolvers": {"type": "boolean", "default": True,
                       "description": "Report Hell's Gate-style SSN resolver code (x64; default true)."},
    "ssn_table_path": _TABLE_PATH_ARGUMENT,
    "offset": offset_schema("Index of the first finding to return."),
    "limit": limit_schema(100, 1000, "Most findings to return (default 100)."),
}

_SCAN_DESCRIPTION_TAIL = (
    "Each finding has its address, kind (direct, indirect, hooked, dynamic, hells_gate, sysenter, int2e, wow64), "
    "SSN, candidate names (from ssn_table_path: the plugin bundles no SSN table) with a heuristic confidence, "
    "the matched bytes and the plugin's annotation line; plus a summary by kind and the SSN table used. Findings "
    "are paginated."
)

TOOLS = [
    define_tool(
        name="syscall-resolver.scan",
        title="Find Windows syscall stubs in a file",
        description=(
            "Find Windows system-call stubs in a PE file or a raw code blob and name their SSNs: direct and "
            "indirect syscalls, inline-hooked ntdll stubs, run-time SSNs (SysWhispers, Hell's Gate) and SSN "
            "resolver code, for x64, x86 and WoW64. In a PE file the executable sections are scanned at their "
            "virtual addresses, as the plugin does in a Binary Ninja view. " + _SCAN_DESCRIPTION_TAIL
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "arch": {"type": "string", "enum": ARCH_VALUES,
                         "description": "Code architecture. Default for a PE file: its machine (x64 or x86); "
                         "required for a raw code blob."},
                "base": address_schema("Address of the image (PE) or of the first byte (raw blob). Default: the "
                                       "PE image base, or 0 for a raw blob."),
                "mapped": {"type": "boolean", "default": False,
                           "description": "The PE file is a memory image (file offset == RVA), such as a dump of "
                           "a loaded module (default false)."},
                "executable_only": {"type": "boolean", "default": True,
                                    "description": "Scan only executable PE sections; false scans every section "
                                    "(default true)."},
                **_SCAN_OPTIONS,
            },
            ["path"],
        ),
        impl=_scan_file,
        data_schema=SCAN_DATA_SCHEMA,
    ),
    define_tool(
        name="syscall-resolver.scan_regions",
        title="Find Windows syscall stubs in view bytes",
        description=(
            "Find Windows system-call stubs in bytes read from a Binary Ninja view (for example the address "
            "ranges of one function, or a view whose bytes differ from the file: unpacked, patched or a memory "
            "dump) and name their SSNs, exactly as the plugin's 'scan this function' command. The bytes are "
            "only pattern-matched; nothing is disassembled or lifted. " + _SCAN_DESCRIPTION_TAIL
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_binary_info", "function_at", "bn_cfg", "bn_bytes_at", "hexdump_address"],
        input_schema=object_schema(
            {
                "analysis": object_schema(
                    {
                        "arch": {"type": "string", "enum": ["x64", "x86", "x86_64"],
                                 "description": "Architecture of the code: the view's or function's architecture "
                                 "from bn_binary_info / function_at (Binary Ninja's x86_64 is x64)."},
                        "regions": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": MAX_BN_REGIONS,
                            "description": "Byte ranges of the view to scan, each {address, data_hex}: for a "
                            "function, its address ranges (function_at / bn_cfg basic blocks merged into ranges), "
                            "each read with bn_bytes_at (or hexdump_address). Read whole ranges: a stub cut at a "
                            "range edge is not recognised.",
                            "items": object_schema(
                                {
                                    "address": address_schema("Virtual address of the first byte."),
                                    "data_hex": dict(
                                        hex_bytes_schema("The bytes at address, from bn_bytes_at, two hex digits "
                                                         "per byte.", MAX_BN_REGION_BYTES),
                                        minLength=2,
                                    ),
                                },
                                ["address", "data_hex"],
                            ),
                        },
                    },
                    ["arch", "regions"],
                    description="Bytes and architecture read from a Binary Ninja view.",
                ),
                **_SCAN_OPTIONS,
            },
            ["analysis"],
        ),
        impl=_scan_supplied,
        data_schema=SCAN_REGIONS_DATA_SCHEMA,
    ),
    define_tool(
        name="syscall-resolver.parse_ssn_table",
        title="Extract the SSN table of a syscall DLL",
        description=(
            "Extract the system service number table of ntdll.dll or win32u.dll (x64, x86 or WoW64) from its "
            "bytes: SSNs decoded from the Nt*/Zw* export stubs, cross-checked against the address order of the "
            "Zw* exports. Returns the build id, numbering, method, stub statistics, disagreements and the "
            "{ssn, name} table (paginated); pass the same file as ssn_table_path to the scans, or as path to "
            "resolve_syscalls. A file that is not a syscall DLL yields syscall_table_found = false."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "mapped": {"type": "boolean", "default": False,
                           "description": "The file is a memory image (file offset == RVA), such as a dump of "
                           "a loaded ntdll (default false)."},
                "offset": offset_schema("Index of the first SSN entry to return."),
                "limit": limit_schema(200, 1000, "Most SSN entries to return (default 200)."),
            },
            ["path"],
        ),
        impl=_parse_ssn_table,
        data_schema=SSN_TABLE_DATA_SCHEMA,
    ),
    define_tool(
        name="syscall-resolver.resolve_syscalls",
        title="Resolve SSNs and syscall names",
        description=(
            "Look up system service numbers in an SSN table file (the target's ntdll.dll / win32u.dll, or an SSN "
            "database file; the plugin bundles none): the names each SSN has in the selected builds (with the "
            "builds that agree), and the SSNs each Nt*/Zw* name has. Returns one row per requested SSN and per "
            "requested name."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": _SSN_SOURCE_PATH,
                "ssns": {
                    "type": "array",
                    "maxItems": MAX_QUERY_SSNS,
                    "default": [],
                    "description": "SSNs to name, as integers or 0x hex strings (0..0xffff).",
                    "items": address_schema("One SSN."),
                },
                "names": {
                    "type": "array",
                    "maxItems": MAX_QUERY_NAMES,
                    "default": [],
                    "description": "Syscall names whose SSNs to list (NtClose and ZwClose are equivalent).",
                    "items": dict(SYSCALL_NAME, description="One syscall name."),
                },
                "numbering": {"type": "string", "enum": NUMBERING_VALUES, "default": "x64",
                              "description": "SSN numbering: x64 (64-bit Windows, default), wow64 (32-bit code on "
                              "64-bit Windows) or x86 (native 32-bit Windows)."},
                "build": _BUILD_ARGUMENT,
            },
            ["path"],
        ),
        impl=_resolve_syscalls,
        data_schema=RESOLVE_DATA_SCHEMA,
    ),
    define_tool(
        name="syscall-resolver.list_builds",
        title="List the builds in an SSN table file",
        description=(
            "List the Windows builds in an SSN table file (an SSN database file, or the one build of an ntdll.dll / "
            "win32u.dll; the plugin bundles none): build id, numbering, entry count and source, plus how many SSNs "
            "have different names across builds. Use the ids as the build filter of the other tools."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": _SSN_SOURCE_PATH,
                "numbering": {"type": "string", "enum": NUMBERING_VALUES,
                              "description": "Only builds of this numbering (x64, wow64 or x86); default: all."},
                "offset": offset_schema("Index of the first build to return."),
                "limit": limit_schema(100, 1000, "Most builds to return (default 100)."),
            },
            ["path"],
        ),
        impl=_list_builds,
        data_schema=LIST_BUILDS_DATA_SCHEMA,
    ),
]
