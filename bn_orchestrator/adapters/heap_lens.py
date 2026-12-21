"""Adapter for the heap-lens plugin (Heap Lens): glibc ptmalloc heap analysis of memory snapshots.

The Heap Lens core decodes the glibc heap from *memory*: chunk headers, the
``malloc_state`` arenas, the tcache and every free list, and reports where
they disagree the way glibc's own integrity checks would.  Inside Binary
Ninja the plugin reads that memory from a view (a core dump, a debugger view
or a raw memory dump) through ``BinaryView.read`` and looks up the
``main_arena``/``mp_``/``global_max_fast`` symbols and the libc banner.

The adapter feeds the same core entry points with equivalent data:

* ``raw_bytes`` tools read a memory snapshot file through the secure loader
  and map it at caller-given addresses (``base`` or ``segments``); symbols
  are caller-given addresses, and the glibc version comes from the libc
  banner or ``libc-2.NN.so`` name found in the file, exactly as the plugin
  searches its view.
* ``heap-lens.scan_memory`` (``bn_analysis``) takes memory that a Binary
  Ninja session read (a debugger or a core-dump view), plus its symbols and
  strings, and runs the identical analysis on it.
* ``heap-lens.decode_pointer`` (``none``) computes glibc safe-linking.

Nothing here disassembles or lifts code: the core never needs IL.  An
executable image on disk (PE, Mach-O) is not a memory snapshot of a glibc
process and is refused.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ..errors import AnalysisError, InputError, LimitExceededError, UnsupportedBinaryError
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
    hex_bytes_schema,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
    parse_hex_bytes,
)

PLUGIN_ID = "heap-lens"
PACKAGE = "heap_lens"

MAX_ADDRESS = (1 << 64) - 1
#: Snapshot formats a glibc process memory snapshot can have: a raw dump (any bytes) or an ELF core dump.
SNAPSHOT_FORMATS = ("raw", "elf")
MAX_SEGMENTS = 256
MAX_MEMORY_REGIONS = 256
MAX_REGION_BYTES = 1 << 20  # per relayed region (bn_dbg_mem reads at most 64 KiB per call)
MAX_RELAYED_BYTES = 8 << 20  # all relayed regions of one call
#: Bytes that 'segments' may map beyond the file size in all (file ranges mapped more than once); every
#: segment is a copy kept by the core Memory, so overlapping ranges would otherwise multiply the file in memory.
MAX_REMAPPED_BYTES = 8 << 20
MAX_SYMBOLS = 64
MAX_STRINGS = 4096
MAX_STRING_CHARS = 4096
MAX_VERSION_HITS = 8  # heap_lens.bn_adapter.MAX_VERSION_HITS: banner candidates examined per marker
VERSION_WINDOW = 256  # heap_lens.bn_adapter.detect_glibc_version reads 256 bytes at each candidate
#: Core and format bounds of the lists in ``data``.
MAX_FREE_LISTS = 1024 + 10 + 127  # tcache bins (TCACHE_BINS_LIMIT) + fastbins + bins 1..127
MAX_CHAIN_SHOWN = 64
MAX_RING = 1024  # heap_lens.core.arena.arena_ring default max_arenas
MAX_HEAP_REGIONS = 256
MAX_NOTES = 100
MAX_ARENAS = 256
SYMBOL_NAMES = {"main_arena": "main_arena", "mp_": "mp_", "global_max_fast": "global_max_fast"}
#: heap_lens.core.analysis treats fewer self-linked empty bins than this as no evidence of a malloc_state layout.
MIN_LAYOUT_SCORE = 4
#: Free-list walk statuses (heap_lens.core.bins STATUS_UNMAPPED / STATUS_CYCLE) that random bytes produce.
BAD_LIST_STATUSES = ("unmapped", "cycle")
#: Status of a heap walk / free list / arena ring the core stopped at its limit (heap_lens.core STATUS_LIMIT etc.).
LIMIT_STATUS = "limit"
#: glibc releases whose structure layouts the core models (heap_lens.bn_adapter.SUPPORTED_GLIBC).
MODELLED_GLIBC = ((2, 17), (2, 44))

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
}
STATE_KINDS = ("in_use", "free", "top", "fencepost", "mmapped", "unknown")

# Closed value sets the core emits, mirrored here so the output schema is self-describing (the adapter never
# imports the core at module load, so these are kept in step with the named core constants by hand).
#: Free-list walk statuses (heap_lens.core.bins STATUS_*): ok = the whole list was walked; cycle = it loops
#: back on itself; unmapped = a link points to unreadable memory; null_link = a NULL link inside a circular
#: bin; limit = the walk stopped at the max_chain budget.
FREE_LIST_STATUSES = ("ok", "cycle", "unmapped", "null_link", "limit")
#: Free-list kinds (heap_lens.core.bins KIND_*).
FREE_LIST_KINDS = ("fastbin", "tcache", "unsorted", "smallbin", "largebin", "bin")
#: Heap-walk statuses (heap_lens.core.chunk WALK_*): where a sequential chunk walk ended. null when no heap
#: was walked.
HEAP_WALK_STATUSES = ("top", "end", "fencepost", "truncated", "invalid_size", "misaligned_size", "overflow",
                      "limit", "unmapped")
#: Arena next-ring walk statuses (heap_lens.core.arena RING_*).
RING_STATUSES = ("ok", "null", "unreadable", "cycle", "limit")
#: Arena kinds (heap_lens.core.checks ARENA_MAIN / ARENA_THREAD); null when the arena could not be read and no
#: main_arena symbol told the two apart.
ARENA_KINDS = ("main", "thread")
#: tcache count-array kind (heap_lens.core.bins TcacheState.count_kind): counts[] before glibc 2.42, num_slots[]
#: from 2.42.
TCACHE_COUNT_KINDS = ("counts", "num_slots")
#: Chunk size-field flag names (heap_lens.core.params FLAG_BITS), in fixed order.
CHUNK_FLAG_NAMES = ("PREV_INUSE", "IS_MMAPPED", "NON_MAIN_ARENA")
#: Every integrity-issue kind: heap_lens.core.checks.CHECK_KINDS followed by heap_lens.core.analysis.ANALYSIS_KINDS.
ISSUE_KINDS = (
    # checks.CHECK_KINDS
    "invalid_size", "misaligned_size", "misaligned_chunk", "prev_inuse_mismatch", "prev_size_mismatch",
    "adjacent_free_chunks", "double_free", "corrupted_fd", "corrupted_bk", "corrupted_fd_nextsize",
    "corrupted_bk_nextsize", "bin_size_mismatch", "largebin_order", "tcache_order", "tcache_count_mismatch",
    "tcache_count_exceeded", "non_main_arena_mismatch", "mmapped_in_arena", "chain_limit", "orphan_bin_entry",
    # analysis.ANALYSIS_KINDS
    "arena_unreadable", "tcache_unreadable", "heap_unmapped", "heap_truncated", "chunk_overflow", "chunk_limit",
    "corrupted_region", "top_not_reached", "top_outside_heap", "corrupted_top_size", "top_end_misaligned",
    "tcache_key_mismatch", "arena_inconsistent", "heap_info_unreadable", "heap_info_mismatch", "heap_info_cycle",
)

#: Small reusable field schemas for the data schemas below.
BOOL = {"type": "boolean"}
NULLABLE_BOOL = {"type": ["boolean", "null"]}
NONNEG_INT = {"type": "integer", "minimum": 0}
NULLABLE_NONNEG_INT = {"type": ["integer", "null"], "minimum": 0}
NULLABLE_STR = {"type": ["string", "null"]}


# ---------------------------------------------------------------------------
# argument schemas
# ---------------------------------------------------------------------------

def _int_schema(lo: int, hi: int, description: str, default: Optional[int] = None) -> Dict[str, Any]:
    schema: Dict[str, Any] = {"type": "integer", "minimum": lo, "maximum": hi, "description": description}
    if default is not None:
        schema["default"] = default
    return schema


SEGMENTS_SCHEMA = {
    "type": "array",
    "minItems": 1,
    "maxItems": MAX_SEGMENTS,
    "description": (
        "How parts of the file map to addresses of the snapshotted process, one {address, file_offset, size} per "
        "memory range (for an ELF core dump: its PT_LOAD program headers, or Binary Ninja's list_segments of the "
        "same file). When omitted, the whole file is mapped at 'base'."
    ),
    "items": object_schema(
        {
            "address": address_schema("Virtual address of the first byte of the range."),
            "file_offset": {"type": "integer", "minimum": 0, "description": "Offset of the range in the file."},
            "size": {"type": "integer", "minimum": 1, "description": "Length of the range in bytes."},
        },
        ["address", "file_offset", "size"],
    ),
}

MAPPING_ARGS: Dict[str, Dict[str, Any]] = {
    "path": dict(PATH_SCHEMA, description=(
        "Absolute path of a memory snapshot of a Linux glibc process: a raw dump of its heap mapping (for example "
        "written with gdb 'dump memory' or read from /proc/<pid>/mem), or an ELF core dump together with 'segments'. "
        "It must lie inside BN_ORCH_ALLOWED_ROOTS.")),
    "base": address_schema("Address at which file offset 0 is mapped when 'segments' is not given (default 0)."),
    "segments": SEGMENTS_SCHEMA,
}

TARGET_ARGS: Dict[str, Dict[str, Any]] = {
    "glibc_version": {
        "type": "string",
        "pattern": r"^2\.[0-9]{1,3}$",
        "maxLength": 5,
        "description": (
            "glibc version of the target, such as 2.35 (2.17 to 2.44 are modelled). Default: the version in a libc "
            "banner or libc-2.NN.so name found in the data, else 2.35, which the analysis may correct from the "
            "arena and tcache layouts."
        ),
    },
    "malloc_alignment": {
        "type": "integer",
        "enum": [0, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096],
        "default": 0,
        "description": (
            "MALLOC_ALIGNMENT; 0 (default) means twice the pointer size. i386, 32-bit PowerPC and RV32 targets with "
            "glibc 2.26+ use 16."
        ),
    },
    "safe_linking": {
        "type": "string",
        "enum": ["auto", "on", "off"],
        "default": "auto",
        "description": "Safe-linking of tcache/fastbin links: auto (default) infers it from the free lists.",
    },
}

LIMIT_ARGS: Dict[str, Dict[str, Any]] = {
    "max_chunks": _int_schema(1, 1_000_000, "Most chunks walked (default 100000).", 100_000),
    "max_chain": _int_schema(1, 1_000_000, "Most entries followed per free list (default 100000).", 100_000),
    "tcache_bins": _int_schema(1, 1024, "Number of tcache bins; default: by glibc version and the tcache chunk size."),
    "tcache_count": _int_schema(1, 65535, "mp_.tcache_count; default: mp_ when given, else the glibc default."),
    "page_size": _int_schema(4096, 1 << 30, "Page size, a power of two (default 4096).", 4096),
    "heap_max_size": _int_schema(
        1 << 16, 1 << 40, "HEAP_MAX_SIZE of thread heaps, a power of two; default: by pointer size."),
}

ARCH_ARGS: Dict[str, Dict[str, Any]] = {
    "ptrsize": {"type": "integer", "enum": [4, 8], "default": 8,
                "description": "Pointer size of the target process in bytes: 8 (default) or 4."},
    "endian": {"type": "string", "enum": ["little", "big"], "default": "little",
               "description": "Byte order of the target process (default little)."},
    "architecture": {"type": "string", "maxLength": 64, "description": (
        "Architecture name of the target, such as x86_64, x86, ppc or rv32gc (as Binary Ninja names it). Only "
        "used for the default MALLOC_ALIGNMENT of 32-bit targets: 16 for i386 and 32-bit PowerPC with glibc 2.26+ "
        "and for RV32, else twice the pointer size.")},
}

ADDRESS_ARGS: Dict[str, Dict[str, Any]] = {
    "heap_start": address_schema(
        "First chunk of the heap (the start of the [heap] mapping), or the heap_info at the start of a thread heap."),
    "arena_address": address_schema(
        "The malloc_state that owns the heap; default: heap_info.ar_ptr for a thread heap, else main_arena."),
    "tcache_address": address_schema(
        "The tcache_perthread_struct (user pointer); default: found among the heap's chunks."),
    "discover": {"type": "boolean", "default": False,
                 "description": "Locate and walk the heap of the arena when no heap_start is given."},
}

RAW_SYMBOL_ARGS: Dict[str, Dict[str, Any]] = {
    "main_arena": address_schema("Address of the main_arena symbol of libc, if known (tells main and thread arenas apart)."),
    "mp_address": address_schema("Address of libc's mp_ (struct malloc_par): sbrk_base and tcache_count."),
    "global_max_fast_address": address_schema("Address of libc's global_max_fast variable."),
}


# ---------------------------------------------------------------------------
# data schemas
# ---------------------------------------------------------------------------

TARGET_SCHEMA = {
    "type": "object",
    "required": ["ptrsize", "endian", "glibc_version", "glibc_source", "requested_glibc_version",
                 "malloc_alignment", "minsize", "safe_linking", "safe_linking_source"],
    "properties": {
        "ptrsize": {"enum": [4, 8], "description": "Pointer size of the target in bytes."},
        "endian": {"enum": ["little", "big"], "description": "Byte order of the target."},
        "glibc_version": {"type": "string", "description": "glibc version the analysis used, e.g. '2.35' (may "
                          "differ from the requested one when the layout or tcache checks corrected it)."},
        "glibc_source": {"type": ["string", "null"], "description": "Where that glibc version came from (a "
                         "setting, a version string in the data, or a layout correction); null when unknown."},
        "requested_glibc_version": {"type": "string", "description": "The glibc version requested before any "
                                    "correction, e.g. '2.35'."},
        "malloc_alignment": {"type": "integer", "minimum": 0, "description": "MALLOC_ALIGNMENT in bytes."},
        "minsize": {"type": "integer", "minimum": 0, "description": "MINSIZE: the smallest chunk size in bytes."},
        "safe_linking": {"type": ["boolean", "null"], "description": "Whether tcache/fastbin links are "
                         "safe-linked (glibc 2.32+); null when not determined."},
        "safe_linking_source": {"type": ["string", "null"], "description": "How safe-linking was decided (a "
                                "setting, inferred from the free lists, or the glibc version); null when not "
                                "determined."},
    },
}

ISSUE_SCHEMA = {
    "type": "object",
    "required": ["severity", "kind", "address", "detail"],
    "properties": {
        "severity": {"enum": ["error", "warning"], "description": "Whether the finding is an error or a warning."},
        "kind": {"enum": list(ISSUE_KINDS),
                 "description": "The integrity-check kind, in the spirit of glibc's own malloc_printerr checks "
                 "(for example double_free, corrupted_fd, tcache_count_mismatch, arena_unreadable, "
                 "heap_unmapped)."},
        "address": dict(HEX_OR_NULL, description="Address the finding concerns, as a hex string; null when it is "
                        "not tied to an address."),
        "detail": {"type": "string", "description": "Human-readable explanation of the finding."},
    },
}

#: The scan_arenas issues page carries the same fields plus the arena each issue belongs to.
ARENA_ISSUE_SCHEMA = {
    "type": "object",
    "required": ["severity", "kind", "address", "detail", "arena"],
    "properties": {
        **ISSUE_SCHEMA["properties"],
        "arena": dict(HEX_OR_NULL, description="Address of the arena this issue belongs to, as a hex string; "
                      "null when unknown."),
    },
}

FREE_LIST_SCHEMA = {
    "type": "object",
    "required": ["label", "kind", "index", "size_class", "status", "count", "expected_count", "count_field",
                 "head", "chunks", "chunks_truncated", "bad_value", "bk_errors", "nextsize_errors", "safe_linking"],
    "properties": {
        "label": {"type": "string", "description": "Human-readable bin name, e.g. 'tcache[3]', 'fastbin[0]' or "
                  "'unsorted'."},
        "kind": {"enum": list(FREE_LIST_KINDS), "description": "The kind of free list this row describes."},
        "index": dict(NULLABLE_NONNEG_INT, description="The bin index within its kind; null when the list has no "
                      "index (the unsorted bin)."),
        "size_class": dict(NULLABLE_STR, description="The chunk sizes this list holds, e.g. '0x20', '0x400-0x430' "
                           "or 'any'; null when it has no fixed size class."),
        "status": {"enum": list(FREE_LIST_STATUSES), "description": "How the walk of this list ended."},
        "count": dict(NONNEG_INT, description="Number of entries actually walked."),
        "expected_count": dict(NULLABLE_NONNEG_INT, description="List length the tcache struct implies (counts[i] "
                               "or tcache_count minus num_slots[i]); null when not a counted list."),
        "count_field": dict(NULLABLE_NONNEG_INT, description="The raw counts[i] / num_slots[i] value; null when "
                            "not a counted list."),
        "head": dict(HEX_OR_NULL, description="Address of the list head, as a hex string; null when unknown."),
        "chunks": {"type": "array", "maxItems": MAX_CHAIN_SHOWN, "items": HEX,
                   "description": "The first chunk addresses (hex strings) of the list, in walk order."},
        "chunks_truncated": dict(BOOL, description="True when the list has more entries than are listed in "
                                 "'chunks'."),
        "bad_value": dict(HEX_OR_NULL, description="The offending pointer when the walk did not end cleanly, as a "
                          "hex string; null when status is ok."),
        "bk_errors": dict(NONNEG_INT, description="Number of bad bk links found (doubly linked bins)."),
        "nextsize_errors": dict(NONNEG_INT, description="Number of fd_nextsize/bk_nextsize skip-list problems "
                                "(large bins)."),
        "safe_linking": dict(BOOL, description="Whether this list's links were read as safe-linked."),
    },
}

#: malloc_state summary returned by scan / scan_memory (null when no arena was found).
ARENA_SCHEMA = {
    "type": ["object", "null"],
    "required": ["address", "kind", "source", "readable", "initialized", "top", "last_remainder", "next", "flags",
                 "contiguous", "have_fastchunks", "attached_threads", "system_mem", "max_system_mem", "ring",
                 "ring_status", "layout_score"],
    "properties": {
        "address": dict(HEX, description="Address of the malloc_state, as a hex string."),
        "kind": {"enum": ["main", "thread", None], "description": "main or thread arena; null when the kind could "
                 "not be determined."},
        "source": dict(NULLABLE_STR, description="How the arena was chosen (given, main_arena, or a heap_info "
                       "pointer); null when not applicable."),
        "readable": dict(BOOL, description="Whether the malloc_state bytes could be read."),
        "initialized": dict(BOOL, description="Whether malloc_init_state has run on the arena (it has allocated)."),
        "top": dict(HEX_OR_NULL, description="The top chunk, as a hex string; null when the arena is unreadable."),
        "last_remainder": dict(HEX_OR_NULL, description="The last split remainder, as a hex string; null when "
                               "unreadable."),
        "next": dict(HEX_OR_NULL, description="The next arena in the ring, as a hex string; null when unreadable."),
        "flags": dict(HEX_OR_NULL, description="The arena flags word, as a hex string; null when unreadable."),
        "contiguous": dict(NULLABLE_BOOL, description="Whether the arena is contiguous; null when unreadable."),
        "have_fastchunks": dict(NULLABLE_NONNEG_INT, description="The have_fastchunks flag value (glibc 2.27 to "
                                "2.42); null when the field or the arena is absent."),
        "attached_threads": dict(HEX_OR_NULL, description="The attached_threads count, as a hex string; null when "
                                 "absent."),
        "system_mem": dict(HEX_OR_NULL, description="Bytes obtained from the system, as a hex string; null when "
                           "unreadable."),
        "max_system_mem": dict(HEX_OR_NULL, description="The largest system_mem so far, as a hex string; null "
                               "when unreadable."),
        "ring": {"type": "array", "maxItems": MAX_RING, "items": HEX,
                 "description": "The arena next ring starting at this arena, as hex strings."},
        "ring_status": {"enum": [*RING_STATUSES, None], "description": "How the next ring walk ended; null when "
                        "no ring was walked."},
        "layout_score": dict(NULLABLE_NONNEG_INT, description="Self-linked empty bins found by the layout check "
                             "(higher is stronger evidence of a real malloc_state); null when not checked."),
    },
}

#: tcache_perthread_struct summary returned by scan / scan_memory (null when no tcache was found).
TCACHE_SCHEMA = {
    "type": ["object", "null"],
    "required": ["address", "readable", "bins", "count_kind", "tcache_count", "tcache_count_source", "key"],
    "properties": {
        "address": dict(HEX, description="Address of the tcache_perthread_struct (a user pointer), as a hex string."),
        "readable": dict(BOOL, description="Whether the struct could be read."),
        "bins": dict(NULLABLE_NONNEG_INT, description="Number of tcache bins; null when the struct is unreadable."),
        "count_kind": {"enum": [*TCACHE_COUNT_KINDS, None], "description": "Which count array the struct holds; "
                       "null when unreadable."},
        "tcache_count": dict(NULLABLE_NONNEG_INT, description="mp_.tcache_count (the per-bin fill limit); null "
                             "when unknown."),
        "tcache_count_source": dict(NULLABLE_STR, description="Where tcache_count came from; null when unknown."),
        "key": dict(HEX_OR_NULL, description="The tcache key value entries should carry, as a hex string; null "
                    "when unknown."),
    },
}

#: mp_ (struct malloc_par) summary returned by scan / scan_memory (null when mp_ was not read).
MP_SCHEMA = {
    "type": ["object", "null"],
    "required": ["address", "values"],
    "properties": {
        "address": dict(HEX, description="Address of mp_, as a hex string."),
        "values": {"type": "object", "additionalProperties": dict(HEX_OR_NULL),
                   "description": "The mp_ fields read (such as sbrk_base and tcache_count), each as a hex string "
                   "or null when that field was not read."},
    },
}

MEMORY_SCHEMA = {
    "type": "object",
    "required": ["regions", "mapped_bytes"],
    "properties": {
        "regions": {
            "type": "array",
            "maxItems": MAX_MEMORY_REGIONS,
            "items": {
                "type": "object",
                "required": ["start", "end"],
                "properties": {
                    "start": dict(HEX_OR_NULL, description="First address of the mapped range, as a hex string."),
                    "end": dict(HEX_OR_NULL, description="One past the last address, as a hex string; null at 2**64."),
                },
            },
            "description": "The mapped address ranges of the snapshot.",
        },
        "mapped_bytes": dict(NONNEG_INT, description="Total number of mapped bytes."),
    },
}

HEAP_SCHEMA = {
    "type": "object",
    "required": ["start", "regions", "walk_status", "walk_detail", "chunk_count"],
    "properties": {
        "start": dict(HEX_OR_NULL, description="First chunk of the walked heap, as a hex string; null when none."),
        "regions": {
            "type": "array",
            "maxItems": MAX_HEAP_REGIONS,
            "items": {
                "type": "object",
                "required": ["start", "end", "source", "heap_info"],
                "properties": {
                    "start": dict(HEX_OR_NULL, description="First address of the region, as a hex string."),
                    "end": dict(HEX_OR_NULL, description="End of the region, as a hex string; null when open-ended."),
                    "source": dict(NULLABLE_STR, description="How the region was found; null when unspecified."),
                    "heap_info": dict(HEX_OR_NULL, description="Address of the region's heap_info (thread heaps), "
                                      "as a hex string; null for the main heap."),
                },
            },
            "description": "The heap regions that were walked.",
        },
        "walk_status": {"enum": [*HEAP_WALK_STATUSES, None], "description": "How the chunk walk ended; null when "
                        "no heap was walked."},
        "walk_detail": dict(NULLABLE_STR, description="Human-readable reason the walk ended; null when no walk."),
        "chunk_count": dict(NONNEG_INT, description="Number of chunks walked."),
    },
}

SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["target", "memory", "heap", "arena", "tcache", "mp", "global_max_fast", "chunk_states",
                 "free_lists", "counts", "notes", "issues"],
    "properties": {
        "target": TARGET_SCHEMA,
        "memory": MEMORY_SCHEMA,
        "heap": HEAP_SCHEMA,
        "arena": ARENA_SCHEMA,
        "tcache": TCACHE_SCHEMA,
        "mp": MP_SCHEMA,
        "global_max_fast": HEX_OR_NULL,
        "chunk_states": {
            "type": "object",
            "required": list(STATE_KINDS),
            "properties": {kind: dict(NONNEG_INT, description=f"Number of chunks in state '{kind}'.")
                           for kind in STATE_KINDS},
            "description": "Count of chunks per state.",
        },
        "free_lists": {"type": "array", "maxItems": MAX_FREE_LISTS, "items": FREE_LIST_SCHEMA},
        "counts": {
            "type": "object",
            "required": ["errors", "warnings", "issues", "free_lists"],
            "properties": {
                "errors": dict(NONNEG_INT, description="Number of error-severity issues."),
                "warnings": dict(NONNEG_INT, description="Number of warning-severity issues."),
                "issues": dict(NONNEG_INT, description="Total number of issues."),
                "free_lists": dict(NONNEG_INT, description="Number of walked free lists."),
            },
        },
        "notes": {"type": "array", "maxItems": MAX_NOTES, "items": {"type": "string"},
                  "description": "Human-readable notes about how the analysis proceeded."},
        "issues": dict(PAGE, properties={"items": {"type": "array", "items": ISSUE_SCHEMA},
                                         "total": {"type": "integer", "minimum": 0}}),
    },
}

CHUNK_SCHEMA = {
    "type": "object",
    "required": ["address", "size", "prev_size", "flags", "user_pointer", "state", "state_kind", "free_lists",
                 "issues"],
    "properties": {
        "address": dict(HEX, description="Chunk header address, as a hex string."),
        "size": dict(HEX, description="Chunk size in bytes (flags stripped), as a hex string."),
        "prev_size": dict(HEX_OR_NULL, description="The prev_size field, as a hex string; null when unreadable."),
        "flags": {"type": "array", "maxItems": 3, "items": {"enum": list(CHUNK_FLAG_NAMES)},
                  "description": "The size-field flags set on this chunk."},
        "user_pointer": dict(HEX_OR_NULL, description="The user pointer (chunk2mem), as a hex string; null when "
                             "out of range."),
        "state": dict(NULLABLE_STR, description="Human-readable state, e.g. 'free (tcache[0])', 'in use', 'top'; "
                      "null when unknown."),
        "state_kind": {"enum": list(STATE_KINDS), "description": "The machine-readable state class."},
        "free_lists": {"type": "array", "items": {"type": "string"},
                       "description": "Labels of the free lists that hold this chunk (empty when none)."},
        "issues": {"type": "array", "items": {"enum": list(ISSUE_KINDS)},
                   "description": "Kinds of the issues reported at this chunk (empty when none)."},
    },
}

CHUNKS_DATA_SCHEMA = {
    "type": "object",
    "required": ["target", "heap_start", "arena", "walk_status", "walk_detail", "chunks"],
    "properties": {
        "target": TARGET_SCHEMA,
        "heap_start": dict(HEX_OR_NULL, description="First chunk of the walked heap, as a hex string; null when none."),
        "arena": dict(HEX_OR_NULL, description="The arena that owns the heap, as a hex string; null when none."),
        "walk_status": {"enum": [*HEAP_WALK_STATUSES, None], "description": "How the chunk walk ended; null when "
                        "no heap was walked."},
        "walk_detail": dict(NULLABLE_STR, description="Human-readable reason the walk ended; null when no walk."),
        "chunks": dict(PAGE, properties={"items": {"type": "array", "items": CHUNK_SCHEMA},
                                         "total": {"type": "integer", "minimum": 0}}),
    },
}

#: One per-arena summary row of scan_arenas.
ARENA_SUMMARY_SCHEMA = {
    "type": "object",
    "required": ["address", "kind", "source", "readable", "initialized", "top", "heap_start", "heap_regions",
                 "chunk_count", "walk_status", "free_lists", "tcache", "safe_linking", "errors", "warnings"],
    "properties": {
        "address": dict(HEX_OR_NULL, description="Address of the malloc_state, as a hex string."),
        "kind": {"enum": ["main", "thread", None], "description": "main or thread arena; null when undetermined."},
        "source": dict(NULLABLE_STR, description="Where this arena came from in the ring; null when unspecified."),
        "readable": dict(BOOL, description="Whether the malloc_state could be read."),
        "initialized": dict(BOOL, description="Whether the arena has allocated (malloc_init_state ran)."),
        "top": dict(HEX_OR_NULL, description="The top chunk, as a hex string; null when unreadable."),
        "heap_start": dict(HEX_OR_NULL, description="First chunk of this arena's heap, as a hex string; null when none."),
        "heap_regions": dict(NONNEG_INT, description="Number of heap regions located for this arena."),
        "chunk_count": dict(NONNEG_INT, description="Number of chunks walked in this arena."),
        "walk_status": {"enum": [*HEAP_WALK_STATUSES, None], "description": "How this arena's chunk walk ended; "
                        "null when none."},
        "free_lists": dict(NONNEG_INT, description="Number of walked free lists in this arena."),
        "tcache": dict(HEX_OR_NULL, description="The tcache of this arena, as a hex string; null when none."),
        "safe_linking": dict(BOOL, description="Whether this arena's links were read as safe-linked."),
        "errors": dict(NONNEG_INT, description="Error-severity issues in this arena."),
        "warnings": dict(NONNEG_INT, description="Warning-severity issues in this arena."),
    },
}

ARENAS_DATA_SCHEMA = {
    "type": "object",
    "required": ["target", "main_arena", "ring", "ring_status", "ring_detail", "arenas", "counts", "issues"],
    "properties": {
        "target": TARGET_SCHEMA,
        "main_arena": dict(HEX, description="The main_arena address, as a hex string."),
        "ring": {"type": "array", "maxItems": MAX_ARENAS, "items": HEX,
                 "description": "The arenas of the main_arena.next ring, as hex strings, in ring order."},
        "ring_status": {"enum": list(RING_STATUSES), "description": "How the next-ring walk ended."},
        "ring_detail": dict(NULLABLE_STR, description="Human-readable detail about the ring; null when none."),
        "arenas": {"type": "array", "maxItems": MAX_ARENAS, "items": ARENA_SUMMARY_SCHEMA,
                   "description": "One summary per analysed arena."},
        "counts": {
            "type": "object",
            "required": ["errors", "warnings", "issues", "arenas"],
            "properties": {
                "errors": dict(NONNEG_INT, description="Total error-severity issues across all arenas."),
                "warnings": dict(NONNEG_INT, description="Total warning-severity issues across all arenas."),
                "issues": dict(NONNEG_INT, description="Total issues across all arenas."),
                "arenas": dict(NONNEG_INT, description="Number of arenas analysed."),
            },
        },
        "issues": dict(PAGE, properties={"items": {"type": "array", "items": ARENA_ISSUE_SCHEMA},
                                         "total": {"type": "integer", "minimum": 0}}),
    },
}

#: One (bin label, size class) pair the decoded chunk's size maps to.
BIN_SCHEMA = {
    "type": "object",
    "required": ["label", "size_class"],
    "properties": {
        "label": {"type": "string", "description": "The bin name, e.g. 'tcache[3]', 'fastbin[0]' or 'smallbin[5]'."},
        "size_class": {"type": "string", "description": "The chunk sizes that bin holds, e.g. '0x20' or '0x400-0x430'."},
    },
}

#: The mapping an mmapped chunk's munmap_chunk() would release (null when the chunk is not mmapped).
MMAP_SCHEMA = {
    "type": ["object", "null"],
    "required": ["base", "size", "huge_page", "munmap_ok"],
    "properties": {
        "base": dict(HEX_OR_NULL, description="Mapping start, as a hex string; null when out of range."),
        "size": dict(HEX_OR_NULL, description="Mapping length in bytes, as a hex string; null when out of range."),
        "huge_page": dict(BOOL, description="Whether the mapping is a huge-page mapping (MMAP_HP)."),
        "munmap_ok": dict(NULLABLE_BOOL, description="Whether both are page aligned so free() would accept them; "
                          "null when not determined."),
    },
}

DECODE_CHUNK_DATA_SCHEMA = {
    "type": "object",
    "required": ["target", "requested", "as_user_pointer", "address", "prev_size", "size", "size_field", "flags",
                 "user_pointer", "user_data_size", "usable_size", "next_chunk", "free", "fd", "bk", "fd_revealed",
                 "fd_nextsize", "bk_nextsize", "bins", "mmap", "tcache_key_matches", "header_problems", "suggestion"],
    "properties": {
        "target": TARGET_SCHEMA,
        "requested": dict(HEX, description="The address the caller selected, as a hex string."),
        "as_user_pointer": dict(BOOL, description="Whether the address was treated as a user pointer."),
        "address": dict(HEX, description="The decoded chunk header address, as a hex string."),
        "prev_size": dict(HEX_OR_NULL, description="The prev_size field, as a hex string; null when unreadable."),
        "size": dict(HEX, description="Chunk size in bytes (flags stripped), as a hex string."),
        "size_field": dict(HEX_OR_NULL, description="The raw size field including flag bits, as a hex string."),
        "flags": {"type": "array", "maxItems": 3, "items": {"enum": list(CHUNK_FLAG_NAMES)},
                  "description": "The size-field flags set on this chunk."},
        "user_pointer": dict(HEX_OR_NULL, description="The user pointer (chunk2mem), as a hex string."),
        "user_data_size": dict(HEX_OR_NULL, description="Bytes between the user pointer and the next header, as a "
                               "hex string."),
        "usable_size": dict(HEX_OR_NULL, description="malloc_usable_size of the chunk, as a hex string."),
        "next_chunk": dict(HEX_OR_NULL, description="Address of the physically next chunk, as a hex string; null "
                           "for an mmapped chunk."),
        "free": dict(NULLABLE_BOOL, description="Whether the next chunk's PREV_INUSE says this chunk is free; null "
                     "when that header is unreadable."),
        "fd": dict(HEX_OR_NULL, description="The fd / tcache next link, as a hex string; null when unreadable."),
        "bk": dict(HEX_OR_NULL, description="The bk link (or tcache key slot), as a hex string; null when unreadable."),
        "fd_revealed": dict(HEX_OR_NULL, description="The safe-linking-revealed fd, as a hex string; null when "
                            "safe-linking is off or fd is unreadable."),
        "fd_nextsize": dict(HEX_OR_NULL, description="The fd_nextsize link (large chunks), as a hex string; null "
                            "otherwise."),
        "bk_nextsize": dict(HEX_OR_NULL, description="The bk_nextsize link (large chunks), as a hex string; null "
                            "otherwise."),
        "bins": {"type": "array", "maxItems": 3, "items": BIN_SCHEMA,
                 "description": "The bins this chunk's size maps to (empty for an mmapped chunk)."},
        "mmap": MMAP_SCHEMA,
        "tcache_key_matches": dict(NULLABLE_BOOL, description="Whether the key field matches the supplied tcache "
                                   "key; null when not compared."),
        "header_problems": {"type": "array", "maxItems": 8, "items": {"type": "string"},
                            "description": "Reasons the header looks implausible (empty when it looks valid)."},
        "suggestion": dict(NULLABLE_STR, description="A hint, e.g. that the address looks like a user pointer; "
                           "null when none."),
    },
}

GLIBC_DATA_SCHEMA = {
    "type": "object",
    "required": ["found", "glibc_version", "evidence", "file_offset", "text", "candidates"],
    "properties": {
        "found": {"type": "boolean", "description": "Whether a glibc version string was found."},
        "glibc_version": {"type": ["string", "null"], "description": "The glibc version found, e.g. '2.35'; null "
                          "when none."},
        "evidence": {"enum": ["libc_banner", "libc_file_name", None], "description": "Which kind of string gave "
                     "the version (the libc banner or a libc-2.NN.so file name); null when none was found."},
        "file_offset": {"type": ["integer", "null"], "minimum": 0, "description": "File offset of the string that "
                        "gave the version; null when none."},
        "text": {"type": ["string", "null"], "description": "The banner or libc file-name text found; null when "
                 "none."},
        "candidates": {"type": "integer", "minimum": 0, "description": "Number of candidate version strings "
                       "examined."},
    },
}

POINTER_DATA_SCHEMA = {
    "type": "object",
    "required": ["operation", "value", "position", "result", "method", "ptrsize"],
    "properties": {
        "operation": {"enum": ["reveal", "protect"], "description": "Whether a stored link was revealed or a "
                      "pointer was protected."},
        "value": dict(HEX, description="The input pointer value, as a hex string."),
        "position": dict(HEX_OR_NULL, description="The address the link is stored at, as a hex string; null when "
                         "not given."),
        "result": dict(HEX, description="The resulting pointer value, as a hex string."),
        "method": {"enum": ["exact", "same_page"], "description": "exact when the storage position was given, "
                   "else same_page (the result assumes the pointer points into its own 4 KiB page)."},
        "ptrsize": {"enum": [4, 8], "description": "Pointer size used, in bytes."},
    },
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _hx(value: Any) -> Optional[str]:
    """Hex text of an address-like value; ``None`` when absent or outside 0..2**64-1 (a derived, bogus value)."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_ADDRESS:
        return None
    return hex_address(value)


def _parse_optional(args: Mapping[str, Any], name: str) -> Optional[int]:
    return parse_address(args[name], name) if args.get(name) is not None else None


def _core(ctx: CallContext) -> Any:
    return ctx.import_core(PLUGIN_ID, PACKAGE)


def _progress(ctx: CallContext) -> Any:
    """The core's progress callback: returning a false value asks the core to stop (AnalysisCancelled)."""
    return lambda _stage: not ctx.should_stop()


def _version_from_bytes(core: Any, data: bytes, ctx: CallContext) -> Tuple[Optional[Tuple[int, int]], str, Optional[int], int]:
    """glibc version announced in ``data``: (version, evidence, offset, candidates), as the plugin searches a view."""
    version_module = ctx.import_core(PLUGIN_ID, PACKAGE, "version")
    candidates = 0
    for marker, parse, evidence in ((version_module.BANNER_MARKER, version_module.version_from_banner, "libc_banner"),
                                    (version_module.LIBC_PATH_MARKER, version_module.version_from_path,
                                     "libc_file_name")):
        position = 0
        for _ in range(MAX_VERSION_HITS):
            found = data.find(marker, position)
            if found < 0:
                break
            candidates += 1
            version = parse(data[found:found + VERSION_WINDOW])
            if version is not None:
                return version, evidence, found, candidates
            position = found + 1
        ctx.check()
    return None, "", None, candidates


def _snapshot_memory(core: Any, args: Mapping[str, Any], ctx: CallContext) -> Any:
    """The loaded file as a core ``Memory``: mapped at ``base``, or range by range as ``segments`` say."""
    binary = ctx.binary
    if binary.format not in SNAPSHOT_FORMATS:
        raise _not_a_snapshot(binary)
    data = binary.data
    try:
        if args.get("segments"):
            mapped = sum(segment["size"] for segment in args["segments"])
            if mapped > len(data) + MAX_REMAPPED_BYTES:
                raise LimitExceededError(
                    f"the segments map {mapped} bytes in all, more than the {len(data)} bytes of {binary.name} plus "
                    f"{MAX_REMAPPED_BYTES} bytes mapped more than once",
                    details={"mapped_bytes": mapped, "file_bytes": len(data), "max_remapped_bytes": MAX_REMAPPED_BYTES},
                )
            regions = []
            for index, segment in enumerate(args["segments"]):
                start, size = segment["file_offset"], segment["size"]
                if start + size > len(data):
                    raise InputError(
                        f"segments[{index}] needs file bytes {start}..{start + size - 1}, but {binary.name} has only "
                        f"{len(data)} bytes",
                        details={"path": f"$.segments[{index}]"},
                    )
                regions.append((parse_address(segment["address"], f"segments[{index}].address"), data[start:start + size]))
            return core.Memory(regions)
        if binary.format == "elf":
            ctx.warn(f"{binary.name} is an ELF file mapped as raw bytes at one base address; for a core dump pass "
                     "'segments' from its PT_LOAD program headers so that addresses match the process")
        return core.Memory.from_bytes(data, _parse_optional(args, "base") or 0)
    except core.ParseError as exc:
        raise InputError(f"the memory mapping is invalid: {exc}") from None


def _not_a_snapshot(binary: Any) -> Exception:
    if binary.format == "empty":
        return UnsupportedBinaryError(f"{binary.name} is empty; a heap snapshot holds the memory of a glibc process",
                                      details={"format": "empty", "supported": list(SNAPSHOT_FORMATS)})
    kind = {"pe": "a Windows PE image", "mz": "a DOS executable", "macho": "a Mach-O image",
            "macho_fat": "a universal Mach-O image"}.get(binary.format, f"{binary.format!r} data")
    return UnsupportedBinaryError(
        f"{binary.name} is {kind}: an executable on disk, not a memory snapshot of a Linux glibc process, so it "
        f"holds no ptmalloc heap to analyse (supported: a raw memory dump or an ELF core dump)",
        details={"format": binary.format, "supported": list(SNAPSHOT_FORMATS)},
    )


def _default_alignment(architecture: str, ptrsize: int, version: Tuple[int, int]) -> Tuple[int, str]:
    """``MALLOC_ALIGNMENT`` glibc uses for the architecture, as ``heap_lens.bn_adapter._default_alignment`` picks it."""
    if ptrsize == 4:
        name = (architecture or "").strip().lower()
        if name in ("x86", "i386", "i686") and version >= (2, 26):
            return 16, f"default for {name} with glibc 2.26+"
        if (name.startswith("ppc") or name.startswith("powerpc")) and "64" not in name and version >= (2, 26):
            return 16, f"default for 32-bit PowerPC ({name}) with glibc 2.26+: 128-bit long double"
        if name.startswith("rv32") or name.startswith("riscv32"):
            return 16, f"default for RV32 ({name}): 128-bit long double"
    return 2 * ptrsize, "default: twice the pointer size"


def _options(core: Any, args: Mapping[str, Any], ctx: CallContext, *, ptrsize: int, endian: str,
             detected: Tuple[Optional[Tuple[int, int]], str], architecture: str = "") -> Any:
    """``AnalysisOptions`` built the way ``heap_lens.bn_adapter.options_from_settings`` builds them."""
    params_module = ctx.import_core(PLUGIN_ID, PACKAGE, "params")
    if args.get("glibc_version"):
        version = params_module.parse_glibc_version(args["glibc_version"])  # the schema pattern admits only 2.x
        trust, source = True, "argument glibc_version"
    elif detected[0] is not None:
        version, trust, source = detected[0], True, detected[1]
    else:
        version, trust = params_module.DEFAULT_GLIBC, False
        source = (f"default {params_module.format_glibc_version(version)}: no glibc version string was found in "
                  f"the data; pass glibc_version to fix it")
        ctx.warn("no glibc version string was found in the data: the analysis starts from glibc "
                 f"{params_module.format_glibc_version(version)} and corrects it from the structure layouts; pass "
                 "glibc_version when it is known")
    low, high = MODELLED_GLIBC
    if not low <= version <= high:
        ctx.warn(f"glibc {params_module.format_glibc_version(version)} ({source}) is outside the releases whose heap "
                 f"layouts are modelled ({params_module.format_glibc_version(low)} to "
                 f"{params_module.format_glibc_version(high)}); the nearest modelled layout is used and the analysis "
                 "may correct the version from the structure layouts")
    alignment = args.get("malloc_alignment", 0)
    alignment_source = "argument malloc_alignment"
    if not alignment:
        alignment, alignment_source = _default_alignment(architecture, ptrsize, version)
    safe = {"on": True, "off": False}.get(args.get("safe_linking", "auto"))
    try:
        return core.AnalysisOptions(
            ptrsize=ptrsize,
            endian=endian,
            glibc_version=version,
            malloc_alignment=alignment,
            safe_linking=safe,
            max_chunks=args.get("max_chunks", 100_000),
            max_chain=args.get("max_chain", 100_000),
            tcache_bins=args.get("tcache_bins"),
            tcache_count=args.get("tcache_count"),
            page_size=args.get("page_size", 4096),
            heap_max_size=args.get("heap_max_size"),
            trust_version=trust,
            version_source=source,
            alignment_source=alignment_source,
        )
    except core.ParseError as exc:
        raise InputError(f"invalid analysis options: {exc}") from None


def _detect_in_file(core: Any, ctx: CallContext) -> Tuple[Optional[Tuple[int, int]], str]:
    version, evidence, offset, _ = _version_from_bytes(core, ctx.binary.data, ctx)
    if version is None:
        return None, ""
    what = "libc banner" if evidence == "libc_banner" else "libc file name"
    return version, f"{what} at file offset {offset:#x}"


def _require_mapped(memory: Any, checks: Sequence[Tuple[str, Optional[int]]], where: str) -> None:
    for label, addr in checks:
        if addr is not None and not memory.contains(addr, 1):
            raise InputError(f"the {label} {addr:#x} is not inside {where}", details={"argument": label})


def _run_core(core: Any, ctx: CallContext, call: Any) -> Any:
    try:
        return call()
    except core.AnalysisCancelled:
        ctx.check()  # timeout or cancelled
        raise
    except core.ParseError as exc:  # the core raises it only for invalid arguments
        raise InputError(f"the heap analysis rejected the arguments: {exc}") from None


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------

def _target(report_params: Any, report: Any, opts: Any, ctx: CallContext) -> Dict[str, Any]:
    fmt = ctx.import_core(PLUGIN_ID, PACKAGE, "params").format_glibc_version
    source = (report.version_source if report is not None else "") or opts.version_source
    return {
        "ptrsize": report_params.ptrsize,
        "endian": report_params.endian,
        "glibc_version": fmt(report_params.glibc_version),
        "glibc_source": source or None,
        "requested_glibc_version": fmt(opts.glibc_version),
        "malloc_alignment": report_params.malloc_alignment,
        "minsize": report_params.minsize,
        "safe_linking": bool(report.safe_linking) if report is not None else None,
        "safe_linking_source": report.safe_linking_source if report is not None else None,
    }


def _issue(issue: Any) -> Dict[str, Any]:
    return {"severity": issue.severity, "kind": issue.kind, "address": _hx(issue.addr), "detail": issue.detail}


def _state_kind(state: str) -> str:
    if state == "top":
        return "top"
    if state == "fencepost":
        return "fencepost"
    if state.startswith("free"):
        return "free"
    if state.startswith("in use"):
        return "in_use"
    if state == "mmapped":
        return "mmapped"
    return "unknown"


def _free_list(report_module: Any, params: Any, walk: Any) -> Dict[str, Any]:
    addrs = walk.chunk_addrs
    return {
        "label": walk.label,
        "kind": walk.kind,
        "index": walk.index,
        "size_class": report_module.size_class(params, walk) or None,
        "status": walk.status,
        "count": len(walk.entries),
        "expected_count": walk.expected_count,
        "count_field": walk.count_field,
        "head": _hx(walk.head),
        "chunks": [_hx(addr) for addr in addrs[:MAX_CHAIN_SHOWN]],
        "chunks_truncated": len(addrs) > MAX_CHAIN_SHOWN,
        "bad_value": _hx(walk.bad_value) if walk.status != "ok" else None,
        "bk_errors": len(walk.bk_errors),
        "nextsize_errors": len(walk.nextsize_errors),
        "safe_linking": bool(walk.safe_linking),
    }


def _arena(report: Any) -> Optional[Dict[str, Any]]:
    if report.arena_addr is None:
        return None
    arena = report.arena
    out: Dict[str, Any] = {
        "address": hex_address(report.arena_addr),
        "kind": report.arena_kind,
        "source": report.arena_source or None,
        "readable": arena is not None,
        "initialized": bool(arena is not None and arena.is_initialized),
        "top": None, "last_remainder": None, "next": None, "flags": None, "contiguous": None,
        "have_fastchunks": None, "attached_threads": None, "system_mem": None, "max_system_mem": None,
        "ring": [hex_address(addr) for addr in report.ring[:MAX_RING]],
        "ring_status": report.ring_status or None,
        "layout_score": report.layout.score if report.layout is not None else None,
    }
    if arena is not None:
        out.update(
            top=_hx(arena.top), last_remainder=_hx(arena.last_remainder), next=_hx(arena.next),
            flags=_hx(arena.flags), contiguous=bool(arena.contiguous), have_fastchunks=arena.have_fastchunks,
            attached_threads=_hx(arena.attached_threads), system_mem=_hx(arena.system_mem),
            max_system_mem=_hx(arena.max_system_mem),
        )
    return out


def _tcache(report: Any) -> Optional[Dict[str, Any]]:
    if report.tcache_addr is None:
        return None
    state = report.tcache
    return {
        "address": hex_address(report.tcache_addr),
        "readable": state is not None,
        "bins": state.nbins if state is not None else None,
        "count_kind": state.count_kind if state is not None else None,
        "tcache_count": report.tcache_count,
        "tcache_count_source": report.tcache_count_source or None,
        "key": _hx(report.tcache_key),
    }


def _mp(report: Any) -> Optional[Dict[str, Any]]:
    mp = report.mp
    if mp is None:
        return None
    return {"address": hex_address(mp.addr), "values": {name: _hx(value) for name, value in sorted(mp.values.items())}}


def _heap(report: Any, ctx: CallContext) -> Dict[str, Any]:
    regions = list(report.heaps)
    if len(regions) > MAX_HEAP_REGIONS:
        ctx.mark_truncated(f"only the first {MAX_HEAP_REGIONS} of {len(regions)} heap regions are listed")
    walk = report.walk
    return {
        "start": _hx(report.heap_start),
        "regions": [
            {"start": _hx(region.start), "end": _hx(region.end), "source": region.source or None,
             "heap_info": _hx(region.heap_info.addr) if region.heap_info is not None else None}
            for region in regions[:MAX_HEAP_REGIONS]
        ],
        "walk_status": walk.status if walk is not None else None,
        "walk_detail": walk.detail if walk is not None else None,
        "chunk_count": len(report.chunks),
    }


def _notes(notes: Sequence[str], ctx: CallContext) -> List[str]:
    if len(notes) > MAX_NOTES:
        ctx.mark_truncated(f"only the first {MAX_NOTES} of {len(notes)} analysis notes are listed")
    return [str(note) for note in notes[:MAX_NOTES]]


def _arena_decoded(report: Any, memory: Any) -> bool:
    """True when the report's arena is an initialised ``malloc_state`` that looks like one.

    Any readable bytes parse as a ``malloc_state``; a real one has empty bins that link to themselves (the core's
    layout check counts them and treats fewer than ``MIN_LAYOUT_SCORE`` as no evidence) or a ``top`` pointer into
    the mapped memory.  Random bytes have neither.
    """
    arena = report.arena
    if arena is None or not arena.is_initialized:
        return False
    layout = report.layout
    return (layout is not None and layout.score >= MIN_LAYOUT_SCORE) or memory.contains(arena.top, 1)


def _bad_tcache_bins(report: Any) -> int:
    return sum(1 for walk in report.bins if walk.kind == "tcache" and walk.status in BAD_LIST_STATUSES)


def _tcache_decoded(report: Any) -> bool:
    """True when the report's tcache decoded and at most half of its bins point outside the memory or loop."""
    state = report.tcache
    return state is not None and 2 * _bad_tcache_bins(report) <= state.nbins


def _nothing_decoded(report: Any, memory: Any) -> Optional[str]:
    """Why nothing of a glibc heap was decoded (no arena, no tcache, no valid chunk), else ``None``."""
    if _arena_decoded(report, memory) or _tcache_decoded(report):
        return None
    walk = report.walk
    if walk is not None and (walk.ok or len(walk.chunks) > 1):
        return None
    reasons = [walk.detail] if walk is not None else []
    reasons += [issue.detail for issue in report.issues if issue.kind in ("arena_unreadable", "tcache_unreadable")]
    arena = report.arena
    if arena is not None and not arena.is_initialized:
        reasons.append(f"the arena at {arena.addr:#x} is not initialised")
    elif arena is not None:
        score = report.layout.score if report.layout is not None else 0
        reasons.append(f"the malloc_state at {arena.addr:#x} has only {score} self-linked empty bins and its top "
                       f"pointer {arena.top:#x} is not mapped, so it is not an arena")
    if report.tcache is not None:
        reasons.append(f"{_bad_tcache_bins(report)} of the {report.tcache.nbins} tcache bins at "
                       f"{report.tcache.addr:#x} point outside the memory or loop, so it is not a tcache")
    return "; ".join(reasons) or "no heap structure was found"


def _check_plausible(report: Any, ctx: CallContext) -> None:
    layout = report.layout
    arena = report.arena
    if arena is not None and arena.is_initialized and layout is not None and layout.score < MIN_LAYOUT_SCORE:
        ctx.warn(f"the malloc_state at {report.arena.addr:#x} has only {layout.score} self-linked empty bins; it may "
                 "not be an arena (check arena_address and the address mapping)")


def _note_limits(report: Any, opts: Any, ctx: CallContext, where: str = "") -> None:
    """Mark the result truncated when the core stopped a heap walk or a free list at max_chunks / max_chain."""
    if report.walk is not None and report.walk.status == LIMIT_STATUS:
        ctx.mark_truncated(f"the heap walk{where} stopped after max_chunks={opts.max_chunks} chunks; raise max_chunks "
                           "to analyse the rest")
    stopped = [walk.label for walk in report.bins if walk.status == LIMIT_STATUS]
    if stopped:
        ctx.mark_truncated(f"{len(stopped)} free list(s){where} ({', '.join(stopped[:8])}) were followed only "
                           f"max_chain={opts.max_chain} entries; raise max_chain to follow them further")


def _scan_data(report: Any, opts: Any, memory: Any, ctx: CallContext, args: Mapping[str, Any]) -> Dict[str, Any]:
    report_module = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    _check_plausible(report, ctx)
    _note_limits(report, opts, ctx)
    states = {kind: 0 for kind in STATE_KINDS}
    for state in report.chunk_states:
        states[_state_kind(state)] += 1
    bins = list(report.bins)
    if len(bins) > MAX_FREE_LISTS:  # pragma: no cover - the core never walks more lists than this
        ctx.mark_truncated(f"only the first {MAX_FREE_LISTS} of {len(bins)} free lists are listed")
    return {
        "target": _target(report.params, report, opts, ctx),
        "memory": {"regions": [{"start": _hx(start), "end": _hx(end)}  # end exclusive (null at 2**64)
                               for start, end in memory.regions[:MAX_MEMORY_REGIONS]],
                   "mapped_bytes": memory.total_size},
        "heap": _heap(report, ctx),
        "arena": _arena(report),
        "tcache": _tcache(report),
        "mp": _mp(report),
        "global_max_fast": _hx(report.global_max_fast),
        "chunk_states": states,
        "free_lists": [_free_list(report_module, report.params, walk) for walk in bins[:MAX_FREE_LISTS]],
        "counts": {"errors": report.error_count, "warnings": report.warning_count, "issues": len(report.issues),
                   "free_lists": len(bins)},
        "notes": _notes(report.notes, ctx),
        "issues": ctx.page([_issue(issue) for issue in report.issues], args["offset"], args["limit"]),
    }


# ---------------------------------------------------------------------------
# raw_bytes tools
# ---------------------------------------------------------------------------

def _analyze_snapshot(args: Mapping[str, Any], ctx: CallContext) -> Tuple[Any, Any, Any, Any]:
    core = _core(ctx)
    memory = _snapshot_memory(core, args, ctx)
    opts = _options(core, args, ctx, ptrsize=args["ptrsize"], endian=args["endian"], detected=_detect_in_file(core, ctx),
                    architecture=args.get("architecture", ""))
    heap_start = _parse_optional(args, "heap_start")
    tcache = _parse_optional(args, "tcache_address")
    _require_mapped(memory, (("heap_start", heap_start), ("tcache_address", tcache)), "the mapped snapshot")
    report = _run_core(core, ctx, lambda: core.analyze_heap(
        memory, heap_start, arena_addr=_parse_optional(args, "arena_address"), tcache_addr=tcache, options=opts,
        main_arena=_parse_optional(args, "main_arena"), mp_addr=_parse_optional(args, "mp_address"),
        global_max_fast_addr=_parse_optional(args, "global_max_fast_address"), discover=args["discover"],
        progress=_progress(ctx)))
    reason = _nothing_decoded(report, memory)
    if reason is not None:
        raise AnalysisError(
            f"nothing in {ctx.binary.name} at the given addresses decodes as a glibc heap ({reason}); check "
            "heap_start/arena_address and base/segments, or the file is not a heap snapshot")
    return core, report, opts, memory


def _scan(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core, report, opts, memory = _analyze_snapshot(args, ctx)
    return _scan_data(report, opts, memory, ctx, args)


def _chunk_entry(chunk: Any, state: str, issues_at: Mapping[int, Tuple[str, ...]], display: Any) -> Dict[str, Any]:
    labels = state[len("free: "):].split(", ") if state.startswith("free: ") else []
    return {
        "address": hex_address(chunk.addr),
        "size": _hx(chunk.size),
        "prev_size": _hx(chunk.prev_size),
        "flags": [name for name in ("PREV_INUSE", "IS_MMAPPED", "NON_MAIN_ARENA") if name in chunk.flags],
        "user_pointer": _hx(chunk.mem),
        "state": display(state) if state else None,
        "state_kind": _state_kind(state),
        "free_lists": labels,
        "issues": list(issues_at.get(chunk.addr, ())),
    }


def _list_chunks(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    _, report, opts, _ = _analyze_snapshot(args, ctx)
    display = ctx.import_core(PLUGIN_ID, PACKAGE, "report").display_state
    issues_at = report.issues_at()
    states = list(report.chunk_states) + [""] * max(0, len(report.chunks) - len(report.chunk_states))
    page = ctx.page(list(zip(report.chunks, states)), args["offset"], args["limit"])
    page["items"] = [_chunk_entry(chunk, state, issues_at, display) for chunk, state in page["items"]]
    _note_limits(report, opts, ctx)
    walk = report.walk
    return {
        "target": _target(report.params, report, opts, ctx),
        "heap_start": _hx(report.heap_start),
        "arena": _hx(report.arena_addr),
        "walk_status": walk.status if walk is not None else None,
        "walk_detail": walk.detail if walk is not None else None,
        "chunks": page,
    }


def _scan_arenas(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx)
    memory = _snapshot_memory(core, args, ctx)
    opts = _options(core, args, ctx, ptrsize=args["ptrsize"], endian=args["endian"], detected=_detect_in_file(core, ctx),
                    architecture=args.get("architecture", ""))
    main_arena = parse_address(args["main_arena"], "main_arena")
    _require_mapped(memory, (("main_arena", main_arena),), "the mapped snapshot")
    result = _run_core(core, ctx, lambda: core.analyze_arenas(
        memory, main_arena, options=opts, mp_addr=_parse_optional(args, "mp_address"),
        global_max_fast_addr=_parse_optional(args, "global_max_fast_address"), max_arenas=args["max_arenas"],
        progress=_progress(ctx)))
    if not any(_arena_decoded(report, memory) for report in result.reports):
        details = "; ".join(issue.detail for report in result.reports for issue in report.issues
                            if issue.kind == "arena_unreadable")
        first = result.reports[0]  # the main arena: analyze_arenas always reports it
        if not details and first.arena is not None:
            details = ("it is not initialised (malloc never ran)" if not first.arena.is_initialized else
                       f"it has only {first.layout.score if first.layout is not None else 0} self-linked empty "
                       f"bins and its top pointer {first.arena.top:#x} is not mapped")
        raise AnalysisError(f"main_arena {main_arena:#x} in {ctx.binary.name} cannot be decoded as a malloc_state "
                            f"({details or 'unreadable'})")
    if result.ring_status == LIMIT_STATUS:
        ctx.mark_truncated(f"the main_arena.next ring was followed only max_arenas={args['max_arenas']} arenas: "
                           f"{result.ring_detail}")
    elif result.ring_status != "ok":
        ctx.warn(f"the main_arena.next ring is not closed ({result.ring_status}): {result.ring_detail}")
    arenas = []
    issues = []
    for report in result.reports:
        _check_plausible(report, ctx)
        _note_limits(report, opts, ctx, f" of the arena at {_hx(report.arena_addr)}")
        arena = report.arena
        arenas.append({
            "address": _hx(report.arena_addr),
            "kind": report.arena_kind,
            "source": report.arena_source or None,
            "readable": arena is not None,
            "initialized": bool(arena is not None and arena.is_initialized),
            "top": _hx(arena.top) if arena is not None else None,
            "heap_start": _hx(report.heap_start),
            "heap_regions": len(report.heaps),
            "chunk_count": len(report.chunks),
            "walk_status": report.walk.status if report.walk is not None else None,
            "free_lists": len(report.bins),
            "tcache": _hx(report.tcache_addr),
            "safe_linking": bool(report.safe_linking),
            "errors": report.error_count,
            "warnings": report.warning_count,
        })
        issues.extend(dict(_issue(issue), arena=_hx(report.arena_addr)) for issue in report.issues)
    first = result.reports[0]
    return {
        "target": _target(result.params, first, opts, ctx),
        "main_arena": hex_address(result.main_arena),
        "ring": [hex_address(addr) for addr in result.ring],
        "ring_status": result.ring_status,
        "ring_detail": result.ring_detail or None,
        "arenas": arenas,
        "counts": {"errors": result.error_count, "warnings": result.warning_count, "issues": len(issues),
                   "arenas": len(arenas)},
        "issues": ctx.page(issues, args["offset"], args["limit"]),
    }


def _decode_chunk(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx)
    memory = _snapshot_memory(core, args, ctx)
    opts = _options(core, args, ctx, ptrsize=args["ptrsize"], endian=args["endian"], detected=_detect_in_file(core, ctx),
                    architecture=args.get("architecture", ""))
    params = opts.params
    reader = core.ByteReader(memory, params.ptrsize, params.endian)
    address = parse_address(args["address"], "address")
    view = _run_core(core, ctx, lambda: core.inspect_chunk(
        reader, params, address, user_pointer=args["user_pointer"], safe_linking=opts.safe_linking,
        tcache_key=_parse_optional(args, "tcache_key"), tcache_bins=opts.tcache_bins, page_size=opts.page_size,
        layout_source=opts.version_source))
    chunk = view.chunk
    mmap = None
    if chunk.is_mmapped:
        mmap = {"base": _hx(view.mmap_base), "size": _hx(view.mmap_size), "huge_page": bool(view.mmap_huge_page),
                "munmap_ok": view.munmap_ok}
    if view.suggestion:
        ctx.warn(view.suggestion)
    target = _target(params, None, opts, ctx)
    target["safe_linking"] = bool(view.safe_linking)
    target["safe_linking_source"] = "argument safe_linking" if opts.safe_linking is not None else "glibc version"
    return {
        "target": target,
        "requested": hex_address(view.requested),
        "as_user_pointer": bool(view.as_user_pointer),
        "address": hex_address(chunk.addr),
        "prev_size": _hx(chunk.prev_size),
        "size": _hx(chunk.size),
        "size_field": _hx(chunk.raw_size),
        "flags": [name for name in ("PREV_INUSE", "IS_MMAPPED", "NON_MAIN_ARENA") if name in chunk.flags],
        "user_pointer": _hx(chunk.mem),
        "user_data_size": _hx(chunk.user_data_size),
        "usable_size": _hx(view.usable_size),
        "next_chunk": _hx(chunk.next_addr) if not chunk.is_mmapped else None,
        "free": view.free,
        "fd": _hx(view.fd),
        "bk": _hx(view.bk),
        "fd_revealed": _hx(view.fd_revealed),
        "fd_nextsize": _hx(view.fd_nextsize),
        "bk_nextsize": _hx(view.bk_nextsize),
        "bins": [{"label": label, "size_class": sizes} for label, sizes in view.bins],
        "mmap": mmap,
        "tcache_key_matches": view.key_matches,
        "header_problems": list(view.warnings)[:8],
        "suggestion": view.suggestion,
    }


def _identify_glibc(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _core(ctx)
    data = ctx.binary.data
    version, evidence, offset, candidates = _version_from_bytes(core, data, ctx)
    text = None
    if offset is not None:
        window = data[offset:offset + VERSION_WINDOW]
        end = min([index for index in (window.find(b"\n"), window.find(b"\x00")) if index >= 0] or [len(window)])
        text = window[:end].decode("latin-1").strip() or None
    fmt = ctx.import_core(PLUGIN_ID, PACKAGE, "params").format_glibc_version
    warnings = []
    if version is None:
        warnings.append(f"no glibc version string (libc banner or libc-2.NN.so name) was found in {ctx.binary.name}")
    return ToolResult({
        "found": version is not None,
        "glibc_version": fmt(version) if version is not None else None,
        "evidence": evidence or None,
        "file_offset": offset,
        "text": text,
        "candidates": candidates,
    }, warnings=warnings)


# ---------------------------------------------------------------------------
# none: safe-linking
# ---------------------------------------------------------------------------

def _decode_pointer(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _core(ctx)
    value = parse_address(args["value"], "value")
    position = _parse_optional(args, "position")
    ptrsize = args["ptrsize"]
    operation = args["operation"]
    warnings = []
    try:
        if position is not None:
            function = core.reveal_ptr if operation == "reveal" else core.protect_ptr
            result, method = function(position, value, ptrsize=ptrsize), "exact"
        elif operation == "protect":
            raise InputError("protecting a pointer needs 'position': the address the link is stored at")
        else:
            result, method = core.deobfuscate_ptr(value, ptrsize=ptrsize), "same_page"
            warnings.append("without 'position' the pointer is recovered assuming it points into the same 4 KiB page "
                            "as its storage address; pass position (the address of the link) for an exact result")
    except core.ParseError as exc:
        raise InputError(f"cannot {operation} the pointer: {exc}") from None
    return ToolResult({"operation": operation, "value": hex_address(value), "position": _hx(position),
                       "result": hex_address(result), "method": method, "ptrsize": ptrsize}, warnings=warnings)


# ---------------------------------------------------------------------------
# bn_analysis: memory relayed from a Binary Ninja session
# ---------------------------------------------------------------------------

ANALYSIS_SCHEMA = object_schema(
    {
        "regions": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_MEMORY_REGIONS,
            "description": (
                "Memory of the target process as {address, data_hex} ranges: the heap mapping and the arena (main_arena "
                "lives in libc's .data). From Binary Ninja: bn_dbg_mem action=read (up to 64 KiB per call) in a debugger "
                "session, or bn_bytes_at / hexdump_address on a core-dump view; contiguous reads may be merged. At most "
                f"{MAX_REGION_BYTES} bytes per range and {MAX_RELAYED_BYTES} bytes in all."
            ),
            "items": object_schema(
                {
                    "address": address_schema("Address of the first byte."),
                    "data_hex": hex_bytes_schema("The bytes read there, two hex digits per byte.", MAX_REGION_BYTES),
                },
                ["address", "data_hex"],
            ),
        },
        "symbols": {
            "type": "array",
            "maxItems": MAX_SYMBOLS,
            "description": (
                "Addresses of libc's main_arena, mp_ and global_max_fast data symbols when the view has them "
                "(bn_resolve_entity ref=main_arena, or list_data_items), as {name, address}. Other names are ignored."
            ),
            "items": object_schema(
                {
                    "name": {"type": "string", "maxLength": 256, "description": "Symbol name, such as main_arena."},
                    "address": address_schema("Symbol address."),
                },
                ["name", "address"],
            ),
        },
        "strings": {
            "type": "array",
            "maxItems": MAX_STRINGS,
            "description": (
                "Strings of the view that announce the glibc version, as {address, value}: from bn_strings with "
                "query='GNU C Library' (the libc banner) or query='libc-2.' (a libc-2.NN.so file name)."
            ),
            "items": object_schema(
                {
                    "address": address_schema("String address."),
                    "value": {"type": "string", "maxLength": MAX_STRING_CHARS, "description": "String value."},
                },
                ["address", "value"],
            ),
        },
        "address_size": {"type": "integer", "enum": [4, 8],
                         "description": "Pointer size of the target architecture from bn_binary_info (default 8)."},
        "endianness": {"type": "string", "enum": ["little", "big"],
                       "description": "Byte order of the target architecture from bn_binary_info (default little)."},
        "architecture": dict(ARCH_ARGS["architecture"], description=(
            "Architecture name from bn_binary_info, such as x86_64, x86 or ppc; picks the default MALLOC_ALIGNMENT "
            "of 32-bit targets the way the plugin does.")),
    },
    ["regions"],
    description="Process memory, symbols and strings obtained from a Binary Ninja session.",
)


def _relayed_memory(core: Any, analysis: Mapping[str, Any]) -> Any:
    regions = []
    total = 0
    for index, region in enumerate(analysis["regions"]):
        blob = parse_hex_bytes(region["data_hex"], f"analysis.regions[{index}].data_hex")
        total += len(blob)
        if total > MAX_RELAYED_BYTES:
            raise LimitExceededError(f"the relayed regions hold more than {MAX_RELAYED_BYTES} bytes",
                                     details={"max_bytes": MAX_RELAYED_BYTES})
        regions.append((parse_address(region["address"], f"analysis.regions[{index}].address"), blob))
    try:
        return core.Memory(regions)
    except core.ParseError as exc:
        raise InputError(f"analysis.regions is inconsistent: {exc}") from None


def _relayed_symbols(analysis: Mapping[str, Any]) -> Dict[str, int]:
    found: Dict[str, int] = {}
    for index, symbol in enumerate(analysis.get("symbols", [])):
        name = SYMBOL_NAMES.get(symbol["name"].strip())
        if name is None:
            continue
        addr = parse_address(symbol["address"], f"analysis.symbols[{index}].address")
        if found.get(name, addr) != addr:
            raise InputError(f"analysis.symbols names {name} twice with different addresses "
                             f"({found[name]:#x} and {addr:#x})", details={"path": f"$.analysis.symbols[{index}]"})
        found[name] = addr
    return found


def _relayed_version(core: Any, analysis: Mapping[str, Any], ctx: CallContext) -> Tuple[Optional[Tuple[int, int]], str]:
    version_module = ctx.import_core(PLUGIN_ID, PACKAGE, "version")
    for parse, what in ((version_module.version_from_banner, "libc banner"),
                        (version_module.version_from_path, "libc file name")):
        for item in analysis.get("strings", []):
            version = parse(item["value"].encode("utf-8", "replace"))
            if version is not None:
                return version, f"{what} in the string at {parse_address(item['address'], 'string address'):#x}"
    return None, ""


def _scan_memory(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx)
    analysis = args["analysis"]
    memory = _relayed_memory(core, analysis)
    symbols = _relayed_symbols(analysis)
    opts = _options(core, args, ctx, ptrsize=analysis.get("address_size", 8),
                    endian=analysis.get("endianness", "little"), detected=_relayed_version(core, analysis, ctx),
                    architecture=analysis.get("architecture", ""))
    heap_start = _parse_optional(args, "heap_start")
    tcache = _parse_optional(args, "tcache_address")
    _require_mapped(memory, (("heap_start", heap_start), ("tcache_address", tcache)), "the supplied memory regions")
    report = _run_core(core, ctx, lambda: core.analyze_heap(
        memory, heap_start, arena_addr=_parse_optional(args, "arena_address"), tcache_addr=tcache, options=opts,
        main_arena=symbols.get("main_arena"), mp_addr=symbols.get("mp_"),
        global_max_fast_addr=symbols.get("global_max_fast"), discover=args["discover"], progress=_progress(ctx)))
    reason = _nothing_decoded(report, memory)
    if reason is not None:
        raise InputError(f"nothing in the supplied memory decodes as a glibc heap ({reason}); check heap_start, "
                         "arena_address and that analysis.regions holds the heap and arena bytes")
    if report.arena_addr is None and report.walk is not None:
        ctx.warn("no arena in the supplied data (no arena_address and no main_arena symbol): fastbins and the "
                 "unsorted/small/large bins were not walked, so chunks held only by them show as in use")
    return _scan_data(report, opts, memory, ctx, args)


# ---------------------------------------------------------------------------
# the tools
# ---------------------------------------------------------------------------

def _merge(*parts: Mapping[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    merged: Dict[str, Dict[str, Any]] = {}
    for part in parts:
        merged.update(part)
    return merged


ISSUE_PAGING = {
    "offset": offset_schema("Index of the first issue to return."),
    "limit": limit_schema(100, 1000, "Most issues to return (default 100)."),
}

TOOLS = [
    define_tool(
        name="heap-lens.scan",
        title="Analyse a glibc heap snapshot",
        description=(
            "Analyse the glibc ptmalloc heap in a memory snapshot file: walk every chunk, decode the arena, tcache "
            "and every free list (tcache, fastbins, unsorted, small and large bins), and check them against each "
            "other the way glibc's integrity checks do (double frees, broken fd/bk and nextsize links, overwritten "
            "sizes and top chunks, flag misuse, tcache count and key problems). Returns the target layout used, "
            "the arena, tcache and mp_ summaries, chunk state counts, the free lists, notes and a page of issues."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            _merge(MAPPING_ARGS, ADDRESS_ARGS, RAW_SYMBOL_ARGS, ARCH_ARGS, TARGET_ARGS, LIMIT_ARGS, ISSUE_PAGING),
            ["path"],
        ),
        impl=_scan,
        data_schema=SCAN_DATA_SCHEMA,
    ),
    define_tool(
        name="heap-lens.list_chunks",
        title="List the chunks of a glibc heap snapshot",
        description=(
            "Walk the glibc heap in a memory snapshot file (with the same arena, tcache and free-list analysis as "
            "heap-lens.scan) and list its chunks in address order: header fields, flags, user pointer, state (in "
            "use, free in which lists, top, fencepost, mmapped) and the kinds of issues reported at each chunk."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            _merge(MAPPING_ARGS, ADDRESS_ARGS, RAW_SYMBOL_ARGS, ARCH_ARGS, TARGET_ARGS, LIMIT_ARGS, {
                "offset": offset_schema("Index of the first chunk to return."),
                "limit": limit_schema(200, 2000, "Most chunks to return (default 200)."),
            }),
            ["path"],
        ),
        impl=_list_chunks,
        data_schema=CHUNKS_DATA_SCHEMA,
    ),
    define_tool(
        name="heap-lens.scan_arenas",
        title="Analyse every arena of a glibc heap snapshot",
        description=(
            "Follow the main_arena.next ring in a memory snapshot file and analyse every arena with its heap(s), "
            "locating each heap from the arena (thread heaps through heap_info, the main heap through mp_.sbrk_base "
            "or the top chunk). Returns the ring, one summary per arena and a page of all issues, each with its arena."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            _merge(MAPPING_ARGS, RAW_SYMBOL_ARGS, ARCH_ARGS, TARGET_ARGS, LIMIT_ARGS, {
                "max_arenas": _int_schema(1, MAX_ARENAS, "Most arenas followed in the ring (default 64).", 64),
            }, ISSUE_PAGING),
            ["path", "main_arena"],
        ),
        impl=_scan_arenas,
        data_schema=ARENAS_DATA_SCHEMA,
    ),
    define_tool(
        name="heap-lens.decode_chunk",
        title="Decode one heap chunk in a snapshot",
        description=(
            "Decode the glibc chunk at an address of a memory snapshot file (or the chunk of a user pointer): "
            "prev_size, size and flags, user pointer and sizes, fd/bk (safe-linking revealed) and nextsize links, "
            "whether the next chunk's PREV_INUSE says it is free, the bins its size maps to, the mapping of an "
            "mmapped chunk, and why the header looks implausible."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            _merge(MAPPING_ARGS, ARCH_ARGS, TARGET_ARGS, {
                "address": address_schema("Address of the chunk header (or of the user pointer with user_pointer)."),
                "user_pointer": {"type": "boolean", "default": False,
                                 "description": "Treat address as a user pointer (a malloc() return value)."},
                "tcache_key": address_schema("tcache key (or tcache_perthread_struct address) to compare the key field with."),
                "tcache_bins": LIMIT_ARGS["tcache_bins"],
                "page_size": LIMIT_ARGS["page_size"],
            }),
            ["path", "address"],
        ),
        impl=_decode_chunk,
        data_schema=DECODE_CHUNK_DATA_SCHEMA,
    ),
    define_tool(
        name="heap-lens.identify_glibc",
        title="Identify the glibc version in a file",
        description=(
            "Find the glibc version a file announces: the 'GNU C Library ... release version 2.NN' banner of libc "
            "(in libc.so.6 or a core dump) or a libc-2.NN.so file name (glibc before 2.34). Returns the version, "
            "the evidence, its file offset and text; found is false when the file names no glibc version."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema({"path": dict(PATH_SCHEMA)}, ["path"]),
        impl=_identify_glibc,
        data_schema=GLIBC_DATA_SCHEMA,
    ),
    define_tool(
        name="heap-lens.decode_pointer",
        title="Decode a safe-linked heap pointer",
        description=(
            "Reveal (or protect) a glibc 2.32+ safe-linked tcache next / fastbin fd pointer: PROTECT_PTR(pos, ptr) "
            "= (pos >> 12) ^ ptr. With the storage position the result is exact; without it the pointer is "
            "recovered assuming it points into the page it is stored in."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "value": address_schema("The pointer value: the stored (protected) link to reveal, or the pointer to protect."),
                "position": address_schema("Address the link is stored at (&e->next or &p->fd)."),
                "operation": {"type": "string", "enum": ["reveal", "protect"], "default": "reveal",
                              "description": "reveal (default) a stored link, or protect a pointer."},
                "ptrsize": ARCH_ARGS["ptrsize"],
            },
            ["value"],
        ),
        impl=_decode_pointer,
        data_schema=POINTER_DATA_SCHEMA,
    ),
    define_tool(
        name="heap-lens.scan_memory",
        title="Analyse a glibc heap in relayed process memory",
        description=(
            "Analyse the glibc ptmalloc heap in process memory that a Binary Ninja session read (a debugger or a "
            "core-dump view), exactly as heap-lens.scan analyses a snapshot file: chunks, arena, tcache and free "
            "lists checked against each other. Returns the same summary and page of issues as heap-lens.scan."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_dbg_mem", "bn_bytes_at", "hexdump_address", "bn_resolve_entity", "list_data_items",
                    "bn_strings", "bn_binary_info"],
        input_schema=object_schema(
            _merge({"analysis": ANALYSIS_SCHEMA}, ADDRESS_ARGS, TARGET_ARGS, LIMIT_ARGS, ISSUE_PAGING),
            ["analysis"],
        ),
        impl=_scan_memory,
        data_schema=SCAN_DATA_SCHEMA,
    ),
]
