"""Adapter for the trace-replay plugin (Tenet Trace Explorer): eight raw_bytes tools.

The plugin loads a Tenet-format execution trace (plain, UTF-16 or gzip text, one line
per instruction) and answers read-only queries about any step: the register state, the
reconstructed memory, the memory accesses, execution and access searches, stepping over
calls, and a trace summary.  Its pure core never opens a file by name: it reads the
``TraceSource`` it is handed, indexes it into a cache written to a file object, and reads
that cache with ``TraceDB``.  So every tool here is ``raw_bytes``: it reads the trace
file through the secure loader, wraps the bytes in an in-memory stream for the source and
for the cache, indexes the whole trace, and opens a ``TraceDB`` over the cache.

The orchestrator is stateless, so each call re-indexes the whole trace in memory (the
plugin keeps an on-disk cache next to the trace to avoid this; that cache lifecycle is
file I/O outside the pure core and is not available here).  The index caps of the core
(segment and line limits, gzip reader caps) bound the work.  The tools take raw TRACE
addresses, not view addresses: the trace-to-view mapping, the UI, bookmarks and the saved
per-database state all need a live Binary Ninja session and are not exposed.
"""

from __future__ import annotations

from typing import Any, Dict

from ..errors import AnalysisError, InputError
from .base import (
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    address_schema,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "trace-replay"
PACKAGE = "trace_replay"

#: Architecture short names the core can report (core.arch.ArchSpec.name): the four register
#: tables it knows, plus "generic" for a trace of an architecture not listed.
ARCH_NAMES = ("x86", "x86_64", "arm", "aarch64", "generic")
#: Architecture names a caller may force (core.arch.architecture_by_name accepts these; it
#: also accepts aliases such as x64 or arm64, but the canonical four are offered for clarity).
FORCE_ARCH = ("x86", "x86_64", "arm", "aarch64")
#: Distinct register names a trace keeps (core.parser.ParseLimits.max_registers); a cache never
#: lists more.
MAX_REGISTERS = 64
#: Warnings kept in the trace statistics (core.indexer.MAX_STORED_WARNINGS); counts stay exact.
MAX_STORED_WARNINGS = 1000
#: The most-executed pages summarized (a top-N of core.tracedb.TraceDB.executed_pages).
MOST_EXECUTED_PAGES = 64
#: The most bytes trace-replay.memory_at reconstructs in one call: a window a model can relay,
#: below the core's own MAX_MEMORY_WINDOW (1 << 16) and the envelope's list cap.
MEMORY_WINDOW = 4096
#: The longest address range an access query may cover (core.tracedb.MAX_QUERY_LENGTH).
MAX_QUERY_LENGTH = 1 << 20
#: Segments trace-replay.execution_count may decode (default and cap); past it the count is partial.
DEFAULT_MAX_SEGMENTS = 256
MAX_SEGMENTS = 4096

#: core.parser.READ (1), WRITE (2), READ_WRITE (3) as output and input names.
KIND_NAMES = {1: "read", 2: "write", 3: "readwrite"}
KIND_VALUES = {"read": 1, "write": 2, "readwrite": 3}

# ---------------------------------------------------------------------------
# output schemas
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
}

ARCHITECTURE = {
    "type": "object",
    "required": ["name", "title", "register_names", "value_digits", "pc_index", "sp_index"],
    "properties": {
        "name": {"enum": list(ARCH_NAMES),
                 "description": "Architecture short name: x86, x86_64, arm, aarch64, or generic when the trace is of "
                 "an architecture not in the built-in tables (a register set built from the names it uses)."},
        "title": {"type": "string", "description": "Human-readable architecture name (e.g. x86-64)."},
        "register_names": {"type": "array", "maxItems": MAX_REGISTERS, "items": {"type": "string"},
                           "description": "Register names in display order (lower case); the index into this list is "
                           "the index used by pc_index and sp_index and by the registers of trace-replay.registers_at. "
                           "Registers the trace logs that are not in the architecture table (flags) come after it."},
        "value_digits": {"type": "integer", "minimum": 1,
                         "description": "Hex digits of a pointer-sized value on this architecture (8 for 32-bit, 16 "
                         "for 64-bit)."},
        "pc_index": {"type": "integer", "minimum": 0,
                     "description": "Index of the program counter register in register_names."},
        "sp_index": {"type": "integer", "minimum": -1,
                     "description": "Index of the stack pointer register in register_names, or -1 when the trace has "
                     "no stack pointer register."},
    },
}
STATS = {
    "type": "object",
    "required": ["lines", "steps", "blank_lines", "malformed_lines", "bad_fields", "overlong_lines", "accesses",
                 "access_bytes", "dropped_registers", "warnings"],
    "properties": {
        "lines": {"type": "integer", "minimum": 0, "description": "Lines read from the trace text."},
        "steps": {"type": "integer", "minimum": 0,
                  "description": "Lines that became a step (held at least one readable field); equals step_count."},
        "blank_lines": {"type": "integer", "minimum": 0, "description": "Blank lines (skipped)."},
        "malformed_lines": {"type": "integer", "minimum": 0,
                            "description": "Lines with no readable field (skipped)."},
        "bad_fields": {"type": "integer", "minimum": 0,
                       "description": "Unreadable fields on otherwise readable lines, and on malformed lines."},
        "overlong_lines": {"type": "integer", "minimum": 0,
                           "description": "Lines over the line limit (skipped)."},
        "accesses": {"type": "integer", "minimum": 0, "description": "Memory accesses recorded across the trace."},
        "access_bytes": {"type": "integer", "minimum": 0, "description": "Total bytes those accesses cover."},
        "dropped_registers": {"type": "integer", "minimum": 0,
                              "description": "Register fields skipped because the trace named more than the limit of "
                              "distinct registers."},
        "warnings": {"type": "array", "maxItems": MAX_STORED_WARNINGS, "items": {"type": "string"},
                     "description": "Messages about malformed input met while reading the trace (the counts above "
                     "stay exact even when more warnings than this were dropped)."},
    },
}
SUMMARIZE_DATA = {
    "type": "object",
    "required": ["architecture", "step_count", "stats", "most_executed_pages"],
    "properties": {
        "architecture": ARCHITECTURE,
        "step_count": {"type": "integer", "minimum": 1, "description": "Number of steps (instructions) in the trace."},
        "stats": STATS,
        "most_executed_pages": {
            "type": "array",
            "maxItems": MOST_EXECUTED_PAGES,
            "description": f"The {MOST_EXECUTED_PAGES} executed 4 KiB pages with the most trace segments, weightiest "
            "first (a proxy for where the trace spends time, not an exact instruction count).",
            "items": {
                "type": "object",
                "required": ["page", "weight"],
                "properties": {
                    "page": dict(HEX, description="Base address of the 4 KiB page (a trace address, hex string)."),
                    "weight": {"type": "integer", "minimum": 1,
                               "description": "Trace segments that execute an instruction in this page."},
                },
            },
        },
    },
}
REGISTER_ROW = {
    "type": "object",
    "required": ["name", "value", "changed", "role"],
    "properties": {
        "name": {"type": "string", "description": "Register name (lower case)."},
        "value": dict(NULLABLE_HEX, description="Register value at the step (hex string), or null when the trace has "
                      "not given this register a value yet."),
        "changed": {"type": "boolean",
                    "description": "True when the previous instruction changed this register (its new value was "
                    "logged on this step's line)."},
        "role": {"enum": ["pc", "sp", ""],
                 "description": "'pc' for the program counter, 'sp' for the stack pointer, '' for any other register."},
    },
}
REGISTERS_DATA = {
    "type": "object",
    "required": ["step", "registers", "pc"],
    "properties": {
        "step": {"type": "integer", "minimum": 0, "description": "The step the state is for (after clamping)."},
        "registers": {"type": "array", "maxItems": MAX_REGISTERS, "items": REGISTER_ROW,
                      "description": "Every register of the trace, in display order; the state before the step's "
                      "instruction executes."},
        "pc": dict(NULLABLE_HEX, description="The program counter at the step (hex string), or null before the trace "
                   "gives one."),
    },
}
MEMORY_DATA = {
    "type": "object",
    "required": ["step", "address", "length", "data_hex", "states", "access", "after", "complete"],
    "properties": {
        "step": {"type": "integer", "minimum": 0, "description": "The step the memory is reconstructed for."},
        "address": dict(HEX, description="The first trace address of the window (hex string)."),
        "length": {"type": "integer", "minimum": 1, "description": "Number of bytes in the window."},
        "data_hex": {"type": "string",
                     "description": "The window's bytes as the trace shows them at the step, two hex digits per byte; "
                     "a byte whose state is 0 (unknown) reads as 00 here."},
        "states": {"type": "array", "maxItems": MEMORY_WINDOW,
                   "items": {"type": "integer", "minimum": 0, "maximum": 2},
                   "description": "Per byte: 0 unknown (the trace has not shown it by this step), 1 known (it follows "
                   "from an earlier or the current access), 2 inferred (first seen by a later read with no write in "
                   "between, assumed unchanged)."},
        "access": {"type": "array", "maxItems": MEMORY_WINDOW,
                   "items": {"type": "integer", "minimum": 0, "maximum": 3},
                   "description": "Per byte, what the step's own instruction does to it: bit 1 (value 1) read, bit 2 "
                   "(value 2) write, 3 both, 0 neither."},
        "after": {"type": "array", "maxItems": MEMORY_WINDOW,
                  "items": {"type": ["integer", "null"], "minimum": 0, "maximum": 255},
                  "description": "Per byte, the value the step's instruction writes to it (0..255), or null when the "
                  "step does not write that byte."},
        "complete": {"type": "boolean",
                     "description": "False when the search back for earlier accesses stopped at its budget before "
                     "every byte was settled (some bytes may read as unknown that an unbounded search would fill)."},
    },
}
ACCESS_ROW = {
    "type": "object",
    "required": ["kind", "address", "length", "data_hex"],
    "properties": {
        "kind": {"enum": ["read", "write", "readwrite"],
                 "description": "read, write, or readwrite (a read-modify-write access)."},
        "address": dict(HEX, description="First trace address touched (hex string)."),
        "length": {"type": "integer", "minimum": 1, "description": "Bytes touched."},
        "data_hex": {"type": "string",
                     "description": "The memory content after the instruction executed, two hex digits per byte."},
    },
}
ACCESSES_DATA = {
    "type": "object",
    "required": ["step", "accesses"],
    "properties": {
        "step": {"type": "integer", "minimum": 0, "description": "The step whose instruction made the accesses."},
        "accesses": dict(PAGE, properties={"items": {"type": "array", "items": ACCESS_ROW}},
                         description="The accesses in trace order (paged)."),
    },
}
FIND_EXECUTION_DATA = {
    "type": "object",
    "required": ["found", "address", "from_step", "direction"],
    "properties": {
        "found": {"type": ["integer", "null"], "minimum": 0,
                  "description": "The step whose instruction is at the address, or null when the trace executes it "
                  "nowhere in the search direction."},
        "address": dict(HEX, description="The trace address searched for (hex string)."),
        "from_step": {"type": "integer", "minimum": -1,
                      "description": "The step the search ran from (exclusive): -1 means from the very start "
                      "(forward), the step count means from the very end (backward)."},
        "direction": {"enum": ["forward", "backward"], "description": "Search direction."},
    },
}
FIND_ACCESS_DATA = {
    "type": "object",
    "required": ["found", "address", "length", "kinds", "from_step", "direction"],
    "properties": {
        "found": {"type": ["integer", "null"], "minimum": 0,
                  "description": "The step whose instruction accesses the range, or null when none does in the search "
                  "direction."},
        "address": dict(HEX, description="The first trace address of the range searched (hex string)."),
        "length": {"type": "integer", "minimum": 1, "description": "Bytes of the range searched."},
        "kinds": {"enum": ["read", "write", "readwrite"],
                  "description": "The access kinds matched (a read-and-write access matches read or write)."},
        "from_step": {"type": "integer", "minimum": -1,
                      "description": "The step the search ran from (exclusive): -1 from the very start (forward), the "
                      "step count from the very end (backward)."},
        "direction": {"enum": ["forward", "backward"], "description": "Search direction."},
    },
}
STEP_OVER_DATA = {
    "type": "object",
    "required": ["found", "from_step", "direction"],
    "properties": {
        "found": {"type": "integer", "minimum": 0,
                  "description": "The step reached: stepping forward, the step after the call has returned (the next "
                  "step when from_step is not a call, or a call that does not return within the trace); stepping "
                  "backward, the call the previous instruction returned from (else the previous step)."},
        "from_step": {"type": "integer", "minimum": 0, "description": "The step stepped from (after clamping)."},
        "direction": {"enum": ["forward", "backward"], "description": "forward steps over a call, backward over a return."},
    },
}
EXECUTION_COUNT_DATA = {
    "type": "object",
    "required": ["address", "count", "exact"],
    "properties": {
        "address": dict(HEX, description="The trace address counted (hex string)."),
        "count": {"type": "integer", "minimum": 0, "description": "How many steps execute the instruction there."},
        "exact": {"type": "boolean",
                  "description": "False when the segment budget was reached and the count covers only the segments "
                  "examined (so more executions exist)."},
    },
}

# ---------------------------------------------------------------------------
# input schemas
# ---------------------------------------------------------------------------

ARCHITECTURE_IN = {
    "type": "string",
    "enum": list(FORCE_ARCH),
    "description": "Force this register set (x86, x86_64, arm or aarch64) instead of detecting it from the trace; "
    "omit to detect it.",
}
STEP_IN = {"type": "integer", "minimum": 0, "maximum": (1 << 53) - 1,
           "description": "Zero-based step (instruction) index; clamped to the last step when it is past the end."}
DIRECTION_IN = {"enum": ["forward", "backward"], "default": "forward",
                "description": "Search direction (default forward)."}
FROM_STEP_IN = {"type": "integer", "minimum": 0, "maximum": (1 << 53) - 1,
                "description": "Search from this step, exclusively; omit to search the whole trace (from the start "
                "forward, from the end backward)."}


def _input(extra: Dict[str, Any], required=()) -> Dict[str, Any]:
    properties = {"path": dict(PATH_SCHEMA), "architecture": dict(ARCHITECTURE_IN)}
    properties.update(extra)
    return object_schema(properties, ["path", *required])


# ---------------------------------------------------------------------------
# core access and the shared index step
# ---------------------------------------------------------------------------


class _Core:
    """The core modules a call uses, imported lazily through the contract (never at module import time)."""

    def __init__(self, ctx: CallContext) -> None:
        self.source = ctx.import_core(PLUGIN_ID, PACKAGE, "source")
        self.indexer = ctx.import_core(PLUGIN_ID, PACKAGE, "indexer")
        self.tracedb = ctx.import_core(PLUGIN_ID, PACKAGE, "tracedb")
        self.calls = ctx.import_core(PLUGIN_ID, PACKAGE, "calls")
        self.parser = ctx.import_core(PLUGIN_ID, PACKAGE, "parser")
        self.errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
        # The core reads and writes file objects only; the trace bytes and the in-memory cache are
        # wrapped in BytesIO, taken from the core's own io import (adapters never import io themselves).
        self.bytes_io = self.source.io.BytesIO


def _open_db(args: Dict[str, Any], ctx: CallContext, core: _Core) -> Any:
    """Index the loaded trace in memory and open a TraceDB over the resulting cache."""
    binary = ctx.binary
    if binary.size == 0:
        raise AnalysisError(f"{binary.name} is empty: there is no trace to read")
    source = core.source.TraceSource(core.bytes_io(binary.data), binary.name, binary.size, owns=False)
    try:
        options = core.indexer.IndexOptions(architecture=args.get("architecture"))
    except ValueError as exc:  # the schema already restricts architecture; defensive
        raise InputError(str(exc)) from None
    cache = core.bytes_io()
    try:
        core.indexer.index_trace(source, cache, options, cancelled=ctx.should_stop)
    except core.errors.Cancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except core.errors.ParseError as exc:
        raise AnalysisError(f"{binary.name} is not a usable Tenet trace: {exc}") from None
    cache.seek(0)
    return core.tracedb.TraceDB.from_file(cache)


def _resolve_step(db: Any, requested: int, ctx: CallContext) -> int:
    """The requested step clamped into the trace, with a warning when it was past the end."""
    if requested >= db.step_count:
        step = db.step_count - 1
        ctx.warn(f"step {requested} is past the last step; it was clamped to {step} (the trace has {db.step_count} "
                 "steps)")
        return step
    return requested


# ---------------------------------------------------------------------------
# tool implementations
# ---------------------------------------------------------------------------


def _summarize(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    db = _open_db(args, ctx, core)
    arch = db.arch
    pages = sorted(db.executed_pages(), key=lambda item: (-item[1], item[0]))
    if len(pages) > MOST_EXECUTED_PAGES:
        ctx.mark_truncated(f"only the {MOST_EXECUTED_PAGES} most-executed pages are shown; the trace executes in "
                           f"{len(pages)} pages")
    return {
        "architecture": {
            "name": arch.name,
            "title": arch.title,
            "register_names": list(db.register_names),
            "value_digits": arch.value_digits,
            "pc_index": db.pc_index,
            "sp_index": db.sp_index,
        },
        "step_count": db.step_count,
        "stats": db.stats.to_json(),
        "most_executed_pages": [{"page": hex_address(page), "weight": weight}
                                for page, weight in pages[:MOST_EXECUTED_PAGES]],
    }


def _registers_at(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    db = _open_db(args, ctx, core)
    step = _resolve_step(db, args["step"], ctx)
    state = db.registers(step)
    rows = []
    for index, name in enumerate(state.names):
        value = state.values[index]
        role = "pc" if index == db.pc_index else ("sp" if index == db.sp_index else "")
        rows.append({
            "name": name,
            "value": hex_address(value) if value is not None else None,
            "changed": state.is_changed(index),
            "role": role,
        })
    return {"step": step, "registers": rows, "pc": hex_address(state.pc) if state.pc is not None else None}


def _memory_at(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    db = _open_db(args, ctx, core)
    step = _resolve_step(db, args["step"], ctx)
    address = parse_address(args["address"], "address")
    length = args["length"]
    try:
        snap = db.memory(step, address, length, infer=args["infer"])
    except ValueError as exc:
        raise InputError(str(exc)) from None
    write = core.parser.WRITE
    after = [snap.after[position] if snap.access[position] & write else None for position in range(len(snap))]
    if not snap.complete:
        ctx.mark_truncated("the search for earlier accesses stopped at its budget before every byte was settled; "
                           "some bytes may be shown as unknown")
    return {
        "step": step,
        "address": hex_address(address),
        "length": length,
        "data_hex": snap.data.hex(),
        "states": list(snap.known),
        "access": list(snap.access),
        "after": after,
        "complete": snap.complete,
    }


def _accesses_at(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    db = _open_db(args, ctx, core)
    step = _resolve_step(db, args["step"], ctx)
    page = ctx.page(list(db.accesses(step)), args["offset"], args["limit"])
    page["items"] = [
        {
            "kind": KIND_NAMES.get(access.kind, "readwrite"),
            "address": hex_address(access.address),
            "length": access.length,
            "data_hex": access.data.hex(),
        }
        for access in page["items"]
    ]
    return {"step": step, "accesses": page}


def _find_execution(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    db = _open_db(args, ctx, core)
    address = parse_address(args["address"], "address")
    direction = args["direction"]
    from_step = args["from_step"] if "from_step" in args else (-1 if direction == "forward" else db.step_count)
    try:
        if direction == "forward":
            found = db.next_execution(address, from_step, cancelled=ctx.should_stop)
        else:
            found = db.prev_execution(address, from_step, cancelled=ctx.should_stop)
    except core.errors.Cancelled:
        ctx.check()
        raise
    if found is None:
        ctx.warn(f"the supplied trace does not execute {hex_address(address)} {direction} from the given step")
    return {"found": found, "address": hex_address(address), "from_step": from_step, "direction": direction}


def _find_access(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    db = _open_db(args, ctx, core)
    address = parse_address(args["address"], "address")
    length = args["length"]
    kinds_name = args["kinds"]
    kinds = KIND_VALUES[kinds_name]
    direction = args["direction"]
    from_step = args["from_step"] if "from_step" in args else (-1 if direction == "forward" else db.step_count)
    try:
        if direction == "forward":
            found = db.next_access(address, from_step, kinds, length, cancelled=ctx.should_stop)
        else:
            found = db.prev_access(address, from_step, kinds, length, cancelled=ctx.should_stop)
    except core.errors.Cancelled:
        ctx.check()
        raise
    if found is None:
        ctx.warn(f"the supplied trace makes no {kinds_name} access to {hex_address(address)} {direction} from the "
                 "given step")
    return {
        "found": found,
        "address": hex_address(address),
        "length": length,
        "kinds": kinds_name,
        "from_step": from_step,
        "direction": direction,
    }


def _step_over(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    db = _open_db(args, ctx, core)
    from_step = _resolve_step(db, args["from_step"], ctx)
    direction = args["direction"]
    try:
        if direction == "forward":
            found = core.calls.step_over_forward(db, from_step, cancelled=ctx.should_stop)
        else:
            found = core.calls.step_over_backward(db, from_step, cancelled=ctx.should_stop)
    except core.errors.Cancelled:
        ctx.check()
        raise
    return {"found": found, "from_step": from_step, "direction": direction}


def _execution_count(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    db = _open_db(args, ctx, core)
    address = parse_address(args["address"], "address")
    count, exact = db.execution_count(address, args["max_segments"])
    if not exact:
        ctx.mark_truncated(f"the count covers only the first {args['max_segments']} segments that execute "
                           f"{hex_address(address)}; more executions exist")
    return {"address": hex_address(address), "count": count, "exact": exact}


# ---------------------------------------------------------------------------
# tool definitions
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="trace-replay.summarize",
        title="Summarize a Tenet execution trace",
        description=(
            "Index a Tenet-format execution trace (plain, UTF-16 or gzip text) and summarize it: the detected (or "
            "forced) architecture with its register names and program-counter and stack-pointer indices, the step "
            "(instruction) count, the read statistics (lines, steps, malformed lines, accesses, bytes, warnings) and "
            "the most-executed 4 KiB pages. Every other tool takes a step or an address from this summary."
        ),
        requirement=RAW_BYTES,
        input_schema=_input({}),
        impl=_summarize,
        data_schema=SUMMARIZE_DATA,
    ),
    define_tool(
        name="trace-replay.registers_at",
        title="Read trace registers at a step",
        description=(
            "Report the full register state the trace shows at one step (the state before that step's instruction "
            "executes): every register with its value (hex string, or null when the trace has not given it yet), "
            "whether the previous instruction changed it, and whether it is the program counter or the stack "
            "pointer, plus the program counter on its own. The step is clamped into the trace."
        ),
        requirement=RAW_BYTES,
        input_schema=_input({"step": dict(STEP_IN)}, ("step",)),
        impl=_registers_at,
        data_schema=REGISTERS_DATA,
    ),
    define_tool(
        name="trace-replay.memory_at",
        title="Reconstruct trace memory at a step",
        description=(
            "Reconstruct a window of memory as the trace shows it at one step: the bytes (data_hex), a per-byte state "
            "(unknown, known or inferred from a later read), what the step's own instruction reads or writes each "
            "byte, and the value it writes. complete is false when the search back for earlier accesses hit its "
            f"budget. The window is 1..{MEMORY_WINDOW} bytes at a raw trace address."
        ),
        requirement=RAW_BYTES,
        input_schema=_input(
            {
                "step": dict(STEP_IN),
                "address": address_schema("First trace address of the memory window."),
                "length": {"type": "integer", "minimum": 1, "maximum": MEMORY_WINDOW, "default": 64,
                           "description": f"Bytes to reconstruct (default 64, at most {MEMORY_WINDOW})."},
                "infer": {"type": "boolean", "default": True,
                          "description": "Fill a byte not yet known from its next access when that access is a read, "
                          "marking it inferred (default true)."},
            },
            ("step", "address"),
        ),
        impl=_memory_at,
        data_schema=MEMORY_DATA,
    ),
    define_tool(
        name="trace-replay.accesses_at",
        title="List a trace step's memory accesses",
        description=(
            "List the memory accesses the instruction at one step makes, in trace order: each access's kind (read, "
            "write or readwrite), address, length and the memory content after the instruction executed (data_hex). "
            "Paged."
        ),
        requirement=RAW_BYTES,
        input_schema=_input(
            {
                "step": dict(STEP_IN),
                "offset": offset_schema("Index of the first access to return."),
                "limit": limit_schema(100, 1000, "Most accesses to return (default 100)."),
            },
            ("step",),
        ),
        impl=_accesses_at,
        data_schema=ACCESSES_DATA,
    ),
    define_tool(
        name="trace-replay.find_execution",
        title="Find a trace step executing an address",
        description=(
            "Find the next or previous step whose program counter is a given raw trace address. found is the step, "
            "or null when the trace executes the address nowhere in that direction. Omit from_step to search the "
            "whole trace (from the start forward, from the end backward)."
        ),
        requirement=RAW_BYTES,
        input_schema=_input(
            {
                "address": address_schema("Trace address of the instruction to find."),
                "from_step": dict(FROM_STEP_IN),
                "direction": dict(DIRECTION_IN),
            },
            ("address",),
        ),
        impl=_find_execution,
        data_schema=FIND_EXECUTION_DATA,
    ),
    define_tool(
        name="trace-replay.find_access",
        title="Find a trace step accessing an address",
        description=(
            "Find the next or previous step whose instruction reads or writes a given raw trace address range. kinds "
            "selects reads, writes or both (a read-and-write access matches either). found is the step, or null when "
            "no step accesses the range in that direction. Omit from_step to search the whole trace."
        ),
        requirement=RAW_BYTES,
        input_schema=_input(
            {
                "address": address_schema("First trace address of the range to find an access to."),
                "length": {"type": "integer", "minimum": 1, "maximum": MAX_QUERY_LENGTH, "default": 1,
                           "description": f"Bytes of the range (default 1, at most {MAX_QUERY_LENGTH})."},
                "kinds": {"enum": ["read", "write", "readwrite"], "default": "readwrite",
                          "description": "Access kinds to match: read, write or readwrite (default readwrite, which "
                          "matches any access)."},
                "from_step": dict(FROM_STEP_IN),
                "direction": dict(DIRECTION_IN),
            },
            ("address",),
        ),
        impl=_find_access,
        data_schema=FIND_ACCESS_DATA,
    ),
    define_tool(
        name="trace-replay.step_over",
        title="Step over a call in a trace",
        description=(
            "From a step, find the step reached by stepping over a call (forward) or back over a return (backward), "
            "recognising calls and returns from what the trace shows (a pushed return address on x86, a link "
            "register on ARM). Stepping forward over a non-call goes to the next step; a call that never returns in "
            "the trace is stepped into. The step is clamped into the trace."
        ),
        requirement=RAW_BYTES,
        input_schema=_input(
            {"from_step": dict(STEP_IN, description="Zero-based step to step from; clamped into the trace."),
             "direction": dict(DIRECTION_IN)},
            ("from_step",),
        ),
        impl=_step_over,
        data_schema=STEP_OVER_DATA,
    ),
    define_tool(
        name="trace-replay.execution_count",
        title="Count a trace address's executions",
        description=(
            "Count how many steps execute the instruction at a raw trace address. exact is true when the whole trace "
            "was counted; it is false, and the count partial, when the segment budget was reached first."
        ),
        requirement=RAW_BYTES,
        input_schema=_input(
            {
                "address": address_schema("Trace address of the instruction to count."),
                "max_segments": {"type": "integer", "minimum": 1, "maximum": MAX_SEGMENTS,
                                 "default": DEFAULT_MAX_SEGMENTS,
                                 "description": f"Segments to decode before giving a partial count (default "
                                 f"{DEFAULT_MAX_SEGMENTS}, at most {MAX_SEGMENTS})."},
            },
            ("address",),
        ),
        impl=_execution_count,
        data_schema=EXECUTION_COUNT_DATA,
    ),
]
