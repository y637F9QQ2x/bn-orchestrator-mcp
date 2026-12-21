"""Adapter for the cortexm-bringup plugin (Cortex-M Bring-up): two raw_bytes tools and one bn_analysis tool.

The plugin brings up a raw little-endian ARMv6-M, ARMv7-M or ARMv8-M firmware
image mapped at a load address: it finds and scores vector tables, checks the
load address, names the handlers, infers SRAM, maps the core register blocks
(NVIC, SCB, SysTick, MPU, SAU, ...) and finds TrustZone-M secure gateway
veneers (pass 1), then decodes the constant VTOR, MPU and SAU register writes
and bit-band accesses found in the analyzed code (pass 2).

Pass 1 is computed from the image bytes alone, so ``cortexm-bringup.analyze``
is ``raw_bytes``: it reads the file through the secure loader, maps it as one
region at the given load address and runs ``core.bringup.analyze``.
``cortexm-bringup.parse_svd`` is ``raw_bytes`` too: it reads the ``<cpu>`` and
``<interrupt>`` elements of a CMSIS-SVD file with ``core.svd.parse_svd`` (the
parser refuses any DOCTYPE or entity, so nothing outside the given bytes is
read).

Pass 2 needs the constant-address stores and bit-band accesses extracted from
the MLIL of every function.  That MLIL walk lives in the plugin's Binary Ninja
glue, not in the core, so ``cortexm-bringup.decode_register_writes`` is
``bn_analysis``: the caller supplies the stores and bit-band references it read
from the Binary Ninja MLIL, the adapter re-derives pass 1 from the file, and
``core.bringup.finish`` (through ``core.programming.decode``) decodes the
writes.  Every tool returns ``core.report.metadata_summary``, the pure
JSON-compatible summary the plugin stores for itself.

Live-Binary-Ninja-only capabilities are not exposed: applying either pass to
the view (segments, functions, types, data variables, comments), the analysis
wait, reading the view's existing names, and the MLIL walk that produces the
pass-2 input (the caller supplies that as the ``analysis`` argument instead).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..errors import AnalysisError, InputError, LimitExceededError, UnsupportedBinaryError
from .base import (
    BN_ANALYSIS,
    PATH_SCHEMA,
    RAW_BYTES,
    SAFE_INTEGER,
    CallContext,
    address_schema,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "cortexm-bringup"
PACKAGE = "cortexm_bringup"

#: Cortex-M is a 32-bit architecture: every address (load address, table, handler, SRAM) fits in 32 bits.
MAX_U32 = 0xFFFFFFFF
#: Profile settings the core accepts (core.arch.PROFILE_SETTINGS).
PROFILE_SETTINGS = ("auto", "armv6-m", "armv7-m", "armv8-m.base", "armv8-m.main")
#: The four Cortex-M profile names a resolved profile can have (core.model.PROFILE_NAMES).
PROFILE_NAMES = ("armv6-m", "armv7-m", "armv8-m.base", "armv8-m.main")
#: Where a resolved profile came from (core.arch.resolve_profile / core.report metadata).
PROFILE_SOURCES = ("setting", "SVD", "evidence", "default")
#: Vector-table outcomes (core.model.STATUSES).
TABLE_STATUSES = ("APPLY", "BASE_MISMATCH", "CANDIDATE", "REJECT")
#: Rows a table/veneer/vtor list is capped at in the summary (core.report.MAX_ROWS).
MAX_ROWS = 512
#: Handler names the summary keeps (core.report.MAX_HANDLERS = MAX_TABLES * (SYSTEM_WORDS + MAX_IRQS) = 64 * (16 + 496)).
MAX_HANDLERS = 32768
#: Core register block symbols the summary can list (a fixed set per profile, plus a pass-2 upgrade).
MAX_BLOCKS = 256
#: Default SRAM inference cap (core.bringup.BringupOptions.max_sram_size).
DEFAULT_MAX_SRAM = 1 << 20
#: Largest SRAM window the inference is allowed to use (the whole SRAM region of the address map).
MAX_SRAM = 0x40000000
#: Register writes a model can relay in one call (well below core.programming.MAX_EVENTS = 200000).
MAX_STORE_EVENTS = 50000
#: Bit-band references a model can relay in one call (well below core.bringup.MAX_BITBAND_REFS = 200000).
MAX_BITBAND_REFS = 50000
#: Interrupts a CMSIS-SVD file can list (core.svd.MAX_INTERRUPTS).
MAX_INTERRUPTS = 1024
#: Interrupt-value ceiling (core.arch.MAX_IRQS).
MAX_IRQS = 496

# ---------------------------------------------------------------------------
# input schema fragments
# ---------------------------------------------------------------------------

_LOAD_ADDRESS = address_schema(
    "Address the image is mapped at: where its first byte sits, which is the reset position of a raw firmware "
    "image. A 32-bit address (0 .. 0xffffffff), as a decimal or 0x hex string, for example 0x8000000."
)
_PROFILE = {
    "type": "string",
    "enum": list(PROFILE_SETTINGS),
    "default": "auto",
    "description": "Architecture profile to use. 'auto' (default) resolves it from an SVD <cpu>, then from evidence "
    "in the image (ARMv8-M registers, SG veneers, mainline-only vector entries), then falls back to armv7-m. Setting "
    "it forces that profile.",
}
_MAX_SRAM = {
    "type": "integer",
    "minimum": 0,
    "maximum": MAX_SRAM,
    "default": DEFAULT_MAX_SRAM,
    "description": f"Largest SRAM segment to infer below the initial stack pointer, in bytes (default {DEFAULT_MAX_SRAM}"
    "). 0 turns SRAM inference off.",
}
_MAP_CORE = {
    "type": "boolean",
    "default": True,
    "description": "Map and type the core register blocks without an SVD (NVIC, SCB, SysTick, MPU, SAU, DWT, ITM, "
    "FPB, CoreDebug, FPU, ...). Default true.",
}
_SVD_PATH = {
    "type": "string",
    "minLength": 1,
    "maxLength": 4096,
    "description": "Optional absolute path of a CMSIS-SVD XML file to read alongside the image (read, never executed, "
    "and inside BN_ORCH_ALLOWED_ROOTS). Its <cpu> sets the profile and its <interrupt> elements name the IRQ "
    "handlers.",
}
#: A value field that is a constant (decimal or 0x hex string, or an integer up to 2**53-1) or null when not constant.
_VALUE = {
    "type": ["integer", "string", "null"],
    "minimum": 0,
    "maximum": SAFE_INTEGER,
    "pattern": "^(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$",
    "description": "The constant value stored, as a decimal or 0x hex string (or an integer up to 2**53-1); null when "
    "the stored value is not a constant (the write is then reported as unresolved).",
}

STORE_EVENT = object_schema(
    {
        "function": address_schema("Start address of the function the store is in (the MLIL function start)."),
        "site": address_schema("Code address of the store instruction."),
        "address": address_schema(
            "Constant destination address of the store. It is decoded only when it lands in the System Control Space "
            "(0xe000e000 .. 0xe000efff) or its ARMv8-M non-secure alias (0xe002e000 .. 0xe002efff); any other address "
            "is counted and ignored."
        ),
        "width": {
            "type": "integer",
            "minimum": 1,
            "maximum": 8,
            "description": "Width of the store in bytes (the MLIL store size). System Control Space registers are 4 "
            "bytes wide; a store of another width is reported as not decoded.",
        },
        "value": dict(_VALUE),
        "path_break": {
            "type": "boolean",
            "default": False,
            "description": "True when this store is not reached from the previous store of the same function on every "
            "path (a branch target, or a join of several paths); register state carried from earlier stores is then "
            "not trusted. Default false.",
        },
    },
    ["function", "site", "address", "width", "value"],
)

BITBAND_REF = object_schema(
    {
        "function": address_schema("Start address of the function the access is in."),
        "site": address_schema("Code address of the load or store instruction."),
        "alias": address_schema(
            "Constant address accessed in a bit-band alias window: the SRAM alias (0x22000000 .. 0x23ffffff) or the "
            "peripheral alias (0x42000000 .. 0x43ffffff). Bit-band is an ARMv7-M feature; the accesses are counted "
            "but not decoded on other profiles."
        ),
    },
    ["function", "site", "alias"],
)

ANALYSIS_SCHEMA = object_schema(
    {
        "store_events": {
            "type": "array",
            "maxItems": MAX_STORE_EVENTS,
            "description": "The constant-address stores into the System Control Space. From Binary Ninja: walk the "
            "MLIL of every function (get_il), and for every MLIL_STORE / MLIL_STORE_STRUCT with a constant destination "
            "add {function: the function start, site: the store's address, address: the constant destination, width: "
            "the store size in bytes, value: the constant source or null, path_break: whether the store is reached "
            "from the previous one on every path}. Give the stores of each function in the order the function "
            "performs them.",
            "items": STORE_EVENT,
        },
        "bitband_refs": {
            "type": "array",
            "maxItems": MAX_BITBAND_REFS,
            "description": "Optional. From the same MLIL walk: every constant-address load or store whose address "
            "lies in a bit-band alias window, as {function, site, alias}. Only decoded on ARMv7-M.",
            "items": BITBAND_REF,
        },
    },
    ["store_events"],
    description="The constant register writes and bit-band accesses extracted from the Binary Ninja MLIL of the "
    "firmware's functions. The adapter re-derives pass 1 from the file at path; this data drives pass 2.",
)

# ---------------------------------------------------------------------------
# output schema (core.report.metadata_summary; shared by analyze and decode_register_writes)
# ---------------------------------------------------------------------------

_ADDRESS = {"type": "integer", "minimum": 0}
_PAIR = {
    "type": "array",
    "minItems": 2,
    "maxItems": 2,
    "items": {"type": "integer", "minimum": 0},
}

_TABLE_ITEM = {
    "type": "object",
    "required": ["address", "status", "primary", "interrupts", "score"],
    "properties": {
        "address": dict(_ADDRESS, description="Address of the vector table in the mapped image (a 32-bit integer)."),
        "status": {
            "enum": list(TABLE_STATUSES),
            "description": "How the table was judged: APPLY (applied), BASE_MISMATCH (a real table, but the load "
            "address disagrees with its handler entries), CANDIDATE (found by the scan alone without enough evidence, "
            "reported only), REJECT (not a table).",
        },
        "primary": {"type": "boolean", "description": "True for the primary table (the one at the reset position)."},
        "interrupts": dict(_ADDRESS, description="Number of external interrupt entries the table declares."),
        "score": {"type": "integer", "description": "Heuristic score the scan gave the table (higher is more "
                  "table-like)."},
        "suggested_base": dict(_ADDRESS, description="Present only when the load address does not fit this table: the "
                               "load address to reopen the image with."),
    },
}
_HANDLER_ITEM = {
    "type": "object",
    "required": ["address", "name"],
    "properties": {
        "address": dict(_ADDRESS, description="Address of the handler the table points at (a 32-bit integer)."),
        "name": {"type": "string", "description": "Handler name (for example Reset_Handler, HardFault_Handler, "
                 "Default_Handler, or <NAME>_IRQHandler from an SVD)."},
    },
}
_VTOR_ITEM = {
    "type": "object",
    "required": ["site", "outcome"],
    "properties": {
        "site": dict(_ADDRESS, description="Code address of the VTOR write (a 32-bit integer)."),
        "outcome": {"type": "string", "description": "What the VTOR write points at, in words: an existing vector "
                    "table, a new table found through it, a table built in RAM, or that the value is unresolved or "
                    "outside the image."},
    },
}

SUMMARY_DATA = {
    "type": "object",
    "required": ["format", "version", "profile", "profile_source", "applied", "tables", "handlers", "blocks",
                 "veneers", "vtor", "mpu_regions", "sau_regions", "unresolved", "decoded"],
    "properties": {
        "format": {"enum": ["cortexm-bringup"], "description": "Always 'cortexm-bringup' (the summary format tag)."},
        "version": {"type": "integer", "enum": [1], "description": "Summary format version (currently 1)."},
        "profile": {"enum": list(PROFILE_NAMES), "description": "The architecture profile used: armv6-m, armv7-m, "
                    "armv8-m.base or armv8-m.main."},
        "profile_source": {"enum": list(PROFILE_SOURCES), "description": "Where the profile came from: setting (the "
                           "profile argument), SVD (the SVD <cpu>), evidence (observations in the image), or default "
                           "(the ARMv7-M fallback)."},
        "applied": {"type": "boolean", "description": "True when the load address fits and pass 1 would change the "
                    "view; false when the primary table's load address does not fit (nothing is applied)."},
        "tables": {"type": "array", "maxItems": MAX_ROWS, "items": _TABLE_ITEM,
                   "description": "The vector tables found (pass 1 and, after decoding, those found through VTOR)."},
        "handlers": {"type": "array", "maxItems": MAX_HANDLERS, "items": _HANDLER_ITEM,
                     "description": "The handler names planned for the applied tables."},
        "blocks": {"type": "array", "maxItems": MAX_BLOCKS, "items": {"type": "string"},
                   "description": "Symbols of the core register blocks that were typed (NVIC, SCB, SysTick, MPU, ...)."},
        "veneers": {"type": "array", "maxItems": MAX_ROWS, "items": dict(_PAIR, description="A secure gateway veneer "
                    "as [address, target]: the SG instruction address and the secure entry it branches to."),
                    "description": "The TrustZone-M secure gateway veneers found (only real veneers, not inline SG "
                    "instructions)."},
        "vtor": {"type": "array", "maxItems": MAX_ROWS, "items": _VTOR_ITEM,
                 "description": "The decoded VTOR writes (empty when register writes were not decoded)."},
        "mpu_regions": dict(_ADDRESS, description="Number of MPU region records decoded from the register writes."),
        "sau_regions": dict(_ADDRESS, description="Number of SAU region records decoded from the register writes."),
        "unresolved": dict(_ADDRESS, description="Number of register writes whose effect could not be determined "
                           "(reported, never guessed)."),
        "decoded": {"type": "boolean", "description": "True when pass 2 ran (register writes were decoded); false for "
                    "cortexm-bringup.analyze, which runs pass 1 only."},
        "sram": dict(_PAIR, description="Present when SRAM was inferred: [start, end) of the SRAM segment."),
        "nsc": dict(_PAIR, description="Present when secure gateway veneers were found: [start, end) of the estimated "
                    "Non-secure Callable region."),
    },
}

# ---------------------------------------------------------------------------
# parse_svd output schema
# ---------------------------------------------------------------------------

_NULLABLE_INT = {"type": ["integer", "null"], "minimum": 0}
_NULLABLE_BOOL = {"type": ["boolean", "null"]}
_INTERRUPT_ITEM = {
    "type": "object",
    "required": ["value", "name", "description", "peripheral"],
    "properties": {
        "value": {"type": "integer", "minimum": 0, "maximum": MAX_IRQS, "description": "Interrupt number (exception "
                  "number minus 16)."},
        "name": {"type": "string", "description": "Interrupt name, sanitized to an identifier (IRQ<value> when the "
                 "SVD gives none)."},
        "description": {"type": "string", "description": "One-line interrupt description from the SVD (empty when "
                        "none)."},
        "peripheral": {"type": "string", "description": "Name of the peripheral the interrupt belongs to, sanitized "
                       "to an identifier (empty when none)."},
    },
}
SVD_DATA = {
    "type": "object",
    "required": ["device_name", "cpu_name", "profile_hint", "num_interrupts", "nvic_prio_bits", "vtor_present",
                 "mpu_present", "fpu_present", "sau_regions", "irq_count", "interrupts"],
    "properties": {
        "device_name": {"type": "string", "description": "The <device><name> value (empty when none)."},
        "cpu_name": {"type": "string", "description": "The <cpu><name> value, for example CM4 (empty when none)."},
        "profile_hint": {"type": ["string", "null"], "enum": list(PROFILE_NAMES) + [None],
                         "description": "The profile the <cpu> name implies (armv6-m, armv7-m, armv8-m.base, "
                         "armv8-m.main), or null when the name is not an M-profile core this plugin knows."},
        "num_interrupts": dict(_NULLABLE_INT, description="The <cpu><deviceNumInterrupts> value, or null when absent "
                               "or out of range."),
        "nvic_prio_bits": dict(_NULLABLE_INT, description="The <cpu><nvicPrioBits> value (at most 8), or null."),
        "vtor_present": dict(_NULLABLE_BOOL, description="The <cpu><vtorPresent> flag, or null when absent."),
        "mpu_present": dict(_NULLABLE_BOOL, description="The <cpu><mpuPresent> flag, or null when absent."),
        "fpu_present": dict(_NULLABLE_BOOL, description="The <cpu><fpuPresent> flag, or null when absent."),
        "sau_regions": dict(_NULLABLE_INT, description="The <cpu><sauNumRegions> value (at most 255), or null."),
        "irq_count": dict(_NULLABLE_INT, description="deviceNumInterrupts when given, otherwise the highest interrupt "
                          "value plus one; null when neither is known."),
        "interrupts": {
            "type": "object",
            "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
            "properties": {
                "items": {"type": "array", "items": _INTERRUPT_ITEM},
                "total": {"type": "integer", "minimum": 0},
                "offset": {"type": "integer", "minimum": 0,
                           "description": "Index of the first item on this page."},
                "limit": {"type": "integer", "minimum": 1, "description": "Requested page size."},
                "returned": {"type": "integer", "minimum": 0, "description": "Items on this page."},
                "truncated": {"type": "boolean",
                              "description": "True when items before or after this page exist."},
                "next_offset": {"type": ["integer", "null"], "minimum": 0,
                                "description": "Offset of the next page, or null when this is the last one."},
            },
            "description": "One page of the interrupts (each merged to one entry per value); total is the complete "
            "count.",
        },
    },
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _load_svd(args: Dict[str, Any], ctx: CallContext) -> Optional[Any]:
    """Parse the optional svd_path argument into a core SvdInfo (``None`` when none was given)."""
    path = args.get("svd_path")
    if path is None:
        return None
    svd = ctx.import_core(PLUGIN_ID, PACKAGE, "svd")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    binary = ctx.load(path)
    if binary.size == 0:
        raise InputError(f"the SVD file {binary.name} is empty")
    ctx.require_document(binary, "CMSIS-SVD files")
    try:
        return svd.parse_svd(binary.data)
    except errors.LimitError as exc:  # a subclass of ParseError: caught first
        raise LimitExceededError(f"the SVD file {binary.name} exceeds a parser limit: {exc}") from None
    except errors.ParseError as exc:
        raise AnalysisError(f"the SVD file {binary.name} could not be parsed: {exc}") from None


def _build_plan(args: Dict[str, Any], ctx: CallContext, bringup: Any, model: Any, errors: Any
                ) -> Tuple[Any, Any]:
    """Load the firmware, map it as one region at the load address and run pass 1."""
    binary = ctx.binary
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there is no firmware image to bring up")
    load = parse_address(args["load_address"], "load_address")
    if load > MAX_U32:
        raise InputError("load_address must be a 32-bit address in 0 .. 0xffffffff (Cortex-M is a 32-bit "
                         "architecture)")
    image = model.Image([model.Region(load, binary.data)])
    options = bringup.BringupOptions(profile=args["profile"], max_sram_size=args["max_sram_size"],
                                     map_core_peripherals=args["map_core_peripherals"])
    svd = _load_svd(args, ctx)
    tick = errors.cancel_poll(ctx.should_stop)
    try:
        plan = bringup.analyze(image, svd, options, tick=tick)
    except errors.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    return image, plan


# ---------------------------------------------------------------------------
# raw_bytes tools
# ---------------------------------------------------------------------------


def _analyze(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    bringup = ctx.import_core(PLUGIN_ID, PACKAGE, "bringup")
    model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    _image, plan = _build_plan(args, ctx, bringup, model, errors)
    decoded = bringup.not_decoded(plan)
    for warning in plan.warnings:
        ctx.warn(warning)
    return report.metadata_summary(plan, decoded)


def _parse_svd(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    svd = ctx.import_core(PLUGIN_ID, PACKAGE, "svd")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    binary = ctx.binary
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there is no SVD file to parse")
    ctx.require_document(binary, "CMSIS-SVD files")
    try:
        info = svd.parse_svd(binary.data)
    except errors.LimitError as exc:  # a subclass of ParseError: caught first
        raise LimitExceededError(f"{binary.name} exceeds a CMSIS-SVD parser limit: {exc}") from None
    except errors.ParseError as exc:
        raise AnalysisError(f"{binary.name} could not be parsed as a CMSIS-SVD file: {exc}") from None
    for warning in info.warnings:
        ctx.warn(warning)
    interrupts = [{"value": value, "name": name, "description": description, "peripheral": peripheral}
                  for value, name, description, peripheral in info.interrupts]
    return {
        "device_name": info.device_name,
        "cpu_name": info.cpu_name,
        "profile_hint": info.profile_hint,
        "num_interrupts": info.num_interrupts,
        "nvic_prio_bits": info.nvic_prio_bits,
        "vtor_present": info.vtor_present,
        "mpu_present": info.mpu_present,
        "fpu_present": info.fpu_present,
        "sau_regions": info.sau_regions,
        "irq_count": info.irq_count,
        "interrupts": ctx.page(interrupts, args["offset"], args["limit"]),
    }


# ---------------------------------------------------------------------------
# bn_analysis tool
# ---------------------------------------------------------------------------


def _decode_register_writes(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    bringup = ctx.import_core(PLUGIN_ID, PACKAGE, "bringup")
    model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    analysis = args["analysis"]
    events: List[Any] = []
    for index, item in enumerate(analysis["store_events"]):
        value = item["value"]
        events.append(model.StoreEvent(
            parse_address(item["function"], f"analysis.store_events[{index}].function"),
            parse_address(item["site"], f"analysis.store_events[{index}].site"),
            parse_address(item["address"], f"analysis.store_events[{index}].address"),
            item["width"],
            None if value is None else parse_address(value, f"analysis.store_events[{index}].value"),
            bool(item.get("path_break", False)),
        ))
    bitband: List[Tuple[int, int, int]] = []
    for index, item in enumerate(analysis.get("bitband_refs", [])):
        bitband.append((
            parse_address(item["function"], f"analysis.bitband_refs[{index}].function"),
            parse_address(item["site"], f"analysis.bitband_refs[{index}].site"),
            parse_address(item["alias"], f"analysis.bitband_refs[{index}].alias"),
        ))
    image, plan = _build_plan(args, ctx, bringup, model, errors)
    tick = errors.cancel_poll(ctx.should_stop)
    try:
        decoded = bringup.finish(plan, image, events, bitband, tick=tick)
    except errors.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    for warning in plan.warnings:
        ctx.warn(warning)
    for warning in decoded.warnings:
        ctx.warn(warning)
    return report.metadata_summary(plan, decoded)


# ---------------------------------------------------------------------------
# tool definitions
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="cortexm-bringup.analyze",
        title="Bring up a raw Cortex-M firmware image",
        description=(
            "Pass 1 of Cortex-M bring-up, from the image bytes alone: map the raw little-endian firmware at the given "
            "load address, find and score the vector tables, check the load address (and suggest a better one when it "
            "does not fit), name the handlers, infer SRAM, map the core register blocks (NVIC, SCB, SysTick, MPU, SAU, "
            "...) and find TrustZone-M secure gateway veneers. Returns the summary the plugin stores: the profile and "
            "where it came from, whether the result applies, the tables with their status and score, the handler "
            "names, the typed register blocks, the veneers and the inferred SRAM and Non-secure Callable ranges. "
            "Register writes are not decoded here (decoded is false); use cortexm-bringup.decode_register_writes for "
            "pass 2."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "load_address": dict(_LOAD_ADDRESS),
                "profile": dict(_PROFILE),
                "max_sram_size": dict(_MAX_SRAM),
                "map_core_peripherals": dict(_MAP_CORE),
                "svd_path": dict(_SVD_PATH),
            },
            ["path", "load_address"],
        ),
        impl=_analyze,
        data_schema=SUMMARY_DATA,
    ),
    define_tool(
        name="cortexm-bringup.parse_svd",
        title="Parse a CMSIS-SVD file for Cortex-M bring-up",
        description=(
            "Read the <cpu> facts and <interrupt> elements of a CMSIS-SVD XML file, as the bring-up uses them: the "
            "device and CPU names, the profile the CPU implies, the interrupt count, the NVIC priority bits, the VTOR, "
            "MPU and FPU presence flags, the SAU region count, and the interrupts (one entry per value, with name, "
            "description and peripheral; paged). The parser refuses any DOCTYPE or entity, so nothing outside the file "
            "is read."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "offset": offset_schema("Index of the first interrupt to return."),
                "limit": limit_schema(200, 2000, "Most interrupts to return (default 200)."),
            },
            ["path"],
        ),
        impl=_parse_svd,
        data_schema=SVD_DATA,
    ),
    define_tool(
        name="cortexm-bringup.decode_register_writes",
        title="Decode Cortex-M VTOR, MPU and SAU register writes",
        description=(
            "Pass 2 of Cortex-M bring-up: decode the constant VTOR, MPU and SAU register writes and bit-band accesses "
            "the caller read from the Binary Ninja MLIL. The adapter re-derives pass 1 from the file at path and the "
            "load address, then replays the register writes function by function (register state carried only along a "
            "straight path, a path_break store starting from unknown state). Returns the same summary as "
            "cortexm-bringup.analyze, now with decoded true: the VTOR writes with what each points at (an existing "
            "table, a table found through it, a table in RAM, or unresolved), any tables found through VTOR, and the "
            "counts of MPU regions, SAU regions and unresolved writes. A value or region number the writes do not "
            "determine is reported as unresolved, never guessed."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["get_il", "bn_functions"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "path": dict(PATH_SCHEMA, description=PATH_SCHEMA["description"] + " The raw firmware image that is "
                             "open in Binary Ninja; pass 1 is re-derived from it."),
                "load_address": dict(_LOAD_ADDRESS),
                "profile": dict(_PROFILE),
                "max_sram_size": dict(_MAX_SRAM),
                "map_core_peripherals": dict(_MAP_CORE),
                "svd_path": dict(_SVD_PATH),
            },
            ["analysis", "path", "load_address"],
        ),
        impl=_decode_register_writes,
        data_schema=SUMMARY_DATA,
    ),
]
