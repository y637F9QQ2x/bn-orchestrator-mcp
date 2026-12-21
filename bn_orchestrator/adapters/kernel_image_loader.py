"""Adapter for the kernel-image-loader plugin (Kernel Image Loader): three raw_bytes tools.

The plugin unwraps a raw Linux or Android kernel image (bzImage, zImage, EFI
zboot, arm64/RISC-V Image, ELF-wrapped vmlinuz, stripped vmlinux, or a whole
compressed stream), decodes its kallsyms tables without /proc/kallsyms, and
plans the load address, memory regions, platform and function/data symbols.
Its pure core entry point ``core.pipeline.analyze(data)`` takes the whole file
bytes and returns a fully structured ``model.Analysis``; the Binary Ninja glue
(``kernel_image_loader/bn_adapter.py``) only reads the file behind the view and
calls it, then applies the result to the view.  So every tool here is
``raw_bytes``: it reads the file through the secure loader and calls
``analyze``.

Decoders are passed as ``None``: gzip, xz (standard filters), lzma and bzip2
(stdlib) and the LZ4 legacy frame (pure Python) decode here, but zstd streams
and xz streams whose BCJ branch filter Python's lzma lacks need Binary Ninja's
own transforms and are reported as not decoded (surfaced in the analysis
errors).  Addresses are integers in the core; they are emitted as 0x hex
strings to match the suite convention (and because a kernel link address such
as 0xffffffc008000000 is beyond the range a JSON number holds exactly).

Not exposed, because it needs a live Binary Ninja session: applying the plan to
the view (memory regions, sections, functions, symbols, types, comments, the
view platform), the zstd and exotic-BCJ-xz decoders backed by Binary Ninja's
transforms, the open view's platform/pointer-size/endianness hint, the
checks against the live view's mapping, and the summary stored in the view's
metadata.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional, Tuple

from ..errors import AnalysisError
from .base import (
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    current_context,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
)

PLUGIN_ID = "kernel-image-loader"
PACKAGE = "kernel_image_loader"

#: kernel_image_loader.core.mapping.MAX_REGIONS: the plan never maps more memory regions.
MAX_REGIONS = 64
#: kernel_image_loader.core.elf.MAX_SECTIONS_USED: at most this many ELF sections are read, so at most this
#: many planned sections.
MAX_SECTIONS = 512
#: A payload is unwrapped at most kernel_image_loader.core.unwrap.MAX_DEPTH (3) levels, plus the input itself.
MAX_LAYERS = 64
#: Candidates searched for kallsyms (the unwrapped streams); far above what the core yields in one run.
MAX_CANDIDATES = 1024
#: Alias names listed per planned symbol (names that share one address); counts stay complete elsewhere.
MAX_ALIASES = 4096
#: Warning and error sentences carried in the analyze output; the rest are summarized with a notice.
MAX_MESSAGES = 500

#: kernel_image_loader.core.kallsyms.ADDRESS_MODES: how the kallsyms table encodes each symbol's address.
ADDRESS_MODES = ("absolute", "relative", "relative-percpu", "offsets-anchored", "place-relative", "offsets-absolute")
#: model.KallsymsLayout.order: the table order (names-first is Linux 6.4 and later).
ORDERS = ("addresses-first", "names-first")
#: model.LoadPlan.base_source: where the load address came from.
BASE_SOURCES = ("elf", "table-symbol", "_text", "_start", "linux_banner", "derived", "assumed")
#: core.mapping region/section semantics.
SEMANTICS = ("code", "rodata", "data")
#: model.PlannedSymbol.kind.
KINDS = ("function", "data")
#: core.mapping plan counts (core.mapping.plan_load always emits exactly these six).
COUNT_KEYS = ("symbols", "functions", "data", "aliases", "regions", "kallsyms")

#: Exceptions the core documents it will not raise but a hostile file might still provoke; they become
#: analysis_failed rather than an internal error.
_CORE_DEFECTS = (ArithmeticError, LookupError, ValueError, RecursionError, struct.error)


# ---------------------------------------------------------------------------
# data_schema fragment helpers
# ---------------------------------------------------------------------------

def _str(description: str) -> Dict[str, Any]:
    return {"type": "string", "description": description}


def _nstr(description: str) -> Dict[str, Any]:
    return {"type": ["string", "null"], "description": description}


def _int(description: str) -> Dict[str, Any]:
    return {"type": "integer", "minimum": 0, "description": description}


def _nint(description: str) -> Dict[str, Any]:
    return {"type": ["integer", "null"], "minimum": 0, "description": description}


def _bool(description: str) -> Dict[str, Any]:
    return {"type": "boolean", "description": description}


def _nbool(description: str) -> Dict[str, Any]:
    return {"type": ["boolean", "null"], "description": description}


def _hex_field(description: str) -> Dict[str, Any]:
    return {"type": "string", "pattern": "^0x[0-9a-f]+$", "description": description}


def _nhex_field(description: str) -> Dict[str, Any]:
    return {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$", "description": description}


def _enum(values: Tuple[str, ...], description: str, *, nullable: bool = False) -> Dict[str, Any]:
    allowed: List[Any] = list(values)
    if nullable:
        allowed.append(None)
    return {"enum": allowed, "description": description}


def _obj(properties: Dict[str, Any], *, nullable: bool = False, description: str = "") -> Dict[str, Any]:
    """A data-schema object: every property is required (always emitted); objects stay open (no
    additionalProperties) unless a caller has verified the complete key set."""
    schema: Dict[str, Any] = {
        "type": ["object", "null"] if nullable else "object",
        "required": list(properties),
        "properties": properties,
    }
    if description:
        schema["description"] = description
    return schema


def _array(item_schema: Dict[str, Any], max_items: int, description: str) -> Dict[str, Any]:
    return {"type": "array", "maxItems": max_items, "items": item_schema, "description": description}


def _page(item_schema: Dict[str, Any], description: str) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "description": description,
        "properties": {
            "items": {"type": "array", "items": item_schema, "description": "The items on this page."},
            "total": _int("Total items before paging."),
            "offset": _int("Index of the first item on this page."),
            "limit": _int("The page size that was requested."),
            "returned": _int("Number of items on this page."),
            "truncated": _bool("True when items before the offset or after this page exist."),
            "next_offset": {"type": ["integer", "null"], "minimum": 0,
                            "description": "Offset of the next page, or null when this is the last page."},
        },
    }


# ---------------------------------------------------------------------------
# data schemas
# ---------------------------------------------------------------------------

LAYER = _obj({
    "kind": _str("The container or codec of this unwrapping step (e.g. bzImage, zimg, gzip, xz, lz4, raw)."),
    "offset": _int("Offset of this step's bytes inside the previous layer (a file offset)."),
    "size": _int("Size of this step's input in bytes."),
    "note": _str("A short note about this step (may be empty)."),
})

ARCH = _obj({
    "machine": _nstr("Architecture the payload headers name (x86_64, aarch64, arm, mips, ...); null when unknown."),
    "bits": {"type": ["integer", "null"], "enum": [32, 64, None],
             "description": "Pointer width in bits the headers imply (32 or 64); null when unknown."},
    "big_endian": _nbool("True for a big-endian target; null when the headers do not say."),
    "source": _str("Where the architecture hint came from (e.g. ELF payload, arm64 header, wrapper ELF, none)."),
}, description="What the payload's headers say about the architecture (any field may be unknown).")

ELF = _obj({
    "bits": {"type": "integer", "enum": [32, 64], "description": "ELF class: 32 or 64 bit."},
    "big_endian": _bool("True when the ELF is big-endian."),
    "machine_name": _nstr("ELF machine name (x86_64, aarch64, ...); null when the e_machine value is unknown."),
    "entry": _hex_field("ELF entry point address."),
    "segments": _int("Number of program headers (PT_LOAD and others) parsed."),
    "sections": _int("Number of section headers parsed."),
}, nullable=True, description="ELF facts when the kernel payload is itself an ELF (vmlinux); null otherwise.")

PAYLOAD = _obj({
    "container": _str("What the recovered kernel bytes start with (elf, arm64-image, riscv-image, raw, ...); "
                      "empty when unknown."),
    "arch": ARCH,
    "elf": ELF,
}, nullable=True, description="The recovered kernel payload; null when no kernel was found.")

LAYOUT = _obj({
    "count": _int("Number of kallsyms entries."),
    "address_mode": _enum(ADDRESS_MODES, "How the table encodes addresses: absolute (pre-4.6), relative or "
                          "relative-percpu (base-relative offsets, the per-cpu variant keeps absolute per-cpu "
                          "values), offsets-anchored (offsets without a relative base), place-relative (7.x, "
                          "relative to each offset's own place) or offsets-absolute (7.x 32-bit non-relocatable)."),
    "order": _enum(ORDERS, "Table order: addresses-first (before 6.4) or names-first (6.4 and later)."),
    "pointer_size": {"type": "integer", "enum": [4, 8], "description": "Target pointer size in bytes (4 or 8)."},
    "big_endian": _bool("True when the kallsyms tables are big-endian."),
    "big_names": _bool("True when name lengths are 2 bytes (Linux 6.1 and later)."),
    "identity_tokens": _bool("True when the token table maps each byte to itself (names are not token-compressed)."),
    "token_table": _int("Payload offset of kallsyms_token_table."),
    "num_syms": _int("Payload offset of the kallsyms_num_syms field."),
    "seqs": _nint("Payload offset of kallsyms_seqs_of_names (Linux 6.2 and later); null when the table has none."),
    "relative_base": _nhex_field("Resolved kallsyms_relative_base address; null for a table without one."),
}, description="Where the kallsyms tables are and how they are encoded.")

KALLSYMS = _obj({
    "layout": LAYOUT,
    "out_of_order": _int("Entries whose address is lower than the previous entry's (a sign of a misread table)."),
    "invalid_names": _int("Entries whose decoded name is not printable ASCII."),
}, nullable=True, description="The decoded kallsyms table summary; null when no table was found.")

REGION = _obj({
    "name": _str("Region name (e.g. load0, text, rodata, data, image)."),
    "start": _hex_field("Start address of the region."),
    "end": _hex_field("End address of the region (exclusive)."),
    "backed": _int("Bytes of the payload mapped at the start of the region."),
    "unbacked": _int("Zero-filled bytes after the backed bytes (bss)."),
    "r": _bool("Readable."),
    "w": _bool("Writable."),
    "x": _bool("Executable."),
    "semantics": _enum(SEMANTICS, "What the region holds: code, rodata or data."),
})

SECTION = _obj({
    "name": _str("Section name."),
    "start": _hex_field("Start address of the section."),
    "length": _int("Length of the section in bytes."),
    "semantics": _enum(SEMANTICS, "What the section holds: code, rodata or data."),
})

SKIPPED = _obj({
    "label": _str("What kind of kallsyms entry was skipped (e.g. __pfx_ function padding labels, __cfi_ stubs)."),
    "count": _int("How many entries of this kind were skipped."),
})

COUNTS = _obj({key: _int(text) for key, text in (
    ("symbols", "Planned symbols (functions plus data)."),
    ("functions", "Planned function symbols."),
    ("data", "Planned data symbols."),
    ("aliases", "Extra names that share an address with a planned symbol (listed in comments)."),
    ("regions", "Planned memory regions."),
    ("kallsyms", "kallsyms entries decoded."),
)}, description="Counts of what the plan would create.")

BANNER = _obj({
    "text": _str("The Linux version banner line, without its trailing newline."),
    "version": _str("The kernel version taken from the banner (e.g. 6.6.0-synthetic)."),
    "address": _nhex_field("Address of the banner in the mapped image; null when it is not mapped."),
}, nullable=True, description="The Linux version banner; null when none was found.")

PLAN = _obj({
    "platform": _nstr("Binary Ninja platform for the kernel (e.g. linux-aarch64); null when Binary Ninja 6.0 "
                      "has none for this architecture."),
    "platform_source": _str("Where the platform was chosen: setting (platform_override), a detected (<hint>) "
                            "string, the view's platform, or none."),
    "thumb_platform": _nstr("The Thumb-2 platform when the kernel's functions are Thumb-2 (e.g. linux-thumb2); "
                            "null otherwise."),
    "machine": _nstr("Architecture name the plan settled on; null when unknown."),
    "pointer_size": {"type": "integer", "enum": [4, 8], "description": "Target pointer size in bytes (4 or 8)."},
    "big_endian": _bool("True when the target is big-endian."),
    "image_base": _hex_field("Load address the kernel is mapped at."),
    "base_source": _enum(BASE_SOURCES, "How the load address was found: elf (program headers), table-symbol (a "
                         "kallsyms table symbol, exact), _text or _start (a symbol at the start of the image), "
                         "linux_banner (from the banner's place, exact), derived (from where functions start) or "
                         "assumed (the architecture's usual link address)."),
    "regions": _array(REGION, MAX_REGIONS, "Memory regions the plan would map."),
    "sections": _array(SECTION, MAX_SECTIONS, "Sections the plan would create."),
    "counts": COUNTS,
    "skipped": _array(SKIPPED, 32, "Kinds of kallsyms entry that were skipped, with their counts."),
    "banner": BANNER,
}, nullable=True, description="The load plan; null when no kernel was found.")

ANALYZE_DATA = {
    "type": "object",
    "required": ["source_size", "sha256", "found", "candidates", "layers", "payload", "kallsyms", "plan",
                 "warnings", "errors"],
    "properties": {
        "source_size": _int("Size of the input file in bytes."),
        "sha256": _str("SHA-256 of the input file, lower-case hex."),
        "found": _bool("True when a kallsyms table was found and a load plan was produced."),
        "candidates": _array(_str("A candidate description, e.g. 'input@0x0 > gzip@0x1c (40960 bytes)'."),
                             MAX_CANDIDATES, "The unwrapped candidates searched for kallsyms, in order."),
        "layers": _array(LAYER, MAX_LAYERS, "The unwrapping steps that led to the chosen kernel payload."),
        "payload": PAYLOAD,
        "kallsyms": KALLSYMS,
        "plan": PLAN,
        "warnings": _array(_str("A warning about the analysis."), MAX_MESSAGES,
                           "Warnings the analysis produced (also surfaced as envelope warnings)."),
        "errors": _array(_str("A reason a candidate was rejected (e.g. a stream a stdlib decoder cannot read, "
                              "or a zstd stream that needs a Binary Ninja transform)."),
                         MAX_MESSAGES, "Why candidates before the chosen one (or every candidate) had no kallsyms."),
    },
}

SYMBOL = _obj({
    "address": _hex_field("Address of the symbol in the mapped image."),
    "name": _str("Primary symbol name."),
    "type": _str("The kallsyms type letter (T/t global/local text, W/w weak, D/d data, R/r read-only data, "
                 "B/b bss, V/v weak object, A/a absolute)."),
    "kind": _enum(KINDS, "function when the symbol is text that becomes a function, data otherwise."),
    "thumb": _bool("True when the function is Thumb-2 (its real entry is the address with bit 0 cleared)."),
    "aliases": _array(_str("Another name at this address."), MAX_ALIASES,
                      "Other names that share this address (merged into one symbol)."),
})

LIST_SYMBOLS_DATA = {
    "type": "object",
    "required": ["found", "image_base", "platform", "kallsyms", "symbols"],
    "properties": {
        "found": _bool("True when a kernel with a kallsyms table was found."),
        "image_base": _nhex_field("Load address the symbol addresses are relative to; null when no kernel "
                                  "was found."),
        "platform": _nstr("Binary Ninja platform for the kernel; null when none or no kernel was found."),
        "kallsyms": _obj({
            "count": _int("Number of kallsyms entries decoded."),
            "address_mode": _enum(ADDRESS_MODES, "How the kallsyms table encodes addresses."),
        }, nullable=True, description="kallsyms summary; null when no kernel was found."),
        "symbols": _page(SYMBOL, "The planned symbols (functions and data), after filtering, paged."),
    },
}

REPORT_DATA = {
    "type": "object",
    "required": ["report", "format", "truncated"],
    "properties": {
        "report": _str("The load report as Markdown or plain text."),
        "format": _enum(("text", "markdown"), "The format of the report field."),
        "truncated": _bool("True when the report lists only the first symbols (the full set is larger); use "
                           "kernel-image-loader.list_symbols for every symbol."),
    },
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

MAX_ADDRESS = (1 << 64) - 1


def _hex(value: int) -> str:
    """The output form of an address the core computed; a value outside 0 .. 2**64-1 (a corrupt or hostile
    header) is wrapped modulo 2**64, with a warning that says so."""
    if isinstance(value, int) and not isinstance(value, bool) and not 0 <= value <= MAX_ADDRESS:
        ctx = current_context()
        if ctx is not None:
            ctx.warn("some addresses computed from the image lie outside 0 .. 2**64-1 (corrupt or hostile data); "
                     "they are shown modulo 2**64")
        value &= MAX_ADDRESS
    return hex_address(value)


def _hex_or_none(value: Optional[int]) -> Optional[str]:
    return _hex(value) if value is not None else None


def _strings(items: Any, cap: int, ctx: CallContext, what: str) -> List[str]:
    values = [str(item) for item in items]
    if len(values) > cap:
        ctx.mark_truncated(f"only the first {cap} {what} are listed ({len(values)} in all)")
        values = values[:cap]
    return values


class _Core:
    """The core modules a call uses, imported lazily through the contract (never at module import time)."""

    def __init__(self, ctx: CallContext) -> None:
        self.pipeline = ctx.import_core(PLUGIN_ID, PACKAGE, "pipeline")
        self.report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
        self.errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")


def _run_analyze(args: Dict[str, Any], ctx: CallContext, core: _Core) -> Any:
    """Run the pure pipeline on the loaded file with decoders=None (stdlib codecs only)."""
    binary = ctx.binary
    options = core.pipeline.AnalyzeOptions(platform_override=args.get("platform_override"), view=None)
    try:
        return core.pipeline.analyze(binary.data, options=options, decoders=None, should_cancel=ctx.should_stop)
    except core.errors.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except core.errors.ParseError as exc:  # the pipeline collects these per candidate; defensive if one escapes
        raise AnalysisError(f"{binary.name} could not be analysed as a kernel image: {exc}") from None
    except _CORE_DEFECTS as exc:  # a hostile file can still trip the core (arithmetic on corrupt 64-bit fields)
        raise AnalysisError(f"the kernel image {binary.name} could not be decoded: the kernel-image-loader core "
                            f"failed on it ({type(exc).__name__}: {str(exc)[:200]}); its headers or kallsyms tables "
                            "are probably corrupt") from None


def _layout(layout: Any) -> Dict[str, Any]:
    return {
        "count": layout.count,
        "address_mode": layout.address_mode,
        "order": layout.order,
        "pointer_size": layout.pointer_size,
        "big_endian": bool(layout.big_endian),
        "big_names": bool(layout.big_names),
        "identity_tokens": bool(layout.identity_tokens),
        "token_table": layout.token_table,
        "num_syms": layout.num_syms,
        "seqs": layout.seqs,
        "relative_base": _hex_or_none(layout.relative_base),
    }


def _payload(payload: Any) -> Optional[Dict[str, Any]]:
    if payload is None:
        return None
    arch = payload.arch
    elf = payload.elf
    return {
        "container": payload.container or "",
        "arch": {
            "machine": arch.machine,
            "bits": arch.bits if arch.bits in (32, 64) else None,
            "big_endian": arch.big_endian,
            "source": arch.source,
        },
        "elf": None if elf is None else {
            "bits": elf.bits,
            "big_endian": bool(elf.big_endian),
            "machine_name": elf.machine_name,
            "entry": _hex(elf.entry),
            "segments": len(elf.segments),
            "sections": len(elf.sections),
        },
    }


def _plan(plan: Any) -> Optional[Dict[str, Any]]:
    if plan is None:
        return None
    banner = plan.banner
    return {
        "platform": plan.platform,
        "platform_source": plan.platform_source,
        "thumb_platform": plan.thumb_platform,
        "machine": plan.machine,
        "pointer_size": plan.pointer_size,
        "big_endian": bool(plan.big_endian),
        "image_base": _hex(plan.image_base),
        "base_source": plan.base_source,
        "regions": [
            {"name": region.name, "start": _hex(region.start), "end": _hex(region.end), "backed": region.backed,
             "unbacked": region.unbacked, "r": bool(region.r), "w": bool(region.w), "x": bool(region.x),
             "semantics": region.semantics}
            for region in plan.regions[:MAX_REGIONS]
        ],
        "sections": [
            {"name": section.name, "start": _hex(section.start), "length": section.length,
             "semantics": section.semantics}
            for section in plan.sections[:MAX_SECTIONS]
        ],
        "counts": {key: value for key, value in plan.counts},
        "skipped": [{"label": label, "count": count} for label, count in plan.skipped],
        "banner": None if banner is None else {
            "text": banner.text, "version": banner.version, "address": _hex_or_none(banner.address),
        },
    }


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

def _analyze(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    analysis = _run_analyze(args, ctx, core)
    for warning in analysis.warnings:
        ctx.warn(str(warning))
    if not analysis.found:
        ctx.warn(f"no kallsyms table was found in {ctx.binary.name}: it may not be a Linux kernel image, or it was "
                 "built without CONFIG_KALLSYMS (see the errors field for why each candidate was rejected)")
    return {
        "source_size": analysis.source_size,
        "sha256": analysis.sha256,
        "found": bool(analysis.found),
        "candidates": _strings(analysis.candidates, MAX_CANDIDATES, ctx, "candidates searched"),
        "layers": [
            {"kind": layer.kind, "offset": layer.offset, "size": layer.size, "note": layer.note}
            for layer in (analysis.payload.layers[:MAX_LAYERS] if analysis.payload is not None else ())
        ],
        "payload": _payload(analysis.payload),
        "kallsyms": None if analysis.kallsyms is None else {
            "layout": _layout(analysis.kallsyms.layout),
            "out_of_order": analysis.kallsyms.out_of_order,
            "invalid_names": analysis.kallsyms.invalid_names,
        },
        "plan": _plan(analysis.plan),
        "warnings": _strings(analysis.warnings, MAX_MESSAGES, ctx, "warnings"),
        "errors": _strings(analysis.errors, MAX_MESSAGES, ctx, "candidate errors"),
    }


def _list_symbols(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    analysis = _run_analyze(args, ctx, core)
    for warning in analysis.warnings:
        ctx.warn(str(warning))
    plan = analysis.plan
    if plan is None:
        ctx.warn(f"no kernel with a kallsyms table was found in {ctx.binary.name}; there are no symbols to list")
        symbols: Tuple[Any, ...] = ()
    else:
        symbols = plan.symbols
    needle = args.get("name_contains")
    wanted_kind = args.get("kind")
    wanted_type = args.get("type")
    selected = [
        symbol for symbol in symbols
        if (needle is None or needle in symbol.name)
        and (wanted_kind is None or symbol.kind == wanted_kind)
        and (wanted_type is None or symbol.type == wanted_type)
    ]
    page = ctx.page(selected, args["offset"], args["limit"])
    page["items"] = [
        {
            "address": _hex(symbol.address),
            "name": symbol.name,
            "type": symbol.type,
            "kind": symbol.kind,
            "thumb": bool(symbol.thumb),
            "aliases": list(symbol.aliases[:MAX_ALIASES]),
        }
        for symbol in page["items"]
    ]
    return {
        "found": bool(analysis.found),
        "image_base": _hex(plan.image_base) if plan is not None else None,
        "platform": plan.platform if plan is not None else None,
        "kallsyms": None if analysis.kallsyms is None else {
            "count": analysis.kallsyms.layout.count,
            "address_mode": analysis.kallsyms.layout.address_mode,
        },
        "symbols": page,
    }


def _report(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    analysis = _run_analyze(args, ctx, core)
    for warning in analysis.warnings:
        ctx.warn(str(warning))
    name = ctx.binary.name
    fmt = args["format"]
    builder = core.report.markdown_report if fmt == "markdown" else core.report.plaintext_report
    text = builder(analysis, name, name)
    omitted = analysis.plan is not None and len(analysis.plan.symbols) > core.report.MAX_LISTED
    if omitted:
        ctx.mark_truncated(f"the report lists only the first {core.report.MAX_LISTED} of "
                           f"{len(analysis.plan.symbols)} symbols; use kernel-image-loader.list_symbols for all")
    return {"report": text, "format": fmt, "truncated": omitted}


PLATFORM_OVERRIDE_SCHEMA = {
    "type": "string",
    "minLength": 1,
    "maxLength": 64,
    "pattern": "^[A-Za-z0-9][A-Za-z0-9_.-]*$",
    "description": "Force the Binary Ninja platform (e.g. linux-aarch64, linux-armv7, linux-x86_64) instead of "
    "detecting it. Use it for a headerless or place-relative image whose pointer size the tables do not record.",
}


TOOLS = [
    define_tool(
        name="kernel-image-loader.analyze",
        title="Analyze a raw Linux kernel image",
        description=(
            "Find the Linux or Android kernel in a raw image (bzImage, zImage, EFI zboot, arm64/RISC-V Image, "
            "ELF-wrapped vmlinuz, stripped vmlinux, or a whole gzip/xz/lzma/bzip2/lz4 stream), decode its "
            "kallsyms tables without /proc/kallsyms, and return the identity and load plan: the SHA-256, the "
            "unwrapping layers and candidates searched, the payload container and architecture, the kallsyms "
            "layout, and the plan (platform, load address and how it was found, memory regions, sections, symbol "
            "counts and the banner). The symbol list itself is omitted here; use kernel-image-loader.list_symbols. "
            "found is false (with a warning and the per-candidate errors) when no kallsyms table was found. zstd "
            "and exotic-BCJ xz streams need Binary Ninja's own transforms and are reported in errors, not decoded. "
            "Addresses are 0x hex strings."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {"path": dict(PATH_SCHEMA), "platform_override": dict(PLATFORM_OVERRIDE_SCHEMA)},
            ["path"],
        ),
        impl=_analyze,
        data_schema=ANALYZE_DATA,
    ),
    define_tool(
        name="kernel-image-loader.list_symbols",
        title="List a kernel image's kallsyms symbols",
        description=(
            "Decode the kallsyms table of a raw Linux kernel image and list the symbols the plugin would create: "
            "address, primary name, kallsyms type letter, kind (function or data), the Thumb-2 flag and any alias "
            "names that share the address. __pfx_ padding labels, __cfi_ stubs, mapping symbols and section "
            "boundaries are excluded, as the plugin excludes them. Filter by name substring, kind or type letter; "
            "paged (a kernel has tens of thousands of symbols). Addresses are 0x hex strings."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "platform_override": dict(PLATFORM_OVERRIDE_SCHEMA),
                "name_contains": {"type": "string", "minLength": 1, "maxLength": 256,
                                  "description": "Keep only symbols whose name contains this text (case-sensitive)."},
                "kind": {"enum": list(KINDS),
                         "description": "Keep only symbols of this kind: function or data."},
                "type": {"type": "string", "minLength": 1, "maxLength": 1,
                         "description": "Keep only symbols with this kallsyms type letter (e.g. T, t, W, D, R, B)."},
                "offset": offset_schema("Index of the first symbol to return (after filtering)."),
                "limit": limit_schema(200, 2000, "Most symbols to return (default 200)."),
            },
            ["path"],
        ),
        impl=_list_symbols,
        data_schema=LIST_SYMBOLS_DATA,
    ),
    define_tool(
        name="kernel-image-loader.report",
        title="Report a kernel image load as text",
        description=(
            "Produce the human-readable load report for a raw Linux kernel image, as the plugin's Show Report "
            "does: a summary (input, unwrapping, kernel banner, architecture, platform, load address, kallsyms "
            "layout, symbol-type counts and planned counts), the memory regions table, the candidates searched, "
            "any warnings and errors, and the first symbols. Choose Markdown or plain text. The same facts in "
            "structured form are in kernel-image-loader.analyze; truncated is true when more symbols exist than "
            "the report lists."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "platform_override": dict(PLATFORM_OVERRIDE_SCHEMA),
                "format": {"enum": ["text", "markdown"], "default": "markdown",
                           "description": "Report format: markdown (default) or text."},
            },
            ["path"],
        ),
        impl=_report,
        data_schema=REPORT_DATA,
    ),
]
