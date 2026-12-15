"""Adapter for the entry-finder plugin (Main Finder): three raw_bytes tools and one bn_analysis tool.

The plugin follows a binary's C-runtime start-up code from the image entry point to the program's own
entry point (``main``, ``WinMain``, ``DllMain``, ``DriverEntry``, Go's ``main.main``, a Rust ``main`` ...).
In Binary Ninja (``entry_finder.bn_adapter.analyze_view``) it feeds its pure core with:

* the executable header, parsed from the file's bytes (``core.binfmt.sniff``)            -> ``parse_header``
* ``main.main`` / ``runtime.main`` from the Go pclntab (``core.gopclntab``)               -> ``find_go_functions``
* evidence of the Rust runtime in the file's bytes (``core.runtimes.find_markers``)        -> ``identify_runtimes``
* the calls each start-up function makes, read from Binary Ninja's MLIL, walked lazily by
  ``core.matcher.analyze``                                                                -> ``find_entry_points``

The first three only need the file, so they are ``raw_bytes`` tools.  The matcher needs call lists that
only a disassembler/lifter can produce, so ``find_entry_points`` takes them from the caller
(``bn_analysis``) and never derives them from bytes; it may additionally read the file (optional ``path``)
for the header, the Go table and the Rust evidence, exactly as the plugin does.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from ..errors import AnalysisError, InputError, UnsupportedBinaryError
from .base import (
    BN_ANALYSIS,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    address_schema,
    define_tool,
    hex_address,
    object_schema,
    parse_address,
)

PLUGIN_ID = "entry-finder"
PACKAGE = "entry_finder"

MAX_LIBRARIES = 256  # entry_finder.core.binfmt.MAX_LIBRARIES: the core never reports more
MAX_HEADER_NOTES = 16  # entry_finder.core.binfmt.MAX_NOTES
MAX_ENTRIES = 10  # len(entry_finder.core.models.SLOT_ORDER): the matcher reports one entry per role
MAX_EVIDENCE = 32  # entry_finder.core.models.MAX_EVIDENCE
MAX_ALTERNATIVES = 16  # entry_finder.core.models.MAX_ALTERNATIVES
MAX_CORE_NOTES = 32  # entry_finder.core.matcher.MAX_NOTES
MAX_NOTES = 64  # core notes plus the adapter's own
MAX_GO_NAMES = 16  # extra Go function names one call may look up
MAX_SYMBOLS = 64  # entry_finder.core.matcher.MAX_SYMBOLS
MAX_RUNTIMES = 16  # entry_finder.core.matcher.MAX_RUNTIMES
MAX_MISSING = 32  # functions the walk asked for but the caller did not supply, reported per call
MAX_FUNCTIONS = 512  # call lists per call: start-up paths read a few dozen functions
MAX_CALLS = 512  # calls per supplied function (the core accepts 4096)
MAX_ARGS = 32  # entry_finder.core.models.Limits.max_args
MAX_FIELDS = 8  # entry_finder.core.models.MAX_FIELDS
MAX_ALIASES = 8  # entry_finder.core.models.MAX_ALIASES
MAX_NAME = 1024  # entry_finder.core.models.Limits.max_name
MAX_KNOWN_FUNCTIONS = 20_000
MAX_IMPORTS = 8_192
MAX_REGIONS = 4_096  # ELF program headers looked at (entry_finder.core.binfmt.MAX_PROGRAM_HEADERS)
MAX_PE_REGIONS = 256  # PE sections looked at (entry_finder.core.binfmt.MAX_PE_SECTIONS)
MAX_GO_SCAN = 256 * 1024 * 1024  # bytes searched for moduledata per call (entry_finder.bn_adapter.MAX_GO_SCAN)
MAX_ADDRESS = (1 << 64) - 1
DEFAULT_THRESHOLD = 0.5  # the plugin's entry_finder.minConfidence default

GO_ENTRY_NAMES = ("main.main", "runtime.main")  # entry_finder.core.gopclntab.GO_ENTRY_NAMES
EXECUTABLE_FORMATS = ("pe", "elf", "macho")
MACHINES = (  # the machine names entry_finder.core.binfmt reports (and its recognizers filter on)
    "x86", "x86_64", "arm", "thumb", "thumb2", "aarch64", "arm64ec", "arm64_32", "ia64", "riscv", "riscv32",
    "riscv64", "loongarch", "loongarch64", "sparc", "sparcv9", "mips", "ppc", "ppc64", "s390",
)

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
OPTIONAL_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
OPTIONAL_TEXT = {"type": ["string", "null"]}
NOTES = {"type": "array", "maxItems": MAX_NOTES, "items": {"type": "string"}}

HEADER_SCHEMA = {
    "type": "object",
    "required": ["format", "description", "bits", "machine", "endian", "image_type", "subsystem", "image_base",
                 "entry", "lc_main", "interpreter", "libraries", "dotnet", "managed_entry_token", "notes"],
    "properties": {
        "format": {"enum": ["pe", "elf", "macho", "unknown"]},
        "description": {"type": "string"},
        "bits": {"enum": [32, 64, None]},
        "machine": OPTIONAL_TEXT,
        "endian": {"enum": ["little", "big", None]},
        "image_type": {"enum": ["exe", "dll", "driver", "shared", "unknown"]},
        "subsystem": OPTIONAL_TEXT,
        "image_base": HEX,
        "entry": OPTIONAL_HEX,
        "lc_main": OPTIONAL_HEX,
        "interpreter": OPTIONAL_TEXT,
        "libraries": {"type": "array", "maxItems": MAX_LIBRARIES, "items": {"type": "string"}},
        "dotnet": {"type": "boolean"},
        "managed_entry_token": OPTIONAL_HEX,
        "notes": {"type": "array", "maxItems": MAX_HEADER_NOTES, "items": {"type": "string"}},
    },
}

FILE_SCHEMA = {
    "type": "object",
    "required": ["name", "size", "format"],
    "properties": {"name": {"type": "string"}, "size": {"type": "integer", "minimum": 0}, "format": {"type": "string"}},
}

GO_TABLE_SCHEMA = {
    "type": ["object", "null"],
    "required": ["file_offset", "address", "version", "pointer_size", "function_count", "header_text_start"],
    "properties": {
        "file_offset": {"type": "integer", "minimum": 0},
        "address": OPTIONAL_HEX,
        "version": {"enum": ["1.2", "1.16", "1.18", "1.20"]},
        "pointer_size": {"enum": [4, 8]},
        "function_count": {"type": "integer", "minimum": 0},
        "header_text_start": OPTIONAL_HEX,
    },
}

GO_FUNCTION_SCHEMA = {
    "type": "object",
    "required": ["name", "address", "text_offset"],
    "properties": {
        "name": {"type": "string"},
        "address": OPTIONAL_HEX,
        "text_offset": {"type": ["integer", "null"], "minimum": 0},
    },
}

TEXT_BASE_SOURCES = ["caller", "moduledata_text", "header_text_start", "text_section", "absolute_entries"]


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

def _core(ctx: CallContext, module: str) -> Any:
    return ctx.import_core(PLUGIN_ID, PACKAGE, module)


def _require_bytes(ctx: CallContext) -> Any:
    """The loaded file; an empty file is refused (there is nothing to analyse)."""
    binary = ctx.binary
    if binary.format == "empty":
        raise UnsupportedBinaryError(f"{binary.name} is empty; there is nothing to analyse",
                                     details={"format": binary.format})
    return binary


def _require_executable(ctx: CallContext) -> Any:
    """The loaded file when it is a PE, ELF or (thin) Mach-O image, else ``unsupported_binary``."""
    binary = _require_bytes(ctx)
    if binary.format == "macho_fat":
        raise UnsupportedBinaryError(
            f"{binary.name} is a universal (fat) Mach-O file; extract one architecture slice first "
            "(for example with lipo -thin) and analyse that",
            details={"format": binary.format, "supported": list(EXECUTABLE_FORMATS)},
        )
    binary.require_format(*EXECUTABLE_FORMATS)
    return binary


def _stoppable(ctx: CallContext, scan: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """``scan(*args, cancelled=ctx.should_stop, **kwargs)``: a core scan that honours the call's deadline.

    The core's ``errors.Cancelled`` is a ``ParseError``; it is turned into the call's own timeout or
    cancellation here, so the callers' ``ParseError`` handlers never report a stop as damaged data.
    """
    errors = _core(ctx, "errors")
    try:
        return scan(*args, cancelled=ctx.should_stop, **kwargs)
    except errors.Cancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise


def _optional(text: str) -> Optional[str]:
    return text if text else None


def _header_data(info: Any, report: Any) -> Dict[str, Any]:
    """A core ``BinaryInfo`` as documented JSON (see HEADER_SCHEMA)."""
    return {
        "format": info.format,
        "description": report.describe_info(info),
        "bits": info.bits or None,
        "machine": _optional(info.machine),
        "endian": _optional(info.endian),
        "image_type": info.image_type,
        "subsystem": _optional(info.subsystem),
        "image_base": hex_address(info.image_base),
        "entry": None if info.entry is None else hex_address(info.entry),
        "lc_main": None if info.main is None else hex_address(info.main),
        "interpreter": _optional(info.interpreter),
        "libraries": list(info.libraries),
        "dotnet": info.clr,
        "managed_entry_token": None if info.clr_entry is None else f"0x{info.clr_entry:08x}",
        "notes": list(info.notes),
    }


def _file_data(binary: Any) -> Dict[str, Any]:
    return {"name": binary.name, "size": binary.size, "format": binary.format}


# ---------------------------------------------------------------------------
# file layout: what Binary Ninja's segments give the plugin (bv.segments / bv.sections)
# ---------------------------------------------------------------------------

# A mapped part of the image: (name, virtual address, virtual size, file offset, file size, executable).
Region = Tuple[str, int, int, int, int, bool]


def _pe_regions(reader: Any, image_base: int) -> List[Region]:
    pe = reader.u32(0x3C)
    coff = pe + 4
    count = min(reader.u16(coff + 2), MAX_PE_REGIONS)
    table = coff + 20 + reader.u16(coff + 16)
    regions: List[Region] = []
    for index in range(count):
        entry = table + 40 * index
        name = reader.fixed_string(entry, 8).decode("ascii", "replace")
        virtual_size, virtual_address = reader.u32(entry + 8), reader.u32(entry + 12)
        raw_size, raw_offset = reader.u32(entry + 16), reader.u32(entry + 20)
        characteristics = reader.u32(entry + 36)
        executable = bool(characteristics & 0x20000000 or characteristics & 0x20)  # MEM_EXECUTE or CNT_CODE
        file_size = min(raw_size, virtual_size) if virtual_size else raw_size
        regions.append((name, (image_base + virtual_address) & MAX_ADDRESS, max(virtual_size, raw_size),
                        raw_offset, file_size, executable))
    return regions


def _elf_regions(reader: Any, bits: int) -> List[Region]:
    if bits == 64:
        table, entry_size, count = reader.u64(32), reader.u16(54), reader.u16(56)
    else:
        table, entry_size, count = reader.u32(28), reader.u16(42), reader.u16(44)
    regions: List[Region] = []
    for index in range(min(count, MAX_REGIONS)):
        header = table + entry_size * index
        if reader.u32(header) != 1:  # PT_LOAD
            continue
        if bits == 64:
            flags, offset, vaddr = reader.u32(header + 4), reader.u64(header + 8), reader.u64(header + 16)
            file_size, memory_size = reader.u64(header + 32), reader.u64(header + 40)
        else:
            offset, vaddr, file_size = reader.u32(header + 4), reader.u32(header + 8), reader.u32(header + 16)
            memory_size, flags = reader.u32(header + 20), reader.u32(header + 24)
        regions.append((f"PT_LOAD[{index}]", vaddr, max(memory_size, file_size), offset, file_size, bool(flags & 1)))
    return regions


def _regions(ctx: CallContext, data: bytes, info: Any) -> List[Region]:
    """The mapped parts of a PE (sections) or ELF (PT_LOAD segments); ``[]`` when unknown or unreadable."""
    reader_module = _core(ctx, "reader")
    errors = _core(ctx, "errors")
    try:
        if info.format == "pe":
            return _pe_regions(reader_module.ByteReader(data), info.image_base)
        if info.format == "elf":
            return _elf_regions(reader_module.ByteReader(data, little=info.endian == "little"), info.bits)
    except errors.ParseError as exc:
        ctx.warn(f"the file's section/segment table could not be read ({exc}); Go addresses are not checked")
    return []


def _address_of_offset(regions: Sequence[Region], offset: int) -> Optional[int]:
    for _name, vaddr, _size, file_offset, file_size, _executable in regions:
        if file_offset <= offset < file_offset + file_size:
            return (vaddr + offset - file_offset) & MAX_ADDRESS
    return None


def _executable(regions: Sequence[Region], address: int) -> bool:
    return any(executable and vaddr <= address < vaddr + size for _n, vaddr, size, _o, _f, executable in regions)


# ---------------------------------------------------------------------------
# Go pclntab
# ---------------------------------------------------------------------------

class _GoTable:
    """A pclntab header that decodes and names a Go entry function."""

    def __init__(self, offset: int, version: str, pointer_size: int, count: int, header_text: Optional[int],
                 offsets: Dict[str, int]) -> None:
        self.offset = offset
        self.version = version
        self.pointer_size = pointer_size
        self.count = count
        self.header_text = header_text  # None for Go < 1.18 (absolute entries)
        self.offsets = offsets  # name -> entry (Go < 1.18) or offset from the text base (1.18+)

    @property
    def relative(self) -> bool:
        return self.header_text is not None


def _find_go_table(ctx: CallContext, data: bytes, names: Sequence[str]) -> Tuple[Optional[_GoTable], int]:
    """(the first pclntab that names main.main or runtime.main, the number of plausible headers seen)."""
    gopclntab = _core(ctx, "gopclntab")
    reader_module = _core(ctx, "reader")
    errors = _core(ctx, "errors")
    offsets = _stoppable(ctx, gopclntab.find_tables, data)
    reader = reader_module.ByteReader(data)
    for offset in offsets:
        ctx.check()
        little = reader.u32(offset) in gopclntab.MAGICS
        version = gopclntab.MAGICS[reader.u32(offset, little=little)]
        pointer_size = reader.u8(offset + 7)
        try:
            header_text = gopclntab.header_text_start(data, offset)
            count = reader.uint(offset + 8, pointer_size, little=little)
            found = _stoppable(ctx, gopclntab.lookup, data, names, offset=offset,
                               base=0)  # base 0: offsets from the text base
        except errors.ParseError as exc:
            ctx.warn(f"a pclntab header at file offset {offset:#x} could not be decoded: {exc}")
            continue
        if any(name in found for name in GO_ENTRY_NAMES):
            return _GoTable(offset, version, pointer_size, count, header_text, found), len(offsets)
    return None, len(offsets)


def _go_bases(ctx: CallContext, data: bytes, table: _GoTable, regions: Sequence[Region],
              text_start: Optional[int]) -> List[Tuple[str, int]]:
    """Text bases for a Go 1.18+ table, best first -- the order the plugin uses (bn_adapter._go_bases)."""
    gopclntab = _core(ctx, "gopclntab")
    errors = _core(ctx, "errors")
    bases: List[Tuple[str, int]] = []
    if text_start is not None:
        bases.append(("caller", text_start))
    table_address = _address_of_offset(regions, table.offset)
    if table_address is not None:
        budget = MAX_GO_SCAN  # like the plugin, at most this many bytes of data segments are searched
        searched: Set[Tuple[int, int]] = set()
        for _name, vaddr, _size, file_offset, file_size, executable in regions:
            file_size = min(file_size, max(0, len(data) - file_offset), budget)
            if executable or file_size <= 0 or (file_offset, file_size) in searched:
                continue
            ctx.check()
            searched.add((file_offset, file_size))
            budget -= file_size
            segment = data[file_offset:file_offset + file_size]
            try:
                text = _stoppable(ctx, gopclntab.moduledata_text, segment, vaddr, data, table_address,
                                  table_offset=table.offset)
            except errors.ParseError:
                continue
            if text is not None:
                bases.append(("moduledata_text", text))
                break
    header = table.header_text
    if header and (not regions or _executable(regions, header)):
        bases.append(("header_text_start", header))
    text_section = next((vaddr for name, vaddr, _s, _o, _f, executable in regions if name == ".text" and executable),
                        None)
    if text_section is not None:
        bases.append(("text_section", text_section))
    unique: List[Tuple[str, int]] = []
    for label, base in bases:
        if all(base != other for _label, other in unique):
            unique.append((label, base))
    return unique


def _resolve_go(ctx: CallContext, data: bytes, regions: Sequence[Region], table: _GoTable, names: Sequence[str],
                text_start: Optional[int]) -> Tuple[Dict[str, int], Optional[Tuple[str, Optional[int]]]]:
    """(name -> address, (text-base source, base)) -- ``{}``/``None`` when no base gives addresses that fit.

    Like the plugin (``bn_adapter._go_problem``), decoded addresses must lie in executable code; without a
    readable layout (Mach-O, raw data) they are accepted with a warning.
    """

    def fits(found: Dict[str, int]) -> bool:
        return not regions or all(_executable(regions, address) for address in found.values())

    if not table.relative:
        if fits(table.offsets):
            if not regions:
                ctx.warn("the decoded Go addresses could not be checked against the file's layout")
            return dict(table.offsets), ("absolute_entries", None)
        ctx.warn("the pclntab names the Go entry functions, but their addresses lie outside the executable "
                 "parts of the file; they are not reported")
        return {}, None
    # ``table.offsets`` is ``gopclntab.lookup(..., base=0)``; the core adds a base as ``(entry + base) & mask``,
    # so each candidate base is applied here instead of walking a (possibly huge) function table once per base.
    mask = (1 << (8 * table.pointer_size)) - 1
    tried = []
    for label, base in _go_bases(ctx, data, table, regions, text_start):
        ctx.check()
        found = {name: (offset + base) & mask for name, offset in table.offsets.items() if name in names}
        if fits(found):
            if not regions:
                ctx.warn(f"the decoded Go addresses could not be checked against the file's layout (text base "
                         f"from {label.replace('_', ' ')})")
            return found, (label, base)
        tried.append(f"{label} {base:#x}")
    detail = f" (tried: {', '.join(tried)})" if tried else ""
    ctx.warn("the pclntab names the Go entry functions, but no text base gives addresses inside the executable "
             f"code{detail}; entry-finder.find_go_functions with text_start (the address of runtime.text) can "
             "decode them")
    return {}, None


def _go_names(extra: Sequence[str]) -> List[str]:
    names = list(GO_ENTRY_NAMES)
    for index, name in enumerate(extra):
        try:
            name.encode("utf-8")  # the core matches UTF-8 names; a lone surrogate has no UTF-8 form
        except UnicodeEncodeError:
            raise InputError(f"$.names[{index}] contains an unpaired surrogate code point; pass valid Unicode "
                             "text") from None
        if name not in names:
            names.append(name)
    return names


# ---------------------------------------------------------------------------
# entry-finder.parse_header
# ---------------------------------------------------------------------------

def _parse_header(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = _require_executable(ctx)
    binfmt = _core(ctx, "binfmt")
    errors = _core(ctx, "errors")
    report = _core(ctx, "report")
    layout = binfmt.LAYOUT_IMAGE if args["layout"] == "image" else binfmt.LAYOUT_FILE
    try:
        info = binfmt.parse_header(binary.data, layout=layout)
    except errors.ParseError as exc:
        kind = {"pe": "a PE image", "elf": "an ELF file", "macho": "a Mach-O file"}[binary.format]
        raise AnalysisError(f"{binary.name} is {kind} but its header cannot be parsed: {exc}") from None
    return {"file": _file_data(binary), "layout": args["layout"], "header": _header_data(info, report)}


PARSE_HEADER_DATA = {
    "type": "object",
    "required": ["file", "layout", "header"],
    "properties": {"file": FILE_SCHEMA, "layout": {"enum": ["file", "image"]}, "header": HEADER_SCHEMA},
}


# ---------------------------------------------------------------------------
# entry-finder.find_go_functions
# ---------------------------------------------------------------------------

def _find_go_functions(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = _require_bytes(ctx)
    binfmt = _core(ctx, "binfmt")
    names = _go_names(args["names"])
    text_start = parse_address(args["text_start"], "text_start") if "text_start" in args else None
    table, plausible = _find_go_table(ctx, binary.data, names)
    data: Dict[str, Any] = {"file": _file_data(binary), "go": table is not None, "headers_seen": plausible,
                            "pclntab": None, "text_base": None, "functions": []}
    if table is None:
        return data
    info = binfmt.sniff(binary.data)
    regions = _regions(ctx, binary.data, info)
    table_address = _address_of_offset(regions, table.offset)
    data["pclntab"] = {
        "file_offset": table.offset,
        "address": None if table_address is None else hex_address(table_address),
        "version": table.version,
        "pointer_size": table.pointer_size,
        "function_count": table.count,
        "header_text_start": hex_address(table.header_text) if table.header_text else None,
    }
    addresses, base = _resolve_go(ctx, binary.data, regions, table, names, text_start)
    if base is not None:
        label, value = base
        data["text_base"] = {"source": label, "address": None if value is None else hex_address(value)}
    data["functions"] = [
        {"name": name,
         "address": hex_address(addresses[name]) if name in addresses else None,
         "text_offset": table.offsets[name] if table.relative else None}
        for name in names if name in table.offsets
    ]
    missing = [name for name in names if name not in table.offsets]
    if missing:
        ctx.warn(f"not in the pclntab: {', '.join(missing)}")
    return data


FIND_GO_DATA = {
    "type": "object",
    "required": ["file", "go", "headers_seen", "pclntab", "text_base", "functions"],
    "properties": {
        "file": FILE_SCHEMA,
        "go": {"type": "boolean"},
        "headers_seen": {"type": "integer", "minimum": 0},
        "pclntab": GO_TABLE_SCHEMA,
        "text_base": {
            "type": ["object", "null"],
            "required": ["source", "address"],
            "properties": {"source": {"enum": TEXT_BASE_SOURCES}, "address": OPTIONAL_HEX},
        },
        "functions": {"type": "array", "maxItems": len(GO_ENTRY_NAMES) + MAX_GO_NAMES, "items": GO_FUNCTION_SCHEMA},
    },
}


# ---------------------------------------------------------------------------
# entry-finder.identify_runtimes
# ---------------------------------------------------------------------------

def _rust_evidence(ctx: CallContext, data: bytes) -> Tuple[bool, List[str]]:
    """(the standard library's panic locations occur, the Rust runtime symbol names that occur)."""
    runtimes = _core(ctx, "runtimes")
    panic_locations = _stoppable(ctx, runtimes.find_markers, data)
    ctx.check()
    needles = tuple(name.encode("ascii") + b"\x00" for name in runtimes.RUST_SYMBOLS)
    symbols: List[str] = []
    if _stoppable(ctx, runtimes.find_markers, data, needles):
        for name, needle in zip(runtimes.RUST_SYMBOLS, needles):
            ctx.check()  # one scan of the file per symbol name: honour the deadline between them
            if _stoppable(ctx, runtimes.find_markers, data, (needle,)):
                symbols.append(name)
    return panic_locations, symbols


def _identify_runtimes(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = _require_bytes(ctx)
    runtimes = _core(ctx, "runtimes")
    table, _plausible = _find_go_table(ctx, binary.data, GO_ENTRY_NAMES)
    panic_locations, symbols = _rust_evidence(ctx, binary.data)
    rust = panic_locations or bool(symbols)
    found = (["go"] if table is not None else []) + ([runtimes.RUST] if rust else [])
    return {
        "file": _file_data(binary),
        "runtimes": found,
        "go": {"detected": table is not None,
               "pclntab_file_offset": None if table is None else table.offset,
               "pclntab_version": None if table is None else table.version},
        "rust": {"detected": rust, "panic_locations": panic_locations, "symbol_names": symbols},
    }


IDENTIFY_DATA = {
    "type": "object",
    "required": ["file", "runtimes", "go", "rust"],
    "properties": {
        "file": FILE_SCHEMA,
        "runtimes": {"type": "array", "maxItems": 2, "items": {"enum": ["go", "rust"]}},
        "go": {
            "type": "object",
            "required": ["detected", "pclntab_file_offset", "pclntab_version"],
            "properties": {"detected": {"type": "boolean"},
                           "pclntab_file_offset": {"type": ["integer", "null"], "minimum": 0},
                           "pclntab_version": {"enum": ["1.2", "1.16", "1.18", "1.20", None]}},
        },
        "rust": {
            "type": "object",
            "required": ["detected", "panic_locations", "symbol_names"],
            "properties": {"detected": {"type": "boolean"}, "panic_locations": {"type": "boolean"},
                           "symbol_names": {"type": "array", "maxItems": 16, "items": {"type": "string"}}},
        },
    },
}


# ---------------------------------------------------------------------------
# entry-finder.find_entry_points (bn_analysis)
# ---------------------------------------------------------------------------

NAME_SCHEMA = {"type": "string", "maxLength": MAX_NAME, "description": "Symbol name as Binary Ninja shows it."}

_REF_PROPERTIES: Dict[str, Any] = {
    "address": address_schema("The address or constant value (omit when unknown)."),
    "name": dict(NAME_SCHEMA, description="Symbol or function name at that address (omit when unknown)."),
    "imported": {"type": "boolean", "description": (
        "An import or external symbol (no body in this binary). Default: true when the address or the name is "
        "in analysis.imports.")},
    "stub": {"type": "boolean", "description": (
        "The address is a jump stub of this binary that forwards to the import (PLT entry, jmp [__imp_x]). "
        "Default: true for an imported reference that has an address not listed in analysis.imports.")},
    "code": {"type": "boolean", "description": (
        "The address is code (a function start or executable memory). Default: true when it is the address of "
        "a function in analysis.functions or analysis.known_functions.")},
    "param": {"type": "integer", "minimum": 0, "maximum": 255, "description": (
        "Index of the calling function's own parameter when the value is that parameter passed through "
        "unchanged.")},
    "stack": {"type": "boolean", "description": (
        "The value is a stack address or is computed from the stack pointer or a pointer parameter (argc/argv "
        "in process start-up code).")},
    "result_of": address_schema("Address of the call instruction whose return value this is."),
    "via": address_schema("The jump thunk (incremental-linking stub) through which the target was reached."),
    "aliases": {"type": "array", "maxItems": MAX_ALIASES, "description": "Further spellings of the name (the raw "
                "mangled name).", "items": {"type": "string", "maxLength": MAX_NAME}},
}
REF_SCHEMA = object_schema(_REF_PROPERTIES, description="A call target or argument; {} when nothing is known.")
ARG_SCHEMA = object_schema(
    dict(_REF_PROPERTIES, fields={
        "type": "array", "maxItems": MAX_FIELDS, "items": REF_SCHEMA,
        "description": ("The words of the data structure a pointer argument points to, as references (glibc's "
                        "PowerPC start-up block, a Rust dyn Fn vtable, C++Builder's module table); from "
                        "bn_bytes_at / hexdump_address at the pointer."),
    }),
    description="One argument of a call (see the target fields).",
)
CALL_SCHEMA = object_schema(
    {
        "site": address_schema("Address of the call instruction."),
        "target": dict(REF_SCHEMA, description="The called function: its address and name, imported for a call "
                       "of an import (through the IAT/GOT or a PLT stub)."),
        "args": {"type": "array", "maxItems": MAX_ARGS, "items": ARG_SCHEMA, "description": (
            "The call's parameters in order, as the MLIL call shows them: a constant -> {address: value} (with "
            "code: true when it points to a function); the caller's own parameter passed on unchanged -> {param: "
            "index}; a stack address or a value derived from the stack pointer -> {stack: true}; the return value "
            "of an earlier call -> {result_of: that call's site}; anything else -> {}.")},
        "tail": {"type": "boolean", "description": "A tail call (MLIL_TAILCALL, a jmp to a function)."},
        "noreturn": {"type": "boolean", "description": "The call does not return (the callee cannot return, or a "
                     "halt/trap follows it)."},
        "returned": {"type": "boolean", "description": "The call's return value is the function's own return "
                     "value (return f(...))."},
    },
    ["target"],
    description="One call instruction.",
)
FUNCTION_SCHEMA = object_schema(
    {
        "address": address_schema("Start address of the function."),
        "name": dict(NAME_SCHEMA, description="The function's name (sub_... for unnamed functions)."),
        "calls": {"type": "array", "maxItems": MAX_CALLS, "items": CALL_SCHEMA, "description": (
            "Every call the function makes, in address order, from its MLIL (get_il with the MLIL view).")},
    },
    ["address", "calls"],
)
NAMED_ADDRESS = object_schema(
    {"address": address_schema("Address."), "name": dict(NAME_SCHEMA, description="Name.")},
    ["address"],
)
BINARY_SCHEMA = object_schema(
    {
        "format": {"enum": ["pe", "elf", "macho", "unknown"], "description": "Executable format."},
        "bits": {"enum": [0, 32, 64], "description": "Word size (0 when unknown)."},
        "machine": {"enum": list(MACHINES), "description": "Architecture, as entry-finder.parse_header reports it "
                    "(x86, x86_64, arm, thumb2, aarch64, mips, ppc, ...)."},
        "endian": {"enum": ["little", "big"], "description": "Byte order."},
        "image_type": {"enum": ["exe", "dll", "driver", "shared", "unknown"], "description": "Image type."},
        "subsystem": {"type": "string", "maxLength": 32, "description": "PE subsystem as parse_header names it "
                      "(console, gui, native, efi-application, ...)."},
        "image_base": address_schema("Image base in the Binary Ninja view (used to rebase a header read from "
                                     "path)."),
        "entry": address_schema("Entry point in the Binary Ninja view (used to rebase when image_base is absent)."),
        "lc_main": address_schema("Mach-O LC_MAIN target (the address of main)."),
        "interpreter": {"type": "string", "maxLength": 4096, "description": "ELF PT_INTERP path."},
        "libraries": {"type": "array", "maxItems": MAX_LIBRARIES, "description": "Imported library names.",
                      "items": {"type": "string", "maxLength": 512}},
        "dotnet": {"type": "boolean", "description": "A .NET image (CLR header present)."},
    },
    [],
)
ANALYSIS_SCHEMA = object_schema(
    {
        "entry": dict(NAMED_ADDRESS, description=(
            "The function the search starts at: the image entry function (get_entry_points, then function_at), "
            "or any start-up function to search from.")),
        "functions": {"type": "array", "maxItems": MAX_FUNCTIONS, "items": FUNCTION_SCHEMA, "description": (
            "Call lists of the start-up functions: the entry function and the functions it calls, a few levels "
            "deep (each from get_il, MLIL). Calls of functions that are not listed are not followed; the result "
            "lists them under functions.missing, so a second call can add them.")},
        "imports": {"type": "array", "maxItems": MAX_IMPORTS, "items": object_schema(
            {"address": address_schema("Address of the import slot or symbol."),
             "name": dict(NAME_SCHEMA, description="Imported function name.")}, ["name"]),
            "description": "Imported functions from list_imports; marks matching references as imported."},
        "known_functions": {"type": "array", "maxItems": MAX_KNOWN_FUNCTIONS, "items": NAMED_ADDRESS,
                            "description": "Function starts and names from bn_functions; references to them are "
                            "code and get their names."},
        "binary": dict(BINARY_SCHEMA, description=(
            "Header facts (bn_binary_info, or entry-finder.parse_header); they select the recognizers. Ignored "
            "when path is given and its header can be read, except image_base/entry for rebasing.")),
        "symbols": {"type": "array", "maxItems": MAX_SYMBOLS, "items": object_schema(
            {"name": dict(NAME_SCHEMA, description="main.main or runtime.main."),
             "address": address_schema("Its address.")}, ["name", "address"]),
            "description": "Functions named by runtime metadata rather than symbols: Go's main.main and "
            "runtime.main (entry-finder.find_go_functions, search_functions_by_name)."},
        "runtimes": {"type": "array", "maxItems": MAX_RUNTIMES, "items": {
            "type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}$", "description": "Runtime name."},
            "description": "Language runtimes the binary shows evidence of (rust; from entry-finder."
            "identify_runtimes or bn_strings). Recognizers of a runtime report nothing without it."},
    },
    ["entry", "functions"],
    description="Start-up code of the binary as Binary Ninja analysed it.",
)

ENTRY_SCHEMA = {
    "type": "object",
    "required": ["address", "kind", "kind_label", "name", "prototype", "confidence", "meets_threshold", "runtime",
                 "recognizer", "evidence", "alternatives", "name_before", "parent"],
    "properties": {
        "address": HEX,
        "kind": {"enum": ["main", "wmain", "winmain", "wwinmain", "dllmain", "driverentry", "go_main", "rust_main",
                          "d_main", "nim_main", "efi_main", "delphi_main"]},
        "kind_label": {"type": "string"},
        "name": {"type": "string"},
        "prototype": OPTIONAL_TEXT,
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "meets_threshold": {"type": "boolean"},
        "runtime": OPTIONAL_TEXT,
        "recognizer": OPTIONAL_TEXT,
        "evidence": {"type": "array", "maxItems": MAX_EVIDENCE, "items": {"type": "string"}},
        "alternatives": {"type": "array", "maxItems": MAX_ALTERNATIVES, "items": HEX},
        "name_before": OPTIONAL_TEXT,
        "parent": OPTIONAL_HEX,
    },
}

FIND_ENTRY_DATA = {
    "type": "object",
    "required": ["best", "entries", "threshold", "summary", "header", "header_source", "go_symbols", "functions",
                 "notes"],
    "properties": {
        "best": {"anyOf": [ENTRY_SCHEMA, {"type": "null"}]},
        "entries": {"type": "array", "maxItems": MAX_ENTRIES, "items": ENTRY_SCHEMA},
        "threshold": {"type": "number", "minimum": 0, "maximum": 1},
        "summary": {"type": "string"},
        "header": {"anyOf": [HEADER_SCHEMA, {"type": "null"}]},
        "header_source": {"enum": ["file", "analysis", None]},
        "go_symbols": {"type": "array", "maxItems": MAX_SYMBOLS, "items": {
            "type": "object", "required": ["name", "address"],
            "properties": {"name": {"type": "string"}, "address": HEX}}},
        "functions": {
            "type": "object",
            "required": ["supplied", "read", "missing"],
            "properties": {
                "supplied": {"type": "integer", "minimum": 0},
                "read": {"type": "integer", "minimum": 0},
                "missing": {"type": "array", "maxItems": MAX_MISSING, "items": {
                    "type": "object", "required": ["address", "name"],
                    "properties": {"address": OPTIONAL_HEX, "name": OPTIONAL_TEXT}}},
            },
        },
        "notes": NOTES,
    },
}


class _CallBuilder:
    """Turns the caller's JSON call lists into core ``Ref``/``Call`` objects (with the plugin's defaults)."""

    def __init__(self, models: Any, errors: Any, analysis: Dict[str, Any]) -> None:
        self.models = models
        self.errors = errors
        self.import_addresses: Set[int] = set()
        self.import_names: Set[str] = set()
        for index, item in enumerate(analysis.get("imports", [])):
            self.import_names.add(item["name"])
            if "address" in item:
                self.import_addresses.add(parse_address(item["address"], f"$.analysis.imports[{index}].address"))
        self.names: Dict[int, str] = {}
        self.functions: Set[int] = set()
        for index, item in enumerate(analysis.get("known_functions", [])):
            address = parse_address(item["address"], f"$.analysis.known_functions[{index}].address")
            self.functions.add(address)
            if item.get("name"):
                self.names.setdefault(address, item["name"])

    def ref(self, item: Dict[str, Any], where: str) -> Any:
        """A core ``Ref``; unset flags get the values the plugin derives from symbols (``CallExtractor.ref_at``)."""
        address = parse_address(item["address"], f"{where}.address") if "address" in item else None
        name = item.get("name") or (self.names.get(address, "") if address is not None else "")
        slot = address is not None and address in self.import_addresses
        function = address is not None and address in self.functions
        imported = item.get("imported")
        if imported is None:
            imported = slot or (bool(name) and name in self.import_names)
        stub = item.get("stub")
        if stub is None:
            stub = imported and not slot and function  # an import thunk: a function named after the import
        code = item.get("code")
        if code is None:
            code = not imported and function
        words = tuple(self.ref(word, f"{where}.fields[{index}]") for index, word in enumerate(item.get("fields", [])))
        try:
            return self.models.Ref(
                name=name, addr=address, param=item.get("param"), imported=imported, code=code,
                aliases=tuple(item.get("aliases", ())), stub=stub,
                via=parse_address(item["via"], f"{where}.via") if "via" in item else None,
                stack=item.get("stack", False),
                result_of=parse_address(item["result_of"], f"{where}.result_of") if "result_of" in item else None,
                fields=words)
        except self.errors.ModelError as exc:
            raise InputError(f"{where} is not a valid reference: {exc}") from None

    def call(self, item: Dict[str, Any], where: str) -> Any:
        target = self.ref(item["target"], f"{where}.target")
        args = tuple(self.ref(arg, f"{where}.args[{index}]") for index, arg in enumerate(item.get("args", [])))
        site = parse_address(item["site"], f"{where}.site") if "site" in item else None
        try:
            return self.models.Call(target=target, args=args, site=site, tail=item.get("tail", False),
                                    noreturn=item.get("noreturn", False), returned=item.get("returned", False))
        except self.errors.ModelError as exc:
            raise InputError(f"{where} is not a valid call: {exc}") from None


class _Resolver:
    """The core's resolver over the supplied call lists; it records what the walk needed but did not get.

    Like the plugin's resolver (``CallExtractor.resolve``) it finds a function by address, else by name.
    A function the walk reached that has no call list is reported as missing; a lookup by a name that no
    known function has is only a recognizer probing for a start-up function (``runtime.main``, ``main``)
    that need not exist, and is not reported.
    """

    def __init__(self, ctx: CallContext, normalize: Callable[[str], str], by_address: Dict[int, Tuple[Any, ...]],
                 by_name: Dict[str, int], known_names: Dict[str, int]) -> None:
        self.ctx = ctx
        self.normalize = normalize
        self.by_address = by_address
        self.by_name = by_name  # name (and its canonical spelling) -> address of a supplied function
        self.known_names = known_names  # name -> address of a function known from analysis.known_functions
        self.read: Set[int] = set()
        self.missing: List[Dict[str, Any]] = []
        self._seen: Set[Tuple[Optional[int], str]] = set()

    def __call__(self, ref: Any) -> Optional[Tuple[Any, ...]]:
        if self.ctx.should_stop():
            return None  # as the plugin's resolver does when the search is cancelled
        address = ref.addr if ref.addr in self.by_address else None
        if address is None:
            spellings = list(ref.names) + [self.normalize(ref.name)]
            address = next((self.by_name[name] for name in spellings if name in self.by_name), None)
            if address is None and ref.addr is None:
                known = next((self.known_names[name] for name in ref.names if name in self.known_names), None)
                if known is None:
                    return None  # a probe for a function that may not exist
                self._miss(known, ref.name)
                return None
        if address is None:
            self._miss(ref.addr, ref.name)
            return None
        self.read.add(address)
        return self.by_address[address]

    def _miss(self, address: Optional[int], name: str) -> None:
        key = (address, name)
        if key not in self._seen:
            self._seen.add(key)
            if len(self.missing) < MAX_MISSING:
                self.missing.append({"address": None if address is None else hex_address(address),
                                     "name": name or None})

    @property
    def missing_total(self) -> int:
        return len(self._seen)


def _entry_data(entry: Any, threshold: float, report: Any) -> Dict[str, Any]:
    return {
        "address": hex_address(entry.addr),
        "kind": entry.kind.lower(),
        "kind_label": report.kind_label(entry.kind),
        "name": entry.name,
        "prototype": _optional(entry.prototype),
        "confidence": entry.confidence,
        "meets_threshold": entry.confidence >= threshold,
        "runtime": _optional(entry.crt),
        "recognizer": _optional(entry.pattern),
        "evidence": list(entry.evidence),
        "alternatives": [hex_address(item) for item in entry.alternatives],
        "name_before": _optional(entry.current_name),
        "parent": None if entry.parent is None else hex_address(entry.parent),
    }


def _info_from_analysis(models: Any, errors: Any, binary: Dict[str, Any]) -> Any:
    try:
        return models.BinaryInfo(
            format=binary.get("format", "unknown"), bits=binary.get("bits", 0), machine=binary.get("machine", ""),
            endian=binary.get("endian", ""), image_type=binary.get("image_type", "unknown"),
            subsystem=binary.get("subsystem", ""),
            image_base=parse_address(binary.get("image_base", 0), "$.analysis.binary.image_base"),
            entry=parse_address(binary["entry"], "$.analysis.binary.entry") if "entry" in binary else None,
            main=parse_address(binary["lc_main"], "$.analysis.binary.lc_main") if "lc_main" in binary else None,
            interpreter=binary.get("interpreter", ""),
            libraries=tuple(name.strip().lower() for name in binary.get("libraries", ())),
            clr=binary.get("dotnet", False))
    except errors.ModelError as exc:
        raise InputError(f"$.analysis.binary is not valid header information: {exc}") from None


def _header_from_file(ctx: CallContext, raw: Any, analysis: Dict[str, Any], notes: List[str]) -> Tuple[Optional[Any], int]:
    """(the ``path`` file's header rebased to the caller's view, the rebase delta) -- (None, 0) when unreadable.

    The plugin rebases the header to the view's entry point (``bn_adapter.binary_info``); here the view's image
    base (or entry point) comes from ``analysis.binary``.
    """
    binary = ctx.binary
    if raw.format == "unknown":
        ctx.warn(f"the header of {binary.name} could not be read ({'; '.join(raw.notes) or binary.format}); "
                 "it is not used")
        return None, 0
    view = analysis.get("binary", {})
    delta = 0
    if "image_base" in view:
        delta = parse_address(view["image_base"], "$.analysis.binary.image_base") - raw.image_base
    elif "entry" in view and raw.entry is not None:
        delta = parse_address(view["entry"], "$.analysis.binary.entry") - raw.entry
    if delta:
        notes.append(f"the header of {binary.name} was rebased by {delta:+#x} to the view's addresses")
    return raw.shifted(delta), delta


def _go_symbols_from_file(ctx: CallContext, raw: Any, delta: int, notes: List[str]) -> Dict[str, int]:
    """main.main and runtime.main from the ``path`` file's pclntab, rebased like the header (bn_adapter.go_symbols)."""
    data = ctx.binary.data
    table, _plausible = _find_go_table(ctx, data, GO_ENTRY_NAMES)
    if table is None:
        return {}
    found, _base = _resolve_go(ctx, data, _regions(ctx, data, raw), table, GO_ENTRY_NAMES, None)
    if "main.main" not in found:
        return {}
    notes.append("Go: main.main and runtime.main were located through the pclntab")
    return {name: (address + delta) & MAX_ADDRESS for name, address in found.items()}


def _find_entry_points(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    models = _core(ctx, "models")
    errors = _core(ctx, "errors")
    matcher = _core(ctx, "matcher")
    names = _core(ctx, "names")
    report = _core(ctx, "report")
    analysis = args["analysis"]
    threshold = args["min_confidence"]
    notes: List[str] = []
    builder = _CallBuilder(models, errors, analysis)

    functions: Dict[int, Tuple[Dict[str, Any], str]] = {}
    by_name: Dict[str, int] = {}
    for index, function in enumerate(analysis["functions"]):
        where = f"$.analysis.functions[{index}]"
        address = parse_address(function["address"], f"{where}.address")
        if address in functions:
            raise InputError(f"{where} repeats the function {hex_address(address)}; list each function once")
        functions[address] = (function, where)
        builder.functions.add(address)
        name = function.get("name")
        if name:
            builder.names[address] = name
            by_name.setdefault(name, address)
            by_name.setdefault(names.normalize(name), address)
    by_address: Dict[int, Tuple[Any, ...]] = {}
    for address, (function, where) in functions.items():  # every function is known before any call is built
        ctx.check()
        by_address[address] = tuple(builder.call(call, f"{where}.calls[{position}]")
                                    for position, call in enumerate(function["calls"]))
    entry = analysis["entry"]
    root = builder.ref(dict(entry, imported=False, code=True), "$.analysis.entry")
    entry_calls = by_address.get(root.addr)
    if entry_calls is None:
        ctx.warn(f"analysis.functions has no call list for the entry function {hex_address(root.addr)}; only "
                 "runtime metadata (symbols) and named start-up functions can be recognized")

    info: Optional[Any] = None
    header_source: Optional[str] = None
    symbols: Dict[str, int] = {}
    runtimes_source: Any = None
    if "path" in args:
        raw = _core(ctx, "binfmt").sniff(ctx.binary.data)
        info, delta = _header_from_file(ctx, raw, analysis, notes)
        header_source = "file" if info is not None else None
        symbols = _go_symbols_from_file(ctx, raw, delta, notes)
        data = ctx.binary.data

        def evidence() -> Tuple[str, ...]:  # asked lazily by the core, only when a gated recognizer matched
            panic_locations, symbol_names = _rust_evidence(ctx, data)
            return ("rust",) if panic_locations or symbol_names else ()

        runtimes_source = evidence
    if info is None and "binary" in analysis:
        info = _info_from_analysis(models, errors, analysis["binary"])
        header_source = "analysis"
    if info is None:
        ctx.warn("no header facts (path or analysis.binary): recognizers of every format are tried, so results "
                 "of another platform's runtime are possible")
    for index, item in enumerate(analysis.get("symbols", [])):
        symbols[item["name"]] = parse_address(item["address"], f"$.analysis.symbols[{index}].address")
    if len(symbols) > MAX_SYMBOLS:
        raise InputError(f"analysis.symbols and the file's Go pclntab name {len(symbols)} functions together; the "
                         f"matcher accepts at most {MAX_SYMBOLS} (leave main.main / runtime.main out of "
                         "analysis.symbols when path is given)")
    if "runtimes" in analysis:
        runtimes_source = tuple(analysis["runtimes"])

    known_names = {name: address for address, name in builder.names.items()}
    resolver = _Resolver(ctx, names.normalize, by_address, by_name, known_names)
    try:
        result = matcher.analyze(entry_calls, None, resolve=resolver, info=info, entry=root,
                                 symbols=symbols or None, runtimes=runtimes_source)
    except errors.ParseError as exc:
        raise InputError(f"the supplied analysis was rejected by the matcher: {exc}") from None
    ctx.check()  # a walk the deadline cut short (the resolver stopped answering) is a timeout, not an answer

    if resolver.missing_total:
        listing = ", ".join(item["address"] or item["name"] for item in resolver.missing[:8])
        more = ", ..." if resolver.missing_total > 8 else ""
        ctx.warn(f"the walk asked for {resolver.missing_total} function(s) whose calls were not supplied ({listing}"
                 f"{more}); adding their call lists to analysis.functions can find, confirm or refine entry points")
    if resolver.missing_total > MAX_MISSING:
        ctx.mark_truncated(f"functions.missing lists the first {MAX_MISSING} of {resolver.missing_total} functions")
    if not result.entries:
        ctx.warn("no program entry point was recognized in the supplied data; start-up functions or calls missing "
                 "from it can hide one")
    all_notes = notes + list(result.notes)
    if len(all_notes) > MAX_NOTES:
        ctx.mark_truncated(f"notes lists the first {MAX_NOTES} of {len(all_notes)} notes")
    best = result.best
    read = set(resolver.read) | ({root.addr} if entry_calls is not None else set())
    return ToolResult({
        "best": None if best is None else _entry_data(best, threshold, report),
        "entries": [_entry_data(item, threshold, report) for item in result.entries],
        "threshold": threshold,
        "summary": report.summary_line(best) if best is not None else report.NOTHING_FOUND,
        "header": None if info is None else _header_data(info, report),
        "header_source": header_source,
        "go_symbols": [{"name": name, "address": hex_address(address)} for name, address in sorted(symbols.items())],
        "functions": {"supplied": len(by_address), "read": len(read), "missing": resolver.missing},
        "notes": all_notes[:MAX_NOTES],
    })


# ---------------------------------------------------------------------------
# the tools
# ---------------------------------------------------------------------------

TOOLS = [
    define_tool(
        name="entry-finder.parse_header",
        title="Parse an executable header",
        description=(
            "Parse the header of a PE, ELF or Mach-O file the way Main Finder selects its start-up recognizers: "
            "format, word size, machine, byte order, image type (exe, dll, driver, shared), PE subsystem, image "
            "base, header entry point, Mach-O LC_MAIN, ELF interpreter, imported and delay-loaded libraries and "
            "the .NET (CLR) header. Returns the decoded fields, a one-line description and non-fatal notes."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "layout": {"enum": ["file", "image"], "default": "file", "description": (
                    "file (default): the file as stored on disk; image: a memory dump mapped at the image base "
                    "(PE RVAs are offsets).")},
            },
            ["path"],
        ),
        impl=_parse_header,
        data_schema=PARSE_HEADER_DATA,
    ),
    define_tool(
        name="entry-finder.find_go_functions",
        title="Find Go entry functions in the pclntab",
        description=(
            "Find Go's main.main and runtime.main (and optional further functions) by name in the Go runtime's "
            "function table (pclntab), which even stripped Go binaries keep. Go 1.18+ entries are decoded with "
            "the runtime's own text base (moduledata.text), else the table's textStart, else the .text section, "
            "and accepted only when they fall in executable code. Returns whether the file is a Go binary, the "
            "table, the text base used and the functions found."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "names": {"type": "array", "maxItems": MAX_GO_NAMES, "default": [], "description": (
                    "Further fully qualified Go function names to look up (main.main and runtime.main are always "
                    "looked up)."), "items": {"type": "string", "minLength": 1, "maxLength": 256}},
                "text_start": address_schema(
                    "Address of runtime.text, tried first for Go 1.18+ tables (for example the start of .text "
                    "from list_sections when the file's own data cannot place the table)."),
            },
            ["path"],
        ),
        impl=_find_go_functions,
        data_schema=FIND_GO_DATA,
    ),
    define_tool(
        name="entry-finder.identify_runtimes",
        title="Identify the language runtimes of a binary",
        description=(
            "Identify the language runtimes a file shows evidence of, as Main Finder uses it to gate its "
            "recognizers: Go (a pclntab that names main.main or runtime.main) and Rust (the standard library's "
            "panic locations such as /rustc/<commit>/library/core/src/, or runtime symbol names such as "
            "rust_begin_unwind). Returns the runtimes found and the evidence for each."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema({"path": dict(PATH_SCHEMA)}, ["path"]),
        impl=_identify_runtimes,
        data_schema=IDENTIFY_DATA,
    ),
    define_tool(
        name="entry-finder.find_entry_points",
        title="Find the program's main entry point",
        description=(
            "Follow the C-runtime start-up code from the entry function to the program's own entry point -- "
            "main, wmain, WinMain, wWinMain, DllMain, DriverEntry, Go main.main, a Rust, D or Nim main, a Delphi "
            "program block or a UEFI entry -- by matching the supplied call lists against Main Finder's "
            "recognizers for glibc, musl, bionic, the BSDs, Mach-O crt1, Visual C++, MinGW-w64, Cygwin, the WDK, "
            "KMDF, EDK2 and more, also in stripped binaries. Pass path as well to read the header, the Go "
            "pclntab and the Rust evidence from the file as the plugin does. Returns every entry point found "
            "(one per role, best first) with confidence, prototype and evidence, the program's own entry point, "
            "and the functions the walk needed but did not get."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["get_entry_points", "get_il", "bn_functions", "list_imports", "bn_binary_info", "bn_callees"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "path": dict(PATH_SCHEMA, description=(
                    "Optional: the analysed file, read for its header, Go pclntab and Rust evidence (as the plugin "
                    "does). Absolute path on the machine that runs the server, inside BN_ORCH_ALLOWED_ROOTS.")),
                "min_confidence": {"type": "number", "minimum": 0, "maximum": 1, "default": DEFAULT_THRESHOLD,
                                   "description": "Confidence an entry needs for meets_threshold (default 0.5, the "
                                   "plugin's annotation threshold); entries below it are still returned."},
            },
            ["analysis"],
        ),
        impl=_find_entry_points,
        data_schema=FIND_ENTRY_DATA,
    ),
]
