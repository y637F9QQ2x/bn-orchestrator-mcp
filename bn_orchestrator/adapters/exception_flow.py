"""Adapter for the exception-flow plugin (Exception Flow).

Exception Flow reads the exception-handling metadata compilers leave in an
executable.  Its core parses everything from bytes, so three tools are
``raw_bytes``: the file is mapped the way Binary Ninja's views map it (a PE by
RVA from its section table, an ELF through its PT_LOAD segments) and handed to
the same core entry points the plugin's ``bn_adapter`` calls:

* ``exception-flow.scan`` -- the plugin's "Recover Exception Handlers" without
  a Binary Ninja view: PE x64/ARM64 unwind data with C scope tables, MSVC
  FuncInfo/FuncInfo4 and MinGW GCC LSDAs; x86 SEH/C++ tables; DWARF
  ``.eh_frame`` LSDAs and ARM EHABI tables of ELF files.
* ``exception-flow.list_runtime_functions`` -- the ``.pdata`` entries with
  their decoded unwind information and classified handler routines.
* ``exception-flow.parse_unwind_info`` -- the plugin's "Parse Here > x64
  UNWIND_INFO" / "Show Exception Metadata for This Function" for one address.

What the core cannot get from bytes is said, not guessed: handler routines
are named from the PE import and export tables only (no PDB, no Binary Ninja
symbols), DWARF catch clauses are reported at their landing pads (locating the
catch block behind a pad needs the function's IL), and x86 scope tables carry
no address ranges.  For the last point the ``bn_analysis`` tool
``exception-flow.find_state_ranges`` takes the function's basic blocks from
the caller and follows the EH state stores across them (``core.flow``), which
is how the plugin computes exact x86 ranges.  The local ``_except_handler4``
stubs of dynamic-CRT x86 images are found as the plugin finds them: the
callers of ``_except_handler4_common`` (``infer.stub_start``).  Mach-O
``__unwind_info`` is not read (the loader has no Mach-O section mapping here).
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from ..errors import AnalysisError, InputError, LimitExceededError, UnsupportedBinaryError
from .base import (
    BN_ANALYSIS,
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

PLUGIN_ID = "exception-flow"
PACKAGE = "exception_flow"

_CORE_MODULES = (
    "arm64_unwind", "arm_ehabi", "cxx_eh", "demangle", "describe", "eh_frame", "elf", "errors", "flow", "infer",
    "models", "pe", "reader", "recover", "seh_x86", "unwind_x64",
)  # fmt: skip

MAX_IMAGE_BYTES = 256 * 1024 * 1024  # bn_adapter.DEFAULT_MAX_IMAGE (the plugin's Maximum Image Size default)
MAX_ENTRIES = 500_000  # bn_adapter.Options.max_entries
MAX_PROBLEMS = 200  # bn_adapter.MAX_ERRORS
MAX_NOTES = 40  # bn_adapter.MAX_NOTES
MAX_UNRECOGNISED_LISTED = 16  # bn_adapter.MAX_UNRECOGNISED_LISTED
LSDA_WINDOW = 0x10000  # bn_adapter.LSDA_WINDOW
MAX_SECTIONS = 2048
MAX_IMPORT_DESCRIPTORS = 4096
MAX_THUNKS = 0x10000
MAX_EXPORT_NAMES = 0x10000
MAX_NAMES = 200_000
MAX_NAME_CHARS = 1024
MAX_HANDLER_ROUTINES = 512
MAX_X86_TABLES = 1024
MAX_THUNK_MATCHES = 4096
#: Bytes one regex or ``bytes.find`` call covers in the adapter's own scans of code ranges (up to 256 MiB): a
#: single call over a whole range holds the GIL throughout and cannot be cancelled.
SCAN_WINDOW = 1 << 20
MAX_LINES = 4000
MAX_DETAIL_REGIONS = 4096
MAX_CHAIN = 32  # unwind_x64.MAX_CHAIN_DEPTH
MAX_HANDLERS_PER_REGION = 4096  # models.MAX_HANDLERS_PER_REGION
MAX_BLOCKS = 4096
MAX_BLOCK_BYTES = 0x10000
MAX_BLOCK_INSTRUCTIONS = 4096
MAX_SUCCESSORS = 256
MAX_REGISTER_VALUES = 4096
MAX_STORES = 8192
MAX_UNRESOLVED = 256

_RVA_SPACE = 1 << 32
_ADDRESS_SPACE = 1 << 64
_IMAGE_SCN_CNT_CODE = 0x20
_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_PT_LOAD = 1
_MACHINES_PE = {0x8664: "x86_64", 0xAA64: "aarch64", 0x14C: "x86"}
_MACHINES_ELF = {3: "x86", 62: "x86_64", 40: "arm", 183: "aarch64"}
_REGISTERS = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
_X64_CALLS = re.compile(rb"(?=(\xe8|\xe9)(.{4})|\xff(\x15|\x25)(.{4})|\x48\xff\x25(.{4}))", re.DOTALL)
_PUSH_CALL = re.compile(rb"(?=\x68.{4}\xe8(.{4}))", re.DOTALL)
_PUSH_CALL_REACH = 10  # bytes one _PUSH_CALL match reads (push imm32; call rel32)
_CALL_REL32 = re.compile(rb"(?=\xe8(.{4}))", re.DOTALL)
_CALL_REL32_REACH = 5  # bytes one _CALL_REL32 match reads (call rel32)
_HOW = {"name": "name", "callee": "callee", "structure": "structure"}
_COFF_LONG_NAME = re.compile(r"/[0-9]+")  # a section name kept in the COFF string table: '/<decimal offset>'


# ---------------------------------------------------------------------------
# core access and results
# ---------------------------------------------------------------------------


class _Core:
    """The plugin core modules, imported lazily through the contract (never at module import time)."""

    def __init__(self, ctx: CallContext) -> None:
        for name in _CORE_MODULES:
            setattr(self, name, ctx.import_core(PLUGIN_ID, PACKAGE, name))
        self.ParseError = self.errors.ParseError


class _Recovery:
    """What the collectors found (mirrors ``bn_adapter.Recovery``)."""

    def __init__(self) -> None:
        self.regions: List[Any] = []
        self.errors: List[str] = []
        self.stats: Dict[str, int] = {}
        self.notes: List[str] = []
        self.unrecognised: List[int] = []
        self.explained = False
        self.routines: List[Dict[str, Any]] = []
        self.x86_tables: List[Dict[str, Any]] = []
        self.landing_pad_catches = 0

    def bump(self, key: str, count: int = 1) -> None:
        self.stats[key] = self.stats.get(key, 0) + count

    def error(self, text: str) -> None:
        self.bump("problems")
        if len(self.errors) < MAX_PROBLEMS:
            self.errors.append(text)

    def note(self, text: str, *, explains: bool = False) -> None:
        self.explained = self.explained or explains
        if text not in self.notes and len(self.notes) < MAX_NOTES:
            self.notes.append(text)


def _where(exc: Any, base: Optional[int]) -> str:
    """A ParseError's text with its offset turned into an address (``bn_adapter._where``)."""
    if exc.offset is None or base is None:
        return exc.message if exc.offset is None else str(exc)
    return f"{exc.message} (at {base + exc.offset:#x})"


# ---------------------------------------------------------------------------
# mapped images
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Section:
    name: str
    va: int
    extent: int
    characteristics: int

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & (_IMAGE_SCN_MEM_EXECUTE | _IMAGE_SCN_CNT_CODE))


def _section_name(core: _Core, data: bytes, raw_name: bytes, strings: Optional[int]) -> str:
    """A section name; ``/<offset>`` names (MinGW's ``.eh_frame``, ``.debug_*``) are read from the COFF string table."""
    label = raw_name.rstrip(b"\x00").decode("latin-1")
    # ASCII digits only: Latin-1 superscripts such as '\xb2' pass str.isdigit() but int() refuses them.
    if strings is not None and _COFF_LONG_NAME.fullmatch(label):
        try:
            text = core.reader.ByteReader(data, strings + int(label[1:])).cstring(MAX_NAME_CHARS)
        except core.ParseError:
            return label
        return text.decode("latin-1") or label
    return label


class _PeImage:
    """A PE file mapped by RVA (headers at RVA 0, gaps zero-filled), as Binary Ninja's PE view maps it."""

    kind = "pe"
    big_endian = False

    def __init__(self, core: _Core, data: bytes, name: str, ctx: CallContext) -> None:
        self.core = core
        reader_type = core.reader.ByteReader
        try:
            self.headers = core.pe.parse_pe_headers(data)
        except core.ParseError as exc:
            raise AnalysisError(f"{name} has a PE signature but its headers cannot be parsed: {exc}") from None
        headers = self.headers
        if headers.image_base + _RVA_SPACE > _ADDRESS_SPACE:
            # Every address this tool reports is ImageBase + a 32-bit RVA (.pdata ranges, handler and table RVAs), so
            # the whole RVA space has to fit below 2**64; no loader places an image where it would wrap around.
            raise AnalysisError(
                f"{name} declares the image base {headers.image_base:#x}, which leaves no room for its 32-bit RVAs "
                "below 2**64 (the optional header is corrupt)"
            )
        try:
            reader = reader_type(data, headers.nt_offset + 6)
            count = reader.u16()
            reader.skip(4)  # TimeDateStamp
            symbols, symbol_count = reader.u32(), reader.u32()
            optional_size = reader.u16()
            reader.skip(2)
            optional_start = reader.tell()
            size_of_headers = 0
            if optional_size >= 64:
                reader.seek(optional_start + 60)
                size_of_headers = reader.u32()
            if count > MAX_SECTIONS:
                raise AnalysisError(f"{name} declares {count} sections, more than the {MAX_SECTIONS} this tool maps")
            table = reader_type(data, optional_start + optional_size)
            raw_sections = []
            for _ in range(count):
                raw_name = table.read_bytes(8)
                virtual_size, va, raw_size, raw_offset = table.u32(), table.u32(), table.u32(), table.u32()
                table.skip(12)
                characteristics = table.u32()
                raw_sections.append((raw_name, virtual_size, va, raw_size, raw_offset, characteristics))
        except core.ParseError as exc:
            raise AnalysisError(f"the section table of {name} is truncated or malformed: {exc}") from None
        sections: List[_Section] = []
        copies: List[Tuple[int, int, int, str]] = []
        end = min(size_of_headers or len(data), len(data))
        strings = symbols + 18 * symbol_count if symbols else None  # the COFF string table follows the symbols
        for raw_name, virtual_size, va, raw_size, raw_offset, characteristics in raw_sections:
            label = _section_name(core, data, raw_name, strings)
            extent = virtual_size or raw_size
            sections.append(_Section(label, va, extent, characteristics))
            copies.append((va, raw_offset, min(raw_size, extent), label))
            end = max(end, va + extent)
        if end > MAX_IMAGE_BYTES:
            raise LimitExceededError(
                f"{name} maps to {end:#x} bytes, above the {MAX_IMAGE_BYTES // (1024 * 1024)} MiB this tool maps",
                details={"max_image_bytes": MAX_IMAGE_BYTES},
            )
        ceiling = ctx.config.max_file_bytes
        if end > ceiling:
            # The section table, not the file, sets the mapped size: a small file must not make one call hold more
            # memory than the operator allows for a file read through the loader.
            raise LimitExceededError(
                f"{name} maps to {end:#x} bytes, more than the server's file size limit of {ceiling} bytes "
                "(BN_ORCH_MAX_FILE_BYTES)",
                details={"max_image_bytes": ceiling},
            )
        image = bytearray(end)
        header_bytes = min(size_of_headers or len(data), len(data))
        image[:header_bytes] = data[:header_bytes]
        cut = []
        source = memoryview(data)  # zero-copy slices: up to MAX_SECTIONS sections may name the same raw bytes
        for va, raw_offset, length, label in copies:
            ctx.check()
            chunk = source[raw_offset : raw_offset + length] if length else b""
            if len(chunk) < length:
                cut.append(label or "(unnamed)")
            image[va : va + len(chunk)] = chunk
        if cut:
            ctx.warn(
                f"section(s) {', '.join(cut[:8])} extend past the end of the file; the missing bytes read as zeros "
                "(the file looks truncated)"
            )
        self.image = image
        self.sections = sorted(sections, key=lambda section: section.va)
        self.base = headers.image_base
        self.arch = _MACHINES_PE.get(headers.machine)
        self.machine = self.arch or f"pe machine {headers.machine:#x}"
        self.address_size = 8 if headers.pe32_plus else 4
        # Executable ranges as a disjoint union: strictly overlapping sections merge (adjacent ones stay apart, so
        # no scan spans a real section boundary), so overlapping headers cannot multiply the code that is scanned
        # and is_code's bisect sees disjoint ranges.
        code: List[Tuple[int, int]] = []
        for lo, hi in sorted((s.va, s.va + s.extent) for s in self.sections if s.executable and s.extent):
            if code and lo < code[-1][1]:
                code[-1] = (code[-1][0], max(code[-1][1], hi))
            else:
                code.append((lo, hi))
        self._code_starts = [lo for lo, _ in code]
        self._code = code
        self._names: Optional[Dict[int, str]] = None
        self.import_slots: Dict[int, str] = {}
        self.name_problems: List[str] = []
        self._windows: Dict[int, Tuple[int, memoryview]] = {}

    # -- memory -------------------------------------------------------------

    def read(self, addr: int, length: int) -> bytes:
        rva = addr - self.base
        if not 0 <= rva < len(self.image) or length <= 0:
            return b""
        return bytes(self.image[rva : rva + length])

    def section(self, name: str) -> Optional[_Section]:
        return next((s for s in self.sections if s.name == name), None)

    def section_at(self, rva: int) -> Optional[_Section]:
        return next((s for s in self.sections if s.va <= rva < s.va + s.extent), None)

    def window(self, addr: int) -> Tuple[int, Any]:
        """``(start, data)`` of the section holding ``addr`` (or a bounded window), as ``_SectionCache.window``.

        A section's window is a zero-copy view of the mapped image (the image is never resized), so staggered
        sections cannot make the cache hold one copy of the image each.
        """
        section = self.section_at(addr - self.base)
        if section is None:
            return addr, self.read(addr, LSDA_WINDOW)
        if section.va not in self._windows:
            self._windows[section.va] = (self.base + section.va,
                                         memoryview(self.image)[section.va : section.va + section.extent])
        return self._windows[section.va]

    def is_code(self, addr: int) -> bool:
        rva = addr - self.base
        index = bisect.bisect_right(self._code_starts, rva) - 1
        return index >= 0 and self._code[index][0] <= rva < self._code[index][1]

    def code_ranges(self) -> List[Tuple[int, bytes]]:
        return [(self.base + lo, bytes(self.image[lo:hi])) for lo, hi in self._code]

    @property
    def text_base(self) -> Optional[int]:
        text = self.section(".text")
        return self.base + text.va if text is not None else None

    @property
    def data_base(self) -> Optional[Tuple[int, str]]:
        for name in (".got.plt", ".got"):
            section = self.section(name)
            if section is not None:
                return self.base + section.va, name
        return None

    # -- names ----------------------------------------------------------------

    def name_at(self, addr: int) -> Optional[str]:
        return self.names().get(addr - self.base)

    def names(self) -> Dict[int, str]:
        """Names by RVA from the export table and the import address table (IAT slots named after their import)."""
        if self._names is None:
            names: Dict[int, str] = {}
            self._exports(names)
            self._imports(names)
            self._names = names
        return self._names

    def _cstring(self, rva: int) -> Optional[str]:
        try:
            raw = self.core.reader.ByteReader(self.image, rva).cstring(MAX_NAME_CHARS)
        except self.core.ParseError:
            return None
        return raw.decode("ascii", "replace") or None

    def _exports(self, names: Dict[int, str]) -> None:
        directory = self.headers.directory(0)
        if directory is None:
            return
        reader_type = self.core.reader.ByteReader
        try:
            head = reader_type(self.image, directory.rva + 0x14)
            functions, count, functions_rva, names_rva, ordinals_rva = (head.u32() for _ in range(5))
            name_table = reader_type(self.image, names_rva)
            ordinal_table = reader_type(self.image, ordinals_rva)
            for _ in range(min(count, MAX_EXPORT_NAMES)):
                name_rva, ordinal = name_table.u32(), ordinal_table.u16()
                if ordinal >= functions:
                    continue
                function = reader_type(self.image, functions_rva + 4 * ordinal).u32()
                if directory.rva <= function < directory.rva + directory.size:
                    continue  # a forwarder string, not code
                text = self._cstring(name_rva)
                if text and function:
                    names.setdefault(function, text)
        except self.core.ParseError as exc:
            self.name_problems.append(f"the export table could not be read completely: {exc}")

    def _imports(self, names: Dict[int, str]) -> None:
        directory = self.headers.directory(1)
        if directory is None:
            return
        reader_type = self.core.reader.ByteReader
        size = 8 if self.headers.pe32_plus else 4
        ordinal_flag = 1 << (8 * size - 1)
        try:
            reader = reader_type(self.image, directory.rva)
            for _ in range(MAX_IMPORT_DESCRIPTORS):
                lookup, _stamp, _chain, dll_name, first_thunk = (reader.u32() for _ in range(5))
                if not (lookup or first_thunk or dll_name):
                    break
                if first_thunk:
                    self._thunks(names, lookup or first_thunk, first_thunk, size, ordinal_flag)
                if len(names) >= MAX_NAMES:
                    break
        except self.core.ParseError as exc:
            self.name_problems.append(f"the import table could not be read completely: {exc}")

    def _thunks(self, names: Dict[int, str], lookup: int, first_thunk: int, size: int, ordinal_flag: int) -> None:
        try:
            entries = self.core.reader.ByteReader(self.image, lookup)
            for index in range(MAX_THUNKS):
                value = entries.uint(size)
                if value == 0 or len(names) >= MAX_NAMES:
                    return
                if value & ordinal_flag:
                    continue
                text = self._cstring((value & 0x7FFFFFFF) + 2)  # IMAGE_IMPORT_BY_NAME: Hint, Name
                if text:
                    slot = first_thunk + index * size
                    names.setdefault(slot, text)
                    self.import_slots.setdefault(slot, text)
        except self.core.ParseError:
            return


class _ElfImage:
    """An ELF file read by virtual address through its PT_LOAD segments (program headers only)."""

    kind = "elf"

    def __init__(self, core: _Core, data: bytes, name: str) -> None:
        self.core = core
        try:
            self.header = core.elf.parse_elf_header(data)
        except core.ParseError as exc:
            raise AnalysisError(f"{name} has an ELF signature but its header cannot be parsed: {exc}") from None
        self.data = data
        self.big_endian = self.header.big_endian
        self.address_size = 8 if self.header.is64 else 4
        self.arch = _MACHINES_ELF.get(self.header.machine)
        self.machine = self.arch or f"elf machine {self.header.machine}"
        self.loads = sorted((h for h in self.header.program_headers if h.type == _PT_LOAD), key=lambda h: h.vaddr)
        self.base = self.loads[0].vaddr if self.loads else 0
        self._windows: Dict[int, Tuple[int, memoryview]] = {}
        self.text_base: Optional[int] = None
        self._data_base: Any = False

    def load_at(self, addr: int) -> Any:
        return next((h for h in self.loads if h.vaddr <= addr < h.vaddr + max(h.memsz, h.filesz)), None)

    def read(self, addr: int, length: int) -> bytes:
        segment = self.load_at(addr)
        if segment is None or length <= 0:
            return b""
        delta = addr - segment.vaddr
        take = max(0, min(length, segment.filesz - delta))
        start = segment.offset + delta
        out = self.data[start : start + take] if take else b""
        if len(out) == take and take < length:
            # The zero-filled tail (p_memsz past p_filesz: .bss) holds no exception metadata; a bounded window of it
            # is enough for any parse to end, and a hostile p_memsz cannot make a read allocate gigabytes.
            out += bytes(max(0, min(length - take, segment.memsz - delta - take, LSDA_WINDOW)))
        return bytes(out)

    def window(self, addr: int) -> Tuple[int, Any]:
        """``(start, data)`` of the PT_LOAD segment holding ``addr``: a zero-copy view of its file bytes (the same
        bytes ``read`` returns for it, which adds no zero tail when it reads at most ``p_filesz``)."""
        segment = self.load_at(addr)
        if segment is None:
            return addr, self.read(addr, LSDA_WINDOW)
        if segment.vaddr not in self._windows:
            start = segment.offset
            self._windows[segment.vaddr] = (segment.vaddr,
                                            memoryview(self.data)[start : start + min(segment.filesz, MAX_IMAGE_BYTES)])
        return self._windows[segment.vaddr]

    def name_at(self, addr: int) -> Optional[str]:
        return None  # no symbol tables are read: section headers are not used

    @property
    def data_base(self) -> Optional[Tuple[int, str]]:
        """The DW_EH_PE_datarel base from DT_PLTGOT (``bn_adapter._data_base`` without symbols or sections)."""
        if self._data_base is False:
            self._data_base = None
            dynamic = self.header.find(self.core.elf.PT_DYNAMIC)
            if dynamic is not None:
                try:
                    entries = self.core.elf.parse_dynamic(
                        self.read(dynamic.vaddr, dynamic.filesz), is64=self.header.is64, big_endian=self.big_endian
                    )
                except self.core.ParseError:
                    entries = []
                value = next((value for tag, value in entries if tag == self.core.elf.DT_PLTGOT), None)
                if value:
                    self._data_base = (value, "DT_PLTGOT")
        return self._data_base


def _open_image(core: _Core, ctx: CallContext, *, pe_only: bool = False) -> Any:
    binary = ctx.binary
    if pe_only:
        binary.require_format("pe")
    else:
        binary.require_format("pe", "elf")
    if binary.format == "pe":
        return _PeImage(core, binary.data, binary.name, ctx)
    return _ElfImage(core, binary.data, binary.name)


def _format(image: Any) -> Dict[str, Any]:
    return {
        "container": image.kind,
        "machine": image.machine,
        "address_size": image.address_size,
        "big_endian": image.big_endian,
        "image_base": hex_address(image.base),
    }


# ---------------------------------------------------------------------------
# PE x64 / ARM64 unwind data (mirrors bn_adapter._collect_pe_pdata)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Use:
    begin: int
    primary: int
    end: int
    handler_rva: int
    handler_data: int


class _Pdata:
    """``.pdata`` ranges (RVAs) with the function that owns each (``bn_adapter._Pdata``)."""

    def __init__(self, ranges: List[Tuple[int, int, int]]) -> None:
        self.entries = sorted(ranges)
        self.begins = [entry[0] for entry in self.entries]

    def find(self, rva: int) -> Optional[Tuple[int, int, int]]:
        index = bisect.bisect_right(self.begins, rva) - 1
        if index >= 0 and self.entries[index][0] <= rva < self.entries[index][1]:
            return self.entries[index]
        return None

    def owner(self, rva: int) -> Optional[int]:
        entry = self.find(rva)
        return entry[2] if entry is not None else None

    def chunk_end(self, rva: int) -> Optional[int]:
        entry = self.find(rva)
        return entry[1] if entry is not None else None


class _PdataScan:
    """The decoded exception directory of a PE x64/ARM64 image with its classified handler routines."""

    def __init__(self, start: int, size: int, where: str, rows: List[Dict[str, Any]], pdata: _Pdata, uses: List[_Use]):
        self.start, self.size, self.where = start, size, where
        self.rows = rows
        self.pdata = pdata
        self.uses = uses
        self.groups: Dict[int, List[_Use]] = {}
        for use in uses:
            self.groups.setdefault(use.handler_rva, []).append(use)
        self.kinds: Dict[int, Tuple[str, str]] = {}
        self.resolved: Dict[int, str] = {}


def _exception_directory(core: _Core, image: _PeImage) -> Optional[Tuple[int, int, str]]:
    """``(rva, size, where)``: the data directory first, then the ``.pdata`` section (``bn_adapter``)."""
    directory = image.headers.directory(core.pe.IMAGE_DIRECTORY_ENTRY_EXCEPTION)
    if directory is not None and directory.rva + directory.size <= len(image.image):
        return directory.rva, directory.size, "the exception data directory"
    section = image.section(".pdata")
    if section is not None:
        return section.va, section.extent, "the .pdata section"
    return None


def _scan_pdata(core: _Core, image: _PeImage, ctx: CallContext, result: _Recovery) -> Optional[_PdataScan]:
    location = _exception_directory(core, image)
    if location is None:
        return None
    start, size, where = location
    table = memoryview(image.image)[start : start + size]
    if image.arch == "aarch64":
        scan = _pdata_arm64(core, image, table, start, ctx, result)
    else:
        scan = _pdata_x64(core, image, table, start, ctx, result)
    scan.start, scan.size, scan.where = start, size, where
    _handler_kinds(core, image, scan, ctx, result)
    return scan


def _pdata_x64(core: _Core, image: _PeImage, table: Any, start: int, ctx: CallContext, result: _Recovery) -> _PdataScan:
    unwind = core.unwind_x64
    data = image.image
    entries = unwind.parse_pdata(table, start)
    result.bump("runtime_functions", len(entries))
    if len(entries) > MAX_ENTRIES:
        ctx.mark_truncated(f"only the first {MAX_ENTRIES} of {len(entries)} RUNTIME_FUNCTION entries were decoded")
    rows: List[Dict[str, Any]] = []
    ranges = []
    uses = []
    for index, entry in enumerate(entries[:MAX_ENTRIES]):
        if index % 2048 == 0:
            ctx.check()
        row: Dict[str, Any] = {"entry": entry, "target": None, "chain": None, "error": None, "primary": entry.begin}
        try:
            target = unwind.resolve_runtime_function(data, entry)
            chain = unwind.resolve_chain(data, target.unwind_rva)
        except core.ParseError as exc:
            row["error"] = _where(exc, image.base)
            result.error(f"RUNTIME_FUNCTION {image.base + entry.begin:#x}: {row['error']}")
            rows.append(row)
            ranges.append((entry.begin, entry.end, entry.begin))
            continue
        row["target"], row["chain"] = target, chain
        if len(chain) > 1 and chain[-2].chained is not None:
            row["primary"] = chain[-2].chained.begin
        ranges.append((entry.begin, entry.end, row["primary"]))
        rows.append(row)
        primary = chain[-1]
        if primary.handler_rva is None or primary.handler_data is None:
            continue
        owner = chain[-2].chained.begin if len(chain) > 1 and chain[-2].chained else target.begin
        uses.append(_Use(target.begin, owner, target.end, primary.handler_rva, primary.handler_data))
    return _PdataScan(start, 0, "", rows, _Pdata(ranges), uses)


def _xdata_length(core: _Core, data: bytearray, rva: int) -> int:
    try:
        return (core.reader.ByteReader(data, rva).u32() & 0x3FFFF) * 4
    except core.ParseError:
        return 0


def _pdata_arm64(core: _Core, image: _PeImage, table: Any, start: int, ctx: CallContext, result: _Recovery) -> _PdataScan:
    arm64 = core.arm64_unwind
    data = image.image
    entries = arm64.parse_arm64_pdata(table, start)
    result.bump("runtime_functions", len(entries))
    if len(entries) > MAX_ENTRIES:
        ctx.mark_truncated(f"only the first {MAX_ENTRIES} of {len(entries)} RUNTIME_FUNCTION entries were decoded")
    ranges = []
    for index, entry in enumerate(entries):
        if index % 2048 == 0:
            ctx.check()
        length =entry.packed_length if entry.xdata_rva is None else _xdata_length(core, data, entry.xdata_rva)
        if length:
            ranges.append((entry.begin, entry.begin + length, entry.begin))
    rows: List[Dict[str, Any]] = []
    uses = []
    for index, entry in enumerate(entries[:MAX_ENTRIES]):
        if index % 2048 == 0:
            ctx.check()
        row: Dict[str, Any] = {"entry": entry, "xdata": None, "error": None, "primary": entry.begin}
        rows.append(row)
        if entry.xdata_rva is None:
            continue
        try:
            xdata = arm64.parse_arm64_xdata(data, entry.xdata_rva)
        except core.ParseError as exc:
            row["error"] = _where(exc, image.base)
            result.error(f"RUNTIME_FUNCTION {image.base + entry.begin:#x}: {row['error']}")
            continue
        row["xdata"] = xdata
        if xdata.handler_rva is None or xdata.handler_data is None:
            continue
        uses.append(_Use(entry.begin, entry.begin, entry.begin + xdata.function_length, xdata.handler_rva, xdata.handler_data))
    return _PdataScan(start, 0, "", rows, _Pdata(ranges), uses)


class _HandlerNames:
    """Classify handler routines by name, looking through import thunks (``bn_adapter._HandlerNames``)."""

    def __init__(self, core: _Core, image: Any) -> None:
        self.core = core
        self.image = image
        self.cache: Dict[int, str] = {}
        self.matched: Dict[int, str] = {}
        """The name that classified each routine (its own, or an import slot's behind a thunk)."""

    def _branch(self, addr: int) -> Optional[Tuple[str, int]]:
        recover = self.core.recover
        if self.image.arch == "aarch64":
            return recover.branch_target_arm64(self.image.read(addr, 12), addr)
        return recover.branch_target(self.image.read(addr, 7), addr, self.image.arch == "x86_64")

    def kind(self, addr: int) -> str:
        if addr not in self.cache:
            self.cache[addr] = self._lookup(addr)
        return self.cache[addr]

    def _lookup(self, addr: int) -> str:
        classify = self.core.recover.classify_handler_name
        current = addr
        for _ in range(4):
            name = self.image.name_at(current)
            kind = classify(name)
            if kind != "unknown":
                self.matched[addr] = name
                return kind
            branch = self._branch(current)
            if branch is None:
                return "unknown"
            how, target = branch
            if how == "slot":
                name = self.image.name_at(target)
                kind = classify(name)
                if kind != "unknown":
                    self.matched[addr] = name
                    return kind
                size = 4 if self.image.arch == "x86" else 8
                pointer = self.image.read(target, size)
                if len(pointer) != size:
                    return "unknown"
                target = int.from_bytes(pointer, "little")
            current = target
        return "unknown"


def _callee_kind(core: _Core, image: Any, addr: int, names: _HandlerNames, window: int = 0x80) -> str:
    """The kind of the first classified routine the handler at ``addr`` calls or jumps to (``bn_adapter._callee_kind``)."""
    code = image.read(addr, window)
    mask = 0xFFFFFFFFFFFFFFFF
    targets: List[Tuple[str, int]] = []
    if image.arch == "aarch64":
        for offset in range(0, len(code) - 3, 4):
            word = int.from_bytes(code[offset : offset + 4], "little")
            if word & 0x7C000000 == 0x14000000:  # b / bl imm26
                imm = word & 0x3FFFFFF
                imm = imm - (1 << 26) if imm & (1 << 25) else imm
                targets.append(("jump", (addr + offset + 4 * imm) & mask))
    else:
        for match in _X64_CALLS.finditer(code):
            start = addr + match.start()
            if match.group(1) is not None:
                targets.append(("jump", (start + 5 + int.from_bytes(match.group(2), "little", signed=True)) & mask))
            elif match.group(4) is not None:
                targets.append(("slot", (start + 6 + int.from_bytes(match.group(4), "little", signed=True)) & mask))
            else:
                targets.append(("slot", (start + 7 + int.from_bytes(match.group(5), "little", signed=True)) & mask))
    for how, target in targets:
        if target == addr:
            continue
        name = None
        if how == "slot":
            name = image.name_at(target)
            kind = core.recover.classify_handler_name(name)
            if kind == "unknown":
                pointer = image.read(target, 8)
                if len(pointer) == 8:
                    pointed = int.from_bytes(pointer, "little")
                    kind, name = names.kind(pointed), names.matched.get(pointed)
        else:
            kind, name = names.kind(target), names.matched.get(target)
        if kind in ("seh", "cxx3", "cxx4", "gnu-seh"):
            if name:
                names.matched[addr] = name
            return kind
    return "unknown"


def _classify_handler(
    core: _Core, image: _PeImage, scan: _PdataScan, handler_rva: int, names: _HandlerNames
) -> Tuple[str, str]:
    """``(kind, how)``: by name, then by what it calls, then by the tables its users hold."""
    addr = image.base + handler_rva
    kind = names.kind(addr)
    if kind != "unknown":
        return kind, "name"
    kind = _callee_kind(core, image, addr, names)
    if kind != "unknown":
        return kind, "callee"
    group = scan.groups.get(handler_rva, [])
    if not group:
        return "unknown", "structure"
    infer = core.infer
    samples = [infer.HandlerUse(use.begin, use.primary, use.end, use.handler_data) for use in group]
    gs_code = image.arch == "x86_64" and infer.looks_like_gs_handler_check(image.read(addr, 0x40))
    inference = infer.infer_handler_kind(
        image.image, samples, owner=scan.pdata.owner, is_code=lambda rva: image.is_code(image.base + rva), gs_code=gs_code
    )
    return inference.kind, "structure"


def _handler_kinds(core: _Core, image: _PeImage, scan: _PdataScan, ctx: CallContext, result: _Recovery) -> None:
    names = _HandlerNames(core, image)
    scan.resolved = names.matched
    result.bump("handler_routines", len(scan.groups))
    for index, handler_rva in enumerate(sorted(scan.groups)):
        if index % 64 == 0:
            ctx.check()
        kind, how = _classify_handler(core, image, scan, handler_rva, names)
        users = len(scan.groups[handler_rva])
        if kind == "unknown":
            result.bump("unrecognised_handler_routines")
            result.bump("unrecognised_handlers", users)
            result.unrecognised.append(image.base + handler_rva)
        else:
            result.bump(f"handler_routines_identified_by_{how}")
        scan.kinds[handler_rva] = (kind, how)
        result.routines.append({
            "address": hex_address(image.base + handler_rva),
            "name": image.name_at(image.base + handler_rva),
            "resolved_name": names.matched.get(image.base + handler_rva),
            "kind": kind.replace("-", "_"),
            "identified_by": None if kind == "unknown" else _HOW[how],
            "functions": users,
        })  # fmt: skip


def _msvc_type_namer(core: _Core) -> Callable[[Optional[str]], Optional[str]]:
    cache: Dict[str, Optional[str]] = {}

    def namer(raw: Optional[str]) -> Optional[str]:
        if raw is None:
            return None
        if raw not in cache:
            cache[raw] = core.demangle.msvc_type_name(raw) or raw
        return cache[raw]

    return namer


def _type_namer(core: _Core, image: Any) -> Callable[[int, bool], Optional[str]]:
    """Name a GCC type-table entry (``bn_adapter._type_namer`` without relocations or Binary Ninja's demangler)."""
    size = image.address_size
    order = "big" if image.big_endian else "little"
    cache: Dict[Tuple[int, bool], Optional[str]] = {}
    demangle = core.demangle.itanium_type_name

    def clean(name: Optional[str]) -> Optional[str]:
        if not name:
            return None
        for prefix in ("typeinfo for ", "DW.ref.", ".refptr.", "__imp_"):
            if name.startswith(prefix):
                name = name[len(prefix) :]
        if name.startswith("__ZTI"):
            name = name[1:]
        if name.startswith("_ZTI"):
            return demangle(name[4:]) or name
        return name or None

    def pointer(addr: int) -> int:
        raw = image.read(addr, size)
        return int.from_bytes(raw, order) if len(raw) == size else 0

    def type_info_name(addr: int) -> Optional[str]:
        text_addr = pointer(addr + size)  # std::type_info::__name is the second word
        if not text_addr:
            return None
        raw = image.read(text_addr, 512)
        end = raw.find(b"\x00")
        if end <= 0:
            return None
        try:
            mangled = raw[:end].decode("ascii")
        except UnicodeDecodeError:
            return None
        return demangle(mangled) or mangled.lstrip("*")

    def lookup(value: int, indirect: bool) -> Optional[str]:
        if indirect:
            target = pointer(value)
            if target:
                name = clean(image.name_at(target)) or type_info_name(target)
                if name:
                    return name
        return clean(image.name_at(value)) or (type_info_name(value) if not indirect else None)

    def namer(value: int, indirect: bool) -> Optional[str]:
        key = (value, indirect)
        if key not in cache:
            cache[key] = lookup(value, indirect)
        return cache[key]

    return namer


def _decode_use(
    core: _Core, image: _PeImage, scan: _PdataScan, use: _Use, kind: str, include_cleanups: bool, result: _Recovery,
    *, describe: bool = False,
) -> Tuple[List[Any], List[str]]:  # fmt: skip
    """The regions of one function's handler data (and, with ``describe``, the core's description lines)."""
    base = image.base
    data = image.image
    recover = core.recover
    lines: List[str] = []
    seh_source = "arm64-seh" if image.arch == "aarch64" else "x64-seh"
    if kind == "seh":
        records = core.unwind_x64.parse_c_scope_table(data, use.handler_data)
        if describe:
            lines += core.describe.describe_c_scope_table(records, base)
        return recover.regions_from_c_scope_table(records, base, base + use.primary, seh_source), lines
    if kind in ("cxx3", "cxx4"):
        info_rva = core.reader.ByteReader(data, use.handler_data).u32()
        if kind == "cxx4":
            info = core.cxx_eh.parse_funcinfo4(data, info_rva, function_start=use.begin)
        else:
            info = core.cxx_eh.parse_funcinfo(data, info_rva, x64=True)
        if describe:
            lines += core.describe.describe_funcinfo(info, base, base)
        regions = recover.regions_from_funcinfo(
            info, image_base=base, chunk_end=scan.pdata.chunk_end, type_namer=_msvc_type_namer(core)
        )
        if include_cleanups:
            regions += recover.regions_from_unwind_map(info, image_base=base, chunk_end=scan.pdata.chunk_end)
        for region in regions:
            owner = scan.pdata.owner(region.start_addr - base)
            region.function_addr = None if owner is None else base + owner
        return regions, lines
    if kind == "gnu-seh":
        context = core.eh_frame.EncodingContext(address_size=8, data_addr=base, func_base=base + use.begin)
        lsda = core.eh_frame.parse_lsda(data, use.handler_data, context)
        result.bump("lsdas")
        if describe:
            lines += core.describe.describe_lsda(lsda, base)
        regions = recover.regions_from_lsda(
            lsda, function_addr=base + use.primary, include_cleanups=include_cleanups,
            type_name=_type_namer(core, image), source="gnu-seh-lsda", personality=image.name_at(base + use.handler_rva),
        )  # fmt: skip
        result.landing_pad_catches += sum(1 for r in regions for h in r.handlers if h.kind in ("catch", "catch_all"))
        return regions, lines
    if describe:
        lines.append(f"handler data at {base + use.handler_data:#x} (not decoded: the handler kind is {kind})")
    return [], lines


def _collect_pe_pdata(core: _Core, image: _PeImage, ctx: CallContext, result: _Recovery, include_cleanups: bool) -> Optional[_PdataScan]:
    scan = _scan_pdata(core, image, ctx, result)
    if scan is None:
        result.note(
            f"This {image.arch} PE has no exception directory and no .pdata section, so no function registers an "
            "exception handler (or the headers and section table were stripped).",
            explains=True,
        )
        return None
    if scan.where != "the .pdata section":
        result.note(f"Unwind data read from {scan.where} at {image.base + scan.start:#x}.")
    result.bump("functions_with_handlers", len(scan.uses))
    seen = set()
    for index, use in enumerate(scan.uses):
        if index % 1024 == 0:
            ctx.check()
        kind = scan.kinds[use.handler_rva][0]
        if kind == "gs":
            result.bump("gs_only_handlers")
            continue
        if kind == "unknown":
            continue
        try:
            if kind in ("cxx3", "cxx4"):
                info_rva = core.reader.ByteReader(image.image, use.handler_data).u32()
                key = (kind, info_rva, use.begin if kind == "cxx4" else 0)
            else:
                key = (kind, use.handler_data, 0)
            if key in seen:
                continue
            seen.add(key)
            regions, _ = _decode_use(core, image, scan, use, kind, include_cleanups, result)
            result.regions += regions
        except core.ParseError as exc:
            result.error(f"handler data of {image.base + use.begin:#x}: {_where(exc, image.base)}")
    if result.unrecognised:
        listed = ", ".join(f"{addr:#x}" for addr in result.unrecognised[:MAX_UNRECOGNISED_LISTED])
        more = len(result.unrecognised) - MAX_UNRECOGNISED_LISTED
        result.note(
            f"{len(result.unrecognised)} handler routine(s) could not be identified by name, by what they call or by "
            f"their tables: {listed}{f' and {more} more' if more > 0 else ''}. Only the file's import and export names "
            "are known here; with a PDB loaded, the plugin inside Binary Ninja can name them.",
            explains=True,
        )
    return scan


# ---------------------------------------------------------------------------
# PE x86 SEH / C++ tables (mirrors bn_adapter._collect_pe_x86, without functions)
# ---------------------------------------------------------------------------


def _lookahead_matches(pattern: Any, code: bytes, reach: int, ctx: Any) -> Iterator[Any]:
    """``pattern.finditer(code)`` for a zero-width lookahead ``pattern`` that reads at most ``reach`` bytes, run
    in :data:`SCAN_WINDOW` windows that overlap by ``reach - 1`` bytes, with a deadline check between windows.

    Every start position belongs to exactly one window and is searched with all the bytes a match there can
    read, so the matches are exactly those of one whole-buffer search, in order.
    """
    size = len(code)
    position = 0
    while position < size:
        ctx.check()
        window = min(position + SCAN_WINDOW, size)
        for match in pattern.finditer(code, position, min(size, window + reach - 1)):
            if match.start() >= window:
                break
            yield match
        position = window


def _find_all(code: bytes, needle: bytes, ctx: Any) -> Iterator[int]:
    """Every start of ``needle`` in ``code`` (overlapping ones included), as repeated ``code.find`` calls over
    :data:`SCAN_WINDOW` windows that overlap by ``len(needle) - 1`` bytes, with a deadline check between them."""
    size, width = len(code), len(needle)
    position = 0
    while position < size:
        ctx.check()
        window = min(position + SCAN_WINDOW, size)
        end = min(size, window + width - 1)
        hit = code.find(needle, position, end)
        while hit >= 0:
            yield hit
            hit = code.find(needle, hit + 1, end)
        position = window


def _prolog_helpers(core: _Core, image: _PeImage, codes: List[Tuple[int, bytes]], targets: Dict[int, str],
                    ctx: Any) -> set:
    """Unnamed ``__SEH_prolog4``-style helpers (and the handlers they push), found by their code."""
    callees: Dict[int, int] = {}
    for start, code in codes:
        for match in _lookahead_matches(_PUSH_CALL, code, _PUSH_CALL_REACH, ctx):
            target = (start + match.start() + 10 + int.from_bytes(match.group(1), "little", signed=True)) & 0xFFFFFFFF
            callees[target] = callees.get(target, 0) + 1
    found: set = set()
    for callee in sorted(callees, key=lambda value: (-callees[value], value))[:4096]:
        if callee in targets:
            continue
        handler = core.infer.seh_prolog_handler(image.read(callee, 12))
        if handler is not None and image.is_code(handler):
            found.update((callee, handler))
    return found


def _eh4_common_stubs(core: _Core, image: _PeImage, codes: List[Tuple[int, bytes]], rvas: List[int],
                      ctx: Any) -> List[int]:
    """The local ``_except_handler4`` stubs that call ``_except_handler4_common`` (``bn_adapter._x86_targets``).

    A dynamic-CRT image registers its own small stub, which calls the CRT's
    ``_except_handler4_common``; the stub, not the CRT routine, is what the
    code registers.  Binary Ninja finds the callers through code references;
    here they are the ``call [slot]`` instructions of an imported routine (or
    calls of its ``jmp [slot]`` thunk) and the ``call`` instructions of a
    routine the file exports, and each stub starts at the ``push ebp; mov
    ebp, esp`` before its call (``infer.stub_start``).
    """
    if not rvas:
        return []
    base = image.base
    refs: List[int] = []
    callees: set = set()
    for rva in rvas:
        address = (base + rva) & 0xFFFFFFFF
        if rva not in image.import_slots:
            callees.add(address)
            continue
        for opcode, out in ((b"\xff\x15", "call"), (b"\xff\x25", "thunk")):  # call [slot] / jmp [slot]
            pattern = opcode + address.to_bytes(4, "little")
            for start, code in codes:
                for position in _find_all(code, pattern, ctx):
                    if len(refs) + len(callees) >= MAX_THUNK_MATCHES:
                        break
                    if out == "call":
                        refs.append(start + position)
                    else:
                        callees.add((start + position) & 0xFFFFFFFF)
    for start, code in codes if callees else ():
        for match in _lookahead_matches(_CALL_REL32, code, _CALL_REL32_REACH, ctx):
            if len(refs) >= MAX_THUNK_MATCHES:
                break
            target = (start + match.start() + 5 + int.from_bytes(match.group(1), "little", signed=True)) & 0xFFFFFFFF
            if target in callees:
                refs.append(start + match.start())
    stubs = []
    for ref in refs:
        stub = core.infer.stub_start(image.read(ref - 0x40, 0x40), ref - 0x40, ref - 1)
        if stub is not None and image.read(stub - 2, 2) == b"\x8b\xff":
            stub -= 2  # a hot-patchable function starts at its 'mov edi, edi', as Binary Ninja's function does
        if stub is not None and stub not in stubs:
            stubs.append(stub)
    return stubs


def _stub_owners(core: _Core, sites: List[Any], codes: List[Tuple[int, bytes]]) -> Dict[int, int]:
    """For each C++ site, the instruction that registers its ``__ehhandler$`` stub (``bn_adapter._stub_owners``)."""
    stubs = {site.site - back for site in sites if site.kind == "cxx3" for back in range(97)}
    if not stubs:
        return {}
    refs: Dict[int, List[int]] = {}
    for start, code in codes:
        for value, users in core.recover.immediate_sites(code, start, stubs).items():
            refs.setdefault(value, []).extend(users)
    owners = {}
    for site in sites:
        if site.kind == "cxx3":
            owner = core.recover.stub_owner(refs, site.site)
            if owner is not None:
                owners[site.site] = owner
    return owners


def _collect_pe_x86(core: _Core, image: _PeImage, ctx: CallContext, result: _Recovery) -> None:
    base = image.base
    recover = core.recover
    targets: Dict[int, str] = {}
    common: List[int] = []
    for rva, text in sorted(image.names().items()):
        kind = recover.classify_x86_handler_name(text)
        if kind in ("eh3", "eh4", "cxx3"):
            targets[base + rva] = kind
        elif kind == "eh4_common":
            common.append(rva)
    codes = image.code_ranges()
    for stub in _eh4_common_stubs(core, image, codes, common, ctx):
        targets.setdefault(stub, "eh4")
    for rva, text in sorted(image.import_slots.items()):
        kind = recover.classify_x86_handler_name(text)
        if kind not in ("eh3", "eh4", "cxx3"):
            continue
        pattern = b"\xff\x25" + ((base + rva) & 0xFFFFFFFF).to_bytes(4, "little")  # jmp [slot]: an import thunk
        for start, code in codes:
            matches = 0
            for position in _find_all(code, pattern, ctx):
                if matches >= MAX_THUNK_MATCHES:
                    break
                targets.setdefault(start + position, kind)
                matches += 1
    result.bump("x86_handler_routines", len(targets))
    candidates: set = set()
    try:
        handlers = core.pe.parse_safeseh_table(image.image, image.headers, image_base=base)
    except core.ParseError as exc:
        result.error(f"SafeSEH table: {_where(exc, base)}")
        handlers = None
    if handlers:
        result.bump("x86_safeseh_handlers", len(handlers))
        candidates = {base + rva for rva in handlers} - set(targets)
    candidates |= _prolog_helpers(core, image, codes, targets, ctx)
    magics = (core.cxx_eh.EH_MAGIC_NUMBER1, core.cxx_eh.EH_MAGIC_NUMBER2, core.cxx_eh.EH_MAGIC_NUMBER3)

    def funcinfo_at(address: int) -> bool:
        raw = image.read(address, 4)
        return len(raw) == 4 and int.from_bytes(raw, "little") & 0x1FFFFFFF in magics

    sites: List[Any] = []
    for start, code in codes:
        ctx.check()
        sites += recover.scan_x86_sites(code, start, targets, candidates=candidates, funcinfo_at=funcinfo_at)
    if not targets and not candidates and not sites:
        result.note(
            "No _except_handler3/4, __SEH_prolog4 or __CxxFrameHandler3 routine was found by name, no SafeSEH table "
            "lists one and no code registers one; this x86 image may use no SEH or C++ EH.",
            explains=True,
        )
        return
    owners = _stub_owners(core, sites, codes)
    seen = set()
    unmatched: List[int] = []
    if len(sites) > MAX_ENTRIES:
        ctx.mark_truncated(f"only the first {MAX_ENTRIES} of {len(sites)} x86 handler registrations were decoded")
    for index, site in enumerate(sites[:MAX_ENTRIES]):
        if index % 512 == 0:
            ctx.check()
        if (site.kind, site.table) in seen:
            continue
        seen.add((site.kind, site.table))
        record: Dict[str, Any] = {
            "kind": site.kind, "site": hex_address(site.site), "table": hex_address(site.table),
            "handler": None if site.handler is None else hex_address(site.handler), "entries": None,
            "owner_site": None,
        }  # fmt: skip
        try:
            if site.kind == "cxx3":
                info = core.cxx_eh.parse_funcinfo(image.image, site.table - base, x64=False, base=base)
                owner = owners.get(site.site)
                record.update(entries=len(info.try_blocks), owner_site=None if owner is None else hex_address(owner))
                result.bump("x86_cxx_funcinfo_tables")
                result.x86_tables.append(record)
                continue
            kind = site.kind
            if kind == "seh":
                guessed = core.seh_x86.guess_scope_table_kind(image.image, site.table - base, is_code=image.is_code)
                if guessed is None:
                    result.bump("x86_registrations_without_a_scope_table")
                    unmatched.append(site.site)
                    continue
                kind = guessed
            if kind == "eh4":
                entries = core.seh_x86.parse_eh4_scopetable(image.image, site.table - base, is_code=image.is_code).entries
            else:
                entries = core.seh_x86.parse_scopetable3(image.image, site.table - base, is_code=image.is_code)
            if not entries:
                result.error(f"scope table {site.table:#x}: no plausible entries")
                continue
            record.update(kind=kind, entries=len(entries))
            result.x86_tables.append(record)
            result.bump("unattributed_scope_tables")
            source = "x86-eh4" if kind == "eh4" else "x86-eh3"
            result.regions += recover.regions_from_scope_entries(entries, site.site, site.site, source, unattributed=True)
        except core.ParseError as exc:
            result.error(f"{site.kind} table {site.table:#x} (used at {site.site:#x}): {_where(exc, base)}")
    if unmatched:
        listed = ", ".join(f"{addr:#x}" for addr in unmatched[:MAX_UNRECOGNISED_LISTED])
        result.note(
            f"{len(unmatched)} SEH registration(s) push something that is neither an EH3 nor an EH4 scope table "
            f"(at {listed}); they were skipped."
        )
    if result.x86_tables:
        result.note(
            "x86 tables store no address ranges: scope-table levels are reported at the instruction that registers "
            "the table (flag unattributed) and C++ FuncInfo tables are listed in x86_tables. Exact ranges need the "
            "owning function's basic blocks: pass them, with this file as path and the table address, to "
            "exception-flow.find_state_ranges."
        )


# ---------------------------------------------------------------------------
# DWARF .eh_frame and ARM EHABI (mirrors bn_adapter._collect_dwarf, without IL)
# ---------------------------------------------------------------------------


def _encoding_context(core: _Core, image: Any, data_addr: int, func_base: Optional[int] = None) -> Any:
    data_base = image.data_base
    return core.eh_frame.EncodingContext(
        address_size=image.address_size, big_endian=image.big_endian, data_addr=data_addr, text_base=image.text_base,
        data_base=data_base[0] if data_base else None, func_base=func_base,
    )  # fmt: skip


def _personality_name(image: Any, value: Optional[int], indirect: bool) -> Optional[str]:
    if value is None:
        return None
    if indirect:
        raw = image.read(value, image.address_size)
        target = int.from_bytes(raw, "big" if image.big_endian else "little") if raw else 0
        name = image.name_at(target) if target else None
        if name:
            return name
        name = image.name_at(value)
        return name[len("DW.ref.") :] if name and name.startswith("DW.ref.") else name
    return image.name_at(value)


def _personality_ok(core: _Core, name: Optional[str], where: str, result: _Recovery) -> bool:
    if core.recover.classify_personality(name) == "incompatible":
        result.bump("lsdas_with_an_incompatible_personality")
        result.note(f"LSDAs interpreted by {name} use a different layout and were skipped (first at {where}).", explains=True)
        return False
    return True


def _lsda_regions(core: _Core, image: Any, lsda: Any, function: int, include_cleanups: bool, result: _Recovery,
                  namer: Any, source: str, personality: Optional[str]) -> None:  # fmt: skip
    regions = core.recover.regions_from_lsda(
        lsda, function_addr=function, include_cleanups=include_cleanups, type_name=namer, source=source,
        personality=personality,
    )  # fmt: skip
    result.landing_pad_catches += sum(1 for r in regions for h in r.handlers if h.kind in ("catch", "catch_all"))
    result.regions += regions


def _eh_frame_data(core: _Core, image: Any, result: _Recovery) -> Optional[Tuple[int, bytes, Any]]:
    """``(address, bytes, header)`` of ``.eh_frame``: the PE section, or through PT_GNU_EH_FRAME in an ELF."""
    if image.kind == "pe":
        section = image.section(".eh_frame")
        if section is None:
            return None
        return image.base + section.va, bytes(image.image[section.va : section.va + section.extent]), None
    segment = image.header.find(core.elf.PT_GNU_EH_FRAME)
    if segment is None:
        return None
    try:
        hdr = core.eh_frame.parse_eh_frame_hdr(
            image.read(segment.vaddr, segment.memsz), _encoding_context(core, image, segment.vaddr)
        )
    except core.ParseError as exc:
        result.error(f".eh_frame_hdr at {segment.vaddr:#x}: {_where(exc, segment.vaddr)}")
        return None
    load = image.load_at(hdr.eh_frame_ptr)
    end = load.vaddr + load.filesz if load is not None else hdr.eh_frame_ptr + LSDA_WINDOW
    result.note(f".eh_frame located through .eh_frame_hdr (PT_GNU_EH_FRAME) at {hdr.eh_frame_ptr:#x}.")
    return hdr.eh_frame_ptr, image.read(hdr.eh_frame_ptr, max(0, end - hdr.eh_frame_ptr)), hdr


def _collect_eh_frame(core: _Core, image: Any, ctx: CallContext, result: _Recovery, include_cleanups: bool, seen: set) -> None:
    located = _eh_frame_data(core, image, result)
    if located is None:
        return
    start, data, hdr = located
    context = _encoding_context(core, image, start)
    data_base = image.data_base
    text_part = f"{image.text_base:#x} (.text)" if image.text_base is not None else "unknown"
    data_part = f"{data_base[0]:#x} ({data_base[1]})" if data_base else "unknown"
    result.note(f"DWARF pointer bases: textrel {text_part}, datarel {data_part}.")
    parsed = core.eh_frame.parse_eh_frame_section(
        data, start, address_size=context.address_size, big_endian=context.big_endian, text_base=context.text_base,
        data_base=context.data_base, should_stop=ctx.should_stop,
    )  # fmt: skip
    if parsed.cancelled:
        ctx.check()  # the scan stopped because the call was cancelled or ran out of time: raise that
    fdes = list(parsed.fdes)
    for problem in parsed.errors:
        result.error(f".eh_frame record at {start + problem.offset:#x}: {problem.message}")
    if hdr is not None:
        known = {start + fde.offset for fde in fdes}
        for index, (_, fde_addr) in enumerate(hdr.table):
            if index % 2048 == 0:
                ctx.check()
            if fde_addr in known or not 0 <= fde_addr - start < len(data):
                continue
            try:
                fdes.append(core.eh_frame.parse_fde(data, fde_addr - start, context))
                known.add(fde_addr)
                result.bump("fdes_from_eh_frame_hdr")
            except core.ParseError as exc:
                result.error(f"FDE {fde_addr:#x} (listed in .eh_frame_hdr): {_where(exc, start)}")
    result.bump("fdes", len(fdes))
    if len(fdes) > MAX_ENTRIES:
        ctx.mark_truncated(f"only the first {MAX_ENTRIES} of {len(fdes)} FDEs were decoded")
    namer = _type_namer(core, image)
    for index, fde in enumerate(fdes[:MAX_ENTRIES]):
        if index % 2048 == 0:
            ctx.check()
        if fde.lsda_ptr is None or fde.lsda_ptr in seen:
            continue
        seen.add(fde.lsda_ptr)
        result.bump("lsdas")
        personality = _personality_name(image, fde.cie.personality, bool(fde.cie.personality_encoding & 0x80))
        if not _personality_ok(core, personality, f"{fde.lsda_ptr:#x}", result):
            continue
        window_start, window = image.window(fde.lsda_ptr)
        try:
            lsda = core.eh_frame.parse_lsda(
                window, fde.lsda_ptr - window_start, context.replace(data_addr=window_start, func_base=fde.initial_loc)
            )
        except core.ParseError as exc:
            result.error(f"LSDA {fde.lsda_ptr:#x} of {fde.initial_loc:#x}: {_where(exc, window_start)}")
            continue
        _lsda_regions(core, image, lsda, fde.initial_loc, include_cleanups, result, namer, "dwarf-lsda", personality)


def _collect_arm_ehabi(core: _Core, image: Any, ctx: CallContext, result: _Recovery, include_cleanups: bool, seen: set) -> None:
    if image.kind != "elf":
        return
    segment = image.header.find(core.elf.PT_ARM_EXIDX)
    if segment is None:
        return
    start, size = segment.vaddr, segment.memsz
    result.note(f".ARM.exidx located through PT_ARM_EXIDX at {start:#x}.")
    big = image.big_endian
    try:
        entries = core.arm_ehabi.parse_exidx(image.read(start, size), start, big_endian=big)
    except core.ParseError as exc:
        result.error(f".ARM.exidx: {_where(exc, start)}")
        return
    result.bump("arm_exidx_entries", len(entries))
    context = _encoding_context(core, image, start)
    namer = _type_namer(core, image)
    compact = 0
    if len(entries) > MAX_ENTRIES:
        ctx.mark_truncated(f"only the first {MAX_ENTRIES} of {len(entries)} .ARM.exidx entries were decoded")
    for index, entry in enumerate(entries[:MAX_ENTRIES]):
        if index % 2048 == 0:
            ctx.check()
        if entry.extab_addr is None:
            continue
        window_start, window = image.window(entry.extab_addr)
        try:
            extab = core.arm_ehabi.parse_extab_entry(window, entry.extab_addr - window_start, window_start, big_endian=big)
        except core.ParseError as exc:
            result.error(f".ARM.extab entry {entry.extab_addr:#x} of {entry.function:#x}: {_where(exc, window_start)}")
            continue
        if extab.model == "compact":
            compact += 1
            continue
        if extab.lsda_addr in seen:
            continue
        personality = image.name_at(extab.personality & ~1) if extab.personality is not None else None
        if not _personality_ok(core, personality, f"{extab.lsda_addr:#x}", result):
            continue
        seen.add(extab.lsda_addr)
        result.bump("ehabi_lsdas")
        try:
            lsda = core.eh_frame.parse_lsda(
                window, extab.lsda_addr - window_start, context.replace(data_addr=window_start, func_base=entry.function),
                ttype_target2="rel",  # R_ARM_TARGET2 is GOT-relative on hosted (Linux, Android, BSD) systems
            )  # fmt: skip
        except core.ParseError as exc:
            result.error(f"LSDA {extab.lsda_addr:#x} of {entry.function:#x} (.ARM.extab): {_where(exc, window_start)}")
            continue
        _lsda_regions(core, image, lsda, entry.function, include_cleanups, result, namer, "arm-ehabi-lsda", personality)
    if compact:
        result.bump("ehabi_compact_model_tables", compact)
        result.note(
            f"{compact} .ARM.extab entr(ies) use the compact model (__aeabi_unwind_cpp_pr1/pr2), whose ARM-defined "
            "descriptors (ARM Compiler 5) are not decoded; GCC and Clang tables are."
        )


def _has_dwarf(core: _Core, image: Any) -> bool:
    if image.kind == "pe":
        return image.section(".eh_frame") is not None
    return any(image.header.find(kind) is not None for kind in (core.elf.PT_GNU_EH_FRAME, core.elf.PT_ARM_EXIDX))


def _collect(core: _Core, image: Any, ctx: CallContext, include_cleanups: bool) -> Tuple[_Recovery, List[str]]:
    """Run every collector that applies (``bn_adapter.collect``); never raises for bad metadata."""
    result = _Recovery()
    ran: List[str] = []
    if image.kind == "pe":
        if image.arch not in ("x86_64", "aarch64", "x86"):
            raise UnsupportedBinaryError(
                f"this PE is for {image.machine}; exception-flow reads x64, ARM64 and x86 PE images"
            )
        if image.arch == "x86":
            ran.append("x86_seh_tables")
            _guard(core, result, "x86 SEH/C++ tables", lambda: _collect_pe_x86(core, image, ctx, result))
        else:
            ran.append("pe_unwind_data")
            _guard(core, result, f"{image.arch} unwind data",
                   lambda: _collect_pe_pdata(core, image, ctx, result, include_cleanups))  # fmt: skip
        for problem in image.name_problems:
            result.note(problem)
    if _has_dwarf(core, image):
        ran.append("dwarf")
        seen: set = set()
        for collector in (_collect_eh_frame, _collect_arm_ehabi):
            _guard(core, result, "DWARF unwind data",
                   lambda collector=collector: collector(core, image, ctx, result, include_cleanups, seen))  # fmt: skip
    if result.landing_pad_catches:
        result.note(
            f"{result.landing_pad_catches} DWARF catch clause(s) point at their landing pad: locating the catch block "
            "behind a pad follows the selector through the function's IL, which only the plugin inside Binary Ninja "
            "has."
        )
    if not ran:
        result.note(
            "This ELF file has no PT_GNU_EH_FRAME or PT_ARM_EXIDX program header, so no exception tables were "
            "located (this tool finds .eh_frame and .ARM.exidx through the program headers, not section headers).",
            explains=True,
        )
    result.regions = core.models.sort_regions(result.regions)
    result.stats["regions"] = len(result.regions)
    if not result.regions and ran and not result.explained:
        if result.errors:
            result.note("No protected regions were recovered; the problems say which tables could not be read.")
        else:
            result.note("No protected regions were found: the binary's exception tables describe no try blocks or handlers.")
    return result, ran


def _guard(core: _Core, result: _Recovery, label: str, run: Callable[[], Any]) -> None:
    try:
        run()
    except core.ParseError as exc:
        result.error(f"{label}: {exc}")


# ---------------------------------------------------------------------------
# output forms
# ---------------------------------------------------------------------------


def _hex_or_none(value: Optional[int]) -> Optional[str]:
    return None if value is None else hex_address(value)


def _handler_json(handler: Any) -> Dict[str, Any]:
    return {
        "address": hex_address(handler.addr),
        "kind": handler.kind,
        "type_name": handler.type_name,
        "filter": _hex_or_none(handler.filter_addr),
        "object_offset": handler.object_offset,
        "frame_offset": handler.frame_offset,
        "continuations": [hex_address(value) for value in handler.continuations],
        "spec_types": list(handler.spec_types),
        "landing_pad": _hex_or_none(handler.landing_pad),
    }


def _region_json(core: _Core, region: Any) -> Dict[str, Any]:
    return {
        "start": hex_address(region.start_addr),
        "end": hex_address(region.end_addr),
        "size": region.size,
        "function": _hex_or_none(region.function_addr),
        "source": region.source.replace("-", "_"),
        "state": region.state,
        "state_label": core.models.state_label(region.source, region.state, region.enclosing) or None,
        "enclosing": region.enclosing,
        "personality": region.personality,
        "flags": list(region.flags),
        "handlers": [_handler_json(handler) for handler in region.handlers],
        "description": region.describe(),
    }


def _summary(core: _Core, regions: Sequence[Any]) -> Dict[str, Any]:
    counts = core.recover.summarize(regions)
    by_source = {key[7:].replace("-", "_"): value for key, value in counts.items() if key.startswith("source:")}
    by_kind = {key[5:]: value for key, value in counts.items() if key.startswith("kind:")}
    return {
        "regions": len(regions),
        "by_source": by_source,
        "by_kind": by_kind,
        "funclets": len(core.recover.function_starts(regions)),
    }


def _capped(items: List[Any], limit: int, what: str, ctx: CallContext) -> List[Any]:
    if len(items) > limit:
        ctx.mark_truncated(f"only the first {limit} of {len(items)} {what} are listed")
        return items[:limit]
    return items


HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
INT_OR_NULL = {"type": ["integer", "null"]}
STR_OR_NULL = {"type": ["string", "null"]}

FORMAT_SCHEMA = {
    "type": "object",
    "required": ["container", "machine", "address_size", "big_endian", "image_base"],
    "properties": {
        "container": {"enum": ["pe", "elf"]},
        "machine": {"type": "string"},
        "address_size": {"enum": [4, 8]},
        "big_endian": {"type": "boolean"},
        "image_base": HEX,
    },
}
HANDLER_SCHEMA = {
    "type": "object",
    "required": ["address", "kind", "type_name", "filter", "object_offset", "frame_offset", "continuations",
                 "spec_types", "landing_pad"],  # fmt: skip
    "properties": {
        "address": HEX,
        "kind": {"enum": ["except", "finally", "catch", "catch_all", "cleanup", "exception_spec"]},
        "type_name": STR_OR_NULL,
        "filter": HEX_OR_NULL,
        "object_offset": INT_OR_NULL,
        "frame_offset": INT_OR_NULL,
        "continuations": {"type": "array", "maxItems": 256, "items": HEX},
        "spec_types": {"type": "array", "maxItems": 256, "items": {"type": "string"}},
        "landing_pad": HEX_OR_NULL,
    },
}
REGION_SCHEMA = {
    "type": "object",
    "required": ["start", "end", "size", "function", "source", "state", "state_label", "enclosing", "personality",
                 "flags", "handlers", "description"],  # fmt: skip
    "properties": {
        "start": HEX,
        "end": HEX,
        "size": {"type": "integer", "minimum": 0},
        "function": HEX_OR_NULL,
        "source": {"type": "string"},
        "state": INT_OR_NULL,
        "state_label": STR_OR_NULL,
        "enclosing": INT_OR_NULL,
        "personality": STR_OR_NULL,
        "flags": {"type": "array", "items": {"enum": ["approximate", "unattributed", "ehs", "noexcept"]}},
        "handlers": {"type": "array", "maxItems": MAX_HANDLERS_PER_REGION, "items": HANDLER_SCHEMA},
        "description": {"type": "string"},
    },
}


def _page_schema(items: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {"items": {"type": "array", "items": items}, "total": {"type": "integer", "minimum": 0}},
    }


ROUTINE_SCHEMA = {
    "type": "object",
    "required": ["address", "name", "resolved_name", "kind", "identified_by", "functions"],
    "properties": {
        "address": HEX,
        "name": STR_OR_NULL,
        "resolved_name": STR_OR_NULL,
        "kind": {"enum": ["seh", "cxx3", "cxx4", "gnu_seh", "gs", "unknown"]},
        "identified_by": {"enum": ["name", "callee", "structure", None]},
        "functions": {"type": "integer", "minimum": 1},
    },
}
X86_TABLE_SCHEMA = {
    "type": "object",
    "required": ["kind", "site", "table", "handler", "entries", "owner_site"],
    "properties": {
        "kind": {"enum": ["eh3", "eh4", "cxx3"]},
        "site": HEX,
        "table": HEX,
        "handler": HEX_OR_NULL,
        "entries": INT_OR_NULL,
        "owner_site": HEX_OR_NULL,
    },
}
PROBLEMS_SCHEMA = {"type": "array", "maxItems": MAX_PROBLEMS, "items": {"type": "string"}}
STATS_SCHEMA = {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}}


# ---------------------------------------------------------------------------
# exception-flow.scan
# ---------------------------------------------------------------------------


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _Core(ctx)
    image = _open_image(core, ctx)
    result, ran = _collect(core, image, ctx, args["include_cleanups"])
    regions = result.regions
    function = None
    if "function" in args:
        function = parse_address(args["function"], "function")
        regions = [region for region in regions if region.function_addr == function]
        if not regions:
            ctx.warn(f"no recovered region belongs to the function at {function:#x}")
    data = {
        "format": _format(image),
        "collectors": ran,
        "function": _hex_or_none(function),
        "stats": dict(sorted(result.stats.items())),
        "summary": _summary(core, regions),
        "handler_routines": _capped(result.routines, MAX_HANDLER_ROUTINES, "handler routines", ctx),
        "x86_tables": _capped(result.x86_tables, MAX_X86_TABLES, "x86 tables", ctx),
        "problems": list(result.errors),
        "regions": _json_page(ctx, regions, args, lambda region: _region_json(core, region)),
    }
    _mark_dropped_problems(result, ctx)
    return ToolResult(data, warnings=list(result.notes))


def _json_page(ctx: CallContext, items: Sequence[Any], args: Dict[str, Any],
               render: Callable[[Any], Dict[str, Any]]) -> Dict[str, Any]:  # fmt: skip
    """One page of ``items`` with only the requested page rendered to JSON (``total`` still counts them all)."""
    out = ctx.page(list(items), args["offset"], args["limit"])
    rendered = []
    for index, item in enumerate(out["items"]):
        if index % 1024 == 0:
            ctx.check()
        rendered.append(render(item))
    out["items"] = rendered
    return out


def _mark_dropped_problems(result: _Recovery, ctx: CallContext) -> None:
    if result.stats.get("problems", 0) > len(result.errors):
        ctx.mark_truncated(f"only the first {len(result.errors)} of {result.stats['problems']} problems are listed")


SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["format", "collectors", "function", "stats", "summary", "handler_routines", "x86_tables", "problems",
                 "regions"],  # fmt: skip
    "properties": {
        "format": FORMAT_SCHEMA,
        "collectors": {"type": "array", "maxItems": 3,
                       "items": {"enum": ["pe_unwind_data", "x86_seh_tables", "dwarf"]}},  # fmt: skip
        "function": HEX_OR_NULL,
        "stats": STATS_SCHEMA,
        "summary": {
            "type": "object",
            "required": ["regions", "by_source", "by_kind", "funclets"],
            "properties": {"regions": {"type": "integer", "minimum": 0}, "by_source": STATS_SCHEMA,
                           "by_kind": STATS_SCHEMA, "funclets": {"type": "integer", "minimum": 0}},  # fmt: skip
        },
        "handler_routines": {"type": "array", "maxItems": MAX_HANDLER_ROUTINES, "items": ROUTINE_SCHEMA},
        "x86_tables": {"type": "array", "maxItems": MAX_X86_TABLES, "items": X86_TABLE_SCHEMA},
        "problems": PROBLEMS_SCHEMA,
        "regions": _page_schema(REGION_SCHEMA),
    },
}


# ---------------------------------------------------------------------------
# exception-flow.list_runtime_functions
# ---------------------------------------------------------------------------


def _unwind_flags(info: Any) -> List[str]:
    return [name for bit, name in ((1, "ehandler"), (2, "uhandler"), (4, "chaininfo")) if info.flags & bit]


def _row_json(image: _PeImage, scan: _PdataScan, row: Dict[str, Any]) -> Dict[str, Any]:
    base = image.base
    entry = row["entry"]
    out: Dict[str, Any] = {
        "begin": hex_address(base + entry.begin),
        "end": None, "size": None,
        "entry": _hex_or_none(None if entry.entry_rva is None else base + entry.entry_rva),
        "primary": hex_address(base + row["primary"]),
        "unwind_info": None, "indirect": False, "packed": False, "version": None, "flags": [], "prolog_size": None,
        "frame_register": None, "code_slots": None, "handler": None, "handler_kind": None, "error": row["error"],
    }  # fmt: skip
    handler_rva = None
    if image.arch == "aarch64":
        packed = entry.xdata_rva is None
        xdata = row["xdata"]
        length = entry.packed_length if packed else (xdata.function_length if xdata is not None else None)
        out.update(packed=packed, unwind_info=None if packed else hex_address(base + entry.xdata_rva))
        if length is not None:
            end = base + entry.begin + length
            if end >= _ADDRESS_SPACE:
                # The image-base check leaves room for 32-bit RVAs only; an ARM64 function length on top of the
                # highest RVA can run past 2**64, which no address can express: this row's end stays unknown.
                out["size"] = length
                if out["error"] is None:
                    out["error"] = f"the function length {length:#x} runs past the end of the address space"
            else:
                out.update(end=hex_address(end), size=length)
        if xdata is not None:
            out.update(version=xdata.version, code_slots=xdata.code_words)
            if xdata.has_exception_data:
                out["flags"] = ["ehandler"]
            handler_rva = xdata.handler_rva
    else:
        out.update(end=hex_address(base + entry.end), size=entry.size, indirect=entry.is_indirect)
        target, chain = row["target"], row["chain"]
        if target is not None:
            out["unwind_info"] = hex_address(base + target.unwind_rva)
        if chain:
            first = chain[0]
            out.update(version=first.version, flags=_unwind_flags(first), prolog_size=first.prolog_size,
                       frame_register=first.frame_register, code_slots=first.count_of_codes)  # fmt: skip
            handler_rva = chain[-1].handler_rva
    if handler_rva is not None:
        out["handler"] = hex_address(base + handler_rva)
        kind = scan.kinds.get(handler_rva)
        out["handler_kind"] = kind[0].replace("-", "_") if kind else None
    return out


def _require_unwind_pe(image: Any) -> None:
    if image.arch not in ("x86_64", "aarch64"):
        raise UnsupportedBinaryError(
            f"this PE is for {image.machine}; .pdata unwind data exists only in x64 and ARM64 images "
            "(use exception-flow.scan for x86 SEH tables)"
        )


def _list_runtime_functions(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _Core(ctx)
    image = _open_image(core, ctx, pe_only=True)
    _require_unwind_pe(image)
    result = _Recovery()
    try:
        scan = _scan_pdata(core, image, ctx, result)
    except core.ParseError as exc:
        raise AnalysisError(f"the exception directory cannot be read: {_where(exc, image.base)}") from None
    directory = None
    rows: List[Dict[str, Any]] = []  # the .pdata rows; only the requested page is rendered to JSON
    if scan is None:
        ctx.warn(f"this {image.arch} PE has no exception directory and no .pdata section")
    else:
        directory = {
            "address": hex_address(image.base + scan.start),
            "size": scan.size,
            "source": "data_directory" if scan.where == "the exception data directory" else "pdata_section",
        }
        rows = scan.rows
    data = {
        "format": _format(image),
        "exception_directory": directory,
        "handler_routines": _capped(result.routines, MAX_HANDLER_ROUTINES, "handler routines", ctx),
        "problems": list(result.errors),
        "runtime_functions": _json_page(ctx, rows, args, lambda row: _row_json(image, scan, row)),
    }
    _mark_dropped_problems(result, ctx)
    return ToolResult(data, warnings=list(image.name_problems))


RUNTIME_FUNCTION_SCHEMA = {
    "type": "object",
    "required": ["begin", "end", "size", "entry", "primary", "unwind_info", "indirect", "packed", "version", "flags",
                 "prolog_size", "frame_register", "code_slots", "handler", "handler_kind", "error"],  # fmt: skip
    "properties": {
        "begin": HEX,
        "end": HEX_OR_NULL,
        "size": INT_OR_NULL,
        "entry": HEX_OR_NULL,
        "primary": HEX,
        "unwind_info": HEX_OR_NULL,
        "indirect": {"type": "boolean"},
        "packed": {"type": "boolean"},
        "version": INT_OR_NULL,
        "flags": {"type": "array", "maxItems": 3, "items": {"enum": ["ehandler", "uhandler", "chaininfo"]}},
        "prolog_size": INT_OR_NULL,
        "frame_register": STR_OR_NULL,
        "code_slots": INT_OR_NULL,
        "handler": HEX_OR_NULL,
        "handler_kind": {"enum": ["seh", "cxx3", "cxx4", "gnu_seh", "gs", "unknown", None]},
        "error": STR_OR_NULL,
    },
}
LIST_DATA_SCHEMA = {
    "type": "object",
    "required": ["format", "exception_directory", "handler_routines", "problems", "runtime_functions"],
    "properties": {
        "format": FORMAT_SCHEMA,
        "exception_directory": {
            "type": ["object", "null"],
            "required": ["address", "size", "source"],
            "properties": {"address": HEX, "size": {"type": "integer", "minimum": 0},
                           "source": {"enum": ["data_directory", "pdata_section"]}},  # fmt: skip
        },
        "handler_routines": {"type": "array", "maxItems": MAX_HANDLER_ROUTINES, "items": ROUTINE_SCHEMA},
        "problems": PROBLEMS_SCHEMA,
        "runtime_functions": _page_schema(RUNTIME_FUNCTION_SCHEMA),
    },
}


# ---------------------------------------------------------------------------
# exception-flow.parse_unwind_info
# ---------------------------------------------------------------------------


def _code_json(code: Any) -> Dict[str, Any]:
    return {
        "offset": code.code_offset,
        "operation": code.name.lower(),
        "register": code.register,
        "size": code.alloc_size,
        "stack_offset": code.stack_offset,
        "text": code.describe(),
    }


def _unwind_json(image: _PeImage, info: Any) -> Dict[str, Any]:
    base = image.base
    chained = info.chained
    return {
        "address": hex_address(base + info.offset),
        "version": info.version,
        "flags": _unwind_flags(info),
        "prolog_size": info.prolog_size,
        "frame_register": info.frame_register,
        "frame_offset": info.frame_offset,
        "codes": [_code_json(code) for code in info.unwind_codes],
        "handler": _hex_or_none(None if info.handler_rva is None else base + info.handler_rva),
        "handler_data": _hex_or_none(None if info.handler_data is None else base + info.handler_data),
        "chained_to": None if chained is None else {
            "begin": hex_address(base + chained.begin), "end": hex_address(base + chained.end),
            "unwind_info": hex_address(base + (chained.unwind_rva & ~1)),
        },
    }  # fmt: skip


def _xdata_json(image: _PeImage, xdata: Any) -> Dict[str, Any]:
    base = image.base
    return {
        "address": hex_address(base + xdata.offset),
        "function_length": xdata.function_length,
        "version": xdata.version,
        "has_exception_data": xdata.has_exception_data,
        "epilog_scopes": len(xdata.epilog_scopes),
        "code_words": xdata.code_words,
        "unwind_codes_hex": xdata.unwind_codes[:64].hex(),
        "handler": _hex_or_none(None if xdata.handler_rva is None else base + xdata.handler_rva),
        "handler_data": _hex_or_none(None if xdata.handler_data is None else base + xdata.handler_data),
    }


def _find_row(image: _PeImage, scan: Optional[_PdataScan], rva: int) -> Tuple[Optional[Dict[str, Any]], str]:
    """The ``.pdata`` row the address means: the entry itself, an UNWIND_INFO/.xdata it points to, or covered code."""
    if scan is None:
        return None, ""
    entry_size = 8 if image.arch == "aarch64" else 12
    if scan.start <= rva < scan.start + scan.size:
        slot = scan.start + (rva - scan.start) // entry_size * entry_size
        row = next((row for row in scan.rows if row["entry"].entry_rva == slot), None)
        if row is not None:
            return row, "pdata_entry"
    for row in scan.rows:
        entry = row["entry"]
        if image.arch == "aarch64":
            if entry.xdata_rva == rva:
                return row, "unwind_info"
        elif row["target"] is not None and row["target"].unwind_rva == rva:
            return row, "unwind_info"
    for row in scan.rows:
        entry = row["entry"]
        if image.arch == "aarch64":
            xdata = row["xdata"]
            length = entry.packed_length if entry.xdata_rva is None else (xdata.function_length if xdata else 0)
            if entry.begin <= rva < entry.begin + (length or 0):
                return row, "code"
        elif entry.contains(rva):
            return row, "code"
    return None, ""


def _parse_unwind_info(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _Core(ctx)
    image = _open_image(core, ctx, pe_only=True)
    _require_unwind_pe(image)
    address = parse_address(args["address"], "address")
    rva = address - image.base
    if not 0 <= rva < len(image.image):
        raise InputError(
            f"address {address:#x} is outside the image ({image.base:#x}-{image.base + len(image.image):#x}); pass a "
            "virtual address at the image base the file declares"
        )
    result = _Recovery()
    try:
        scan = _scan_pdata(core, image, ctx, result)
    except core.ParseError as exc:
        raise AnalysisError(f"the exception directory cannot be read: {_where(exc, image.base)}") from None
    row, how = _find_row(image, scan, rva)
    data: Dict[str, Any] = {
        "format": _format(image), "address": hex_address(address), "matched": how or None, "runtime_function": None,
        "unwind_chain": [], "xdata": None, "handler": None, "handler_data": None, "lines": [],
    }  # fmt: skip
    if row is None:
        where = "no .pdata entry covers" if scan is not None else "the image has no exception directory, so nothing describes"
        ctx.warn(
            f"{where} the address {address:#x}: it is a leaf function (no stack allocation, no saved registers, no "
            "handler), data, or code the unwind data does not describe"
        )
        return ToolResult(data, warnings=list(image.name_problems))
    assert scan is not None
    base = image.base
    describe = core.describe
    entry = row["entry"]
    row_json = _row_json(image, scan, row)
    data["runtime_function"] = row_json
    lines: List[str] = list(describe.describe_runtime_function(entry, base))
    handler_rva = handler_data = None
    begin = entry.begin
    if row["error"] is not None:
        lines.append(row["error"])
    elif image.arch == "aarch64":
        xdata = row["xdata"]
        if xdata is not None:
            data["xdata"] = _xdata_json(image, xdata)
            lines += describe.describe_arm64_xdata(xdata, base)
            handler_rva, handler_data = xdata.handler_rva, xdata.handler_data
    else:
        chain = row["chain"]
        data["unwind_chain"] = [_unwind_json(image, info) for info in chain[:MAX_CHAIN]]
        lines += describe.describe_unwind_chain(chain, base)
        handler_rva, handler_data = chain[-1].handler_rva, chain[-1].handler_data
        begin = row["target"].begin
    if handler_rva is not None and handler_data is not None:
        kind, identified = scan.kinds.get(handler_rva, ("unknown", "structure"))
        name = image.name_at(base + handler_rva)
        resolved = scan.resolved.get(base + handler_rva)
        data["handler"] = {
            "address": hex_address(base + handler_rva), "name": name, "resolved_name": resolved,
            "kind": kind.replace("-", "_"), "identified_by": None if kind == "unknown" else _HOW[identified],
        }  # fmt: skip
        label = name or (f"through {resolved}" if resolved else "unnamed")
        lines.append(f"handler {base + handler_rva:#x} ({label}, {kind})")
        use = _Use(begin, row["primary"], begin, handler_rva, handler_data)
        error = None
        regions: List[Any] = []
        try:
            regions, extra = _decode_use(core, image, scan, use, kind, args["include_cleanups"], result, describe=True)
            lines += extra
        except core.ParseError as exc:
            error = _where(exc, base)
            lines.append(f"handler data at {base + handler_data:#x}: {error}")
        regions = core.models.sort_regions(regions)
        data["handler_data"] = {
            "address": hex_address(base + handler_data), "kind": kind.replace("-", "_"), "error": error,
            "regions": [_region_json(core, region) for region in _capped(regions, MAX_DETAIL_REGIONS, "regions", ctx)],
        }  # fmt: skip
    data["lines"] = _capped(lines, MAX_LINES, "description lines", ctx)
    return ToolResult(data, warnings=list(image.name_problems))


CODE_SCHEMA = {
    "type": "object",
    "required": ["offset", "operation", "register", "size", "stack_offset", "text"],
    "properties": {"offset": {"type": "integer"}, "operation": {"type": "string"}, "register": STR_OR_NULL,
                   "size": INT_OR_NULL, "stack_offset": INT_OR_NULL, "text": {"type": "string"}},  # fmt: skip
}
UNWIND_SCHEMA = {
    "type": "object",
    "required": ["address", "version", "flags", "prolog_size", "frame_register", "frame_offset", "codes", "handler",
                 "handler_data", "chained_to"],  # fmt: skip
    "properties": {
        "address": dict(HEX, description="Address of this UNWIND_INFO record."),
        "version": {"type": "integer", "description": "UNWIND_INFO version (1 or 2)."},
        "flags": {"type": "array", "maxItems": 3, "items": {"enum": ["ehandler", "uhandler", "chaininfo"]},
                  "description": "UNW_FLAG_* flags set on the record."},
        "prolog_size": {"type": "integer", "description": "Size of the prolog in bytes (SizeOfProlog)."},
        "frame_register": dict(STR_OR_NULL, description="Frame-pointer register name, or null when the function uses none."),
        "frame_offset": {"type": "integer", "description": "Scaled frame-register offset in bytes (0 when there is no frame register)."},
        "codes": {"type": "array", "maxItems": 255, "items": CODE_SCHEMA},
        "handler": dict(HEX_OR_NULL, description="Address of the language-specific handler routine; null when none."),
        "handler_data": dict(HEX_OR_NULL, description="Address of the handler-specific data; null when none."),
        "chained_to": {
            "type": ["object", "null"],
            "required": ["begin", "end", "unwind_info"],
            "properties": {
                "begin": dict(HEX, description="Start address of the primary RUNTIME_FUNCTION this entry chains to."),
                "end": dict(HEX, description="End address of the primary RUNTIME_FUNCTION."),
                "unwind_info": dict(HEX, description="Address of the primary UNWIND_INFO record."),
            },
            "description": "The RUNTIME_FUNCTION this record chains to; null when the record is not chained.",
        },
    },
}
XDATA_SCHEMA = {
    "type": "object",
    "required": ["address", "function_length", "version", "has_exception_data", "epilog_scopes", "code_words",
                 "unwind_codes_hex", "handler", "handler_data"],  # fmt: skip
    "properties": {
        "address": dict(HEX, description="Address of the ARM64 .xdata record."),
        "function_length": {"type": "integer", "minimum": 0, "description": "Length of the function the record covers, in bytes."},
        "version": {"type": "integer", "minimum": 0, "description": "ARM64 .xdata format version (currently 0)."},
        "has_exception_data": {"type": "boolean", "description": "True when the record carries an exception handler."},
        "epilog_scopes": {"type": "integer", "minimum": 0, "description": "Number of epilog scopes described."},
        "code_words": {"type": "integer", "minimum": 0, "description": "Number of 32-bit unwind-code words."},
        "unwind_codes_hex": {"type": "string", "pattern": "^[0-9a-f]*$",
                             "description": "The first 64 unwind-code bytes as lower-case hex, two digits per byte."},
        "handler": dict(HEX_OR_NULL, description="Address of the exception handler routine; null when none."),
        "handler_data": dict(HEX_OR_NULL, description="Address of the handler data; null when none."),
    },
}
PARSE_DATA_SCHEMA = {
    "type": "object",
    "required": ["format", "address", "matched", "runtime_function", "unwind_chain", "xdata", "handler", "handler_data",
                 "lines"],  # fmt: skip
    "properties": {
        "format": FORMAT_SCHEMA,
        "address": HEX,
        "matched": {"enum": ["pdata_entry", "unwind_info", "code", None]},
        "runtime_function": {"anyOf": [{"type": "null"}, RUNTIME_FUNCTION_SCHEMA]},
        "unwind_chain": {"type": "array", "maxItems": MAX_CHAIN, "items": UNWIND_SCHEMA},
        "xdata": {"anyOf": [{"type": "null"}, XDATA_SCHEMA]},
        "handler": {
            "type": ["object", "null"],
            "required": ["address", "name", "resolved_name", "kind", "identified_by"],
            "properties": {
                "address": dict(HEX, description="Address of the handler routine."),
                "name": dict(STR_OR_NULL, description="The routine's own name from the import/export tables; null when unnamed."),
                "resolved_name": dict(STR_OR_NULL, description="Name found behind an import thunk, when the routine itself is unnamed; else null."),
                "kind": ROUTINE_SCHEMA["properties"]["kind"],
                "identified_by": ROUTINE_SCHEMA["properties"]["identified_by"],
            },
        },
        "handler_data": {
            "type": ["object", "null"],
            "required": ["address", "kind", "error", "regions"],
            "properties": {
                "address": dict(HEX, description="Address of the handler-specific data that was decoded."),
                "kind": ROUTINE_SCHEMA["properties"]["kind"],
                "error": dict(STR_OR_NULL, description="Why the handler data could not be decoded; null on success."),
                "regions": {"type": "array", "maxItems": MAX_DETAIL_REGIONS, "items": REGION_SCHEMA,
                            "description": "Protected regions recovered from the handler data."},
            },
        },
        "lines": {"type": "array", "maxItems": MAX_LINES, "items": {"type": "string"}},
    },
}


# ---------------------------------------------------------------------------
# exception-flow.find_state_ranges (bn_analysis)
# ---------------------------------------------------------------------------


def _signed32(value: int) -> int:
    return value - (1 << 32) if value & 0x80000000 and value < (1 << 32) else value


def _blocks(core: _Core, analysis: Dict[str, Any], ctx: CallContext) -> Tuple[List[Any], List[Dict[str, Any]], List[int], int]:
    """The supplied basic blocks as ``core.flow.Block`` values with their decoded EH state stores."""
    flow = core.flow
    values: Dict[Tuple[int, str], int] = {}
    for index, item in enumerate(analysis.get("register_values", [])):
        where = f"analysis.register_values[{index}]"
        values[(parse_address(item["address"], f"{where}.address"), item["register"])] = _signed32(item["value"])
    blocks = []
    stores: List[Dict[str, Any]] = []
    unresolved: List[int] = []
    starts: set = set()
    dangling = 0
    for index, item in enumerate(analysis["blocks"]):
        if index % 256 == 0:
            ctx.check()
        where = f"analysis.blocks[{index}]"
        start = parse_address(item["start"], f"{where}.start")
        end = parse_address(item["end"], f"{where}.end")
        if end <= start:
            raise InputError(f"{where} ends at {end:#x}, not after its start {start:#x}")
        if start in starts:
            raise InputError(f"{where}: two supplied blocks start at {start:#x}")
        starts.add(start)
        code = parse_hex_bytes(item["bytes_hex"], f"{where}.bytes_hex")
        if len(code) != end - start:
            raise InputError(f"{where}.bytes_hex holds {len(code)} bytes but the block spans {end - start} ({start:#x}-{end:#x})")
        addresses = [parse_address(value, f"{where}.instructions") for value in item["instructions"]]
        if addresses[0] != start or any(b <= a for a, b in zip(addresses, addresses[1:])) or addresses[-1] >= end:
            raise InputError(
                f"{where}.instructions must start at the block start {start:#x}, ascend strictly and stay below its "
                f"end {end:#x}"
            )
        found = []
        for position, address in enumerate(addresses):
            length = (addresses[position + 1] if position + 1 < len(addresses) else end) - address
            decoded = flow.decode_state_store(code[address - start : address - start + length])
            if decoded is None:
                continue
            how, value = decoded
            if how == "reg":
                known = values.get((address, str(value)))
                if known is None:
                    unresolved.append(address)
                    continue
                value = known
            found.append(flow.StateStore(address, length, int(value)))
            stores.append({"address": hex_address(address), "length": length, "state": int(value),
                           "source": "immediate" if how == "imm" else "register"})  # fmt: skip
        successors = tuple(parse_address(value, f"{where}.successors") for value in item["successors"])
        blocks.append(flow.Block(start, end, successors, tuple(found)))
    for block in blocks:
        dangling += sum(1 for successor in block.successors if successor not in starts)
    return blocks, stores, unresolved, dangling


def _table_regions(core: _Core, ctx: CallContext, args: Dict[str, Any], function: int, blocks: List[Any],
                   runs: List[Tuple[int, int, int]]) -> Tuple[Dict[str, Any], List[Any]]:  # fmt: skip
    """Read the x86 table at ``table`` from ``path`` and turn it into regions with the state runs."""
    kind = args["table_kind"]
    table = parse_address(args["table"], "table")
    image = _open_image(core, ctx, pe_only=True)
    if image.arch != "x86":
        raise UnsupportedBinaryError(
            f"this PE is for {image.machine}; EH3/EH4 scope tables and x86 FuncInfo state stores exist only in x86 "
            "images (x64 and ARM64 tables carry their own ranges: use exception-flow.scan)"
        )
    position = table - image.base
    if not 0 <= position < len(image.image):
        raise InputError(f"table {table:#x} is outside the image ({image.base:#x}-{image.base + len(image.image):#x})")
    bounds = (min(block.start for block in blocks), max(block.end for block in blocks))
    seh = core.seh_x86
    recover = core.recover
    try:
        if kind == "funcinfo":
            info = core.cxx_eh.parse_funcinfo(image.image, position, x64=False, base=image.base)
            lines = core.describe.describe_funcinfo(info, 0, image.base)
            regions = recover.regions_from_funcinfo(
                info, image_base=0, function_addr=function, function_range=bounds, state_runs=runs,
                type_namer=_msvc_type_namer(core),
            )  # fmt: skip
            if args["include_cleanups"]:
                regions += recover.regions_from_unwind_map(
                    info, image_base=0, function_addr=function, function_range=bounds, state_runs=runs
                )
            count = len(info.try_blocks)
        else:
            if kind == "eh4":
                parsed = seh.parse_eh4_scopetable(image.image, position, is_code=image.is_code)
                entries, header = parsed.entries, parsed.header
            else:
                entries, header = seh.parse_scopetable3(image.image, position, is_code=image.is_code), None
            if not entries:
                raise InputError(f"no plausible {kind.upper()} scope table entries at {table:#x}")
            levels = [state for _, _, state in runs if state >= 0]
            if levels and max(levels) + 1 != len(entries):  # the highest level stored settles the length
                wanted = max(levels) + 1
                if wanted < len(entries):
                    entries = entries[:wanted]
                else:
                    try:
                        if kind == "eh4":
                            entries = seh.parse_eh4_scopetable(image.image, position, count=wanted, is_code=image.is_code).entries
                        else:
                            entries = seh.parse_scopetable3(image.image, position, count=wanted, is_code=image.is_code)
                    except core.ParseError:
                        pass
            lines = core.describe.describe_scope_entries(entries, header)
            source = "x86-eh4" if kind == "eh4" else "x86-eh3"
            regions = recover.regions_from_scope_entries(entries, bounds[0], bounds[1], source, runs=runs, function_addr=function)
            count = len(entries)
    except core.ParseError as exc:
        raise InputError(f"no valid {kind} table at {table:#x}: {_where(exc, image.base)}") from None
    approximate = sum(1 for region in regions if region.approximate)
    if approximate:
        ctx.warn(
            f"{approximate} region(s) cover the whole supplied function: the code never enters their state in the "
            "supplied blocks (or stores no state), so their exact range is unknown"
        )
    described = {"address": hex_address(table), "kind": kind, "entries": count,
                 "lines": _capped(list(lines), MAX_LINES, "table description lines", ctx)}  # fmt: skip
    return described, core.models.sort_regions(regions)


def _find_state_ranges(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _Core(ctx)
    analysis = args["analysis"]
    if ("table" in args) != ("table_kind" in args):
        raise InputError("table and table_kind go together: give both (and path) or neither")
    if "table" in args and "path" not in args:
        raise InputError("table needs path: the x86 PE file the table is read from")
    if "path" in args and "table" not in args:
        ctx.warn("path is only used to read a table; without table and table_kind it was not needed")
    function = parse_address(analysis["function"], "analysis.function")
    blocks, stores, unresolved, dangling = _blocks(core, analysis, ctx)
    if function not in {block.start for block in blocks}:
        raise InputError(
            f"analysis.function {function:#x} is not the start of any supplied block; include the entry block"
        )
    if "initial_state" in args:
        initial = args["initial_state"]
    else:
        initial = -2 if args.get("table_kind") == "eh4" else -1
    if dangling:
        ctx.warn(f"{dangling} successor edge(s) lead to addresses that are not supplied blocks; they were not followed")
    if unresolved:
        ctx.warn(
            f"{len(unresolved)} register store(s) to [ebp-4] have no supplied register value (register_values from "
            "bn_possible_values); they were skipped, so the state after them is taken from earlier stores"
        )
    if stores:
        runs = core.flow.propagate_states(blocks, function, initial)
    else:
        runs = []
        ctx.warn("no supplied instruction stores the EH state at [ebp-4], so no state ranges can be computed")
    table = None
    regions: List[Any] = []
    if "table" in args:
        table, regions = _table_regions(core, ctx, args, function, blocks, runs)
    run_items = [{"start": hex_address(lo), "end": hex_address(hi), "state": state} for lo, hi, state in runs]
    data = {
        "function": hex_address(function),
        "initial_state": initial,
        "blocks": len(blocks),
        "stores": _capped(stores, MAX_STORES, "state stores", ctx),
        "unresolved_register_stores": [hex_address(value) for value in _capped(unresolved, MAX_UNRESOLVED, "unresolved register stores", ctx)],
        "state_runs": ctx.page(run_items, args["offset"], args["limit"]),
        "table": table,
        "regions": [_region_json(core, region) for region in _capped(regions, MAX_DETAIL_REGIONS, "regions", ctx)],
    }  # fmt: skip
    return ToolResult(data)


STATE_ANALYSIS_SCHEMA = object_schema(
    {
        "function": address_schema(
            "Start address of the x86 function: its entry basic block (function_at or bn_functions)."
        ),
        "blocks": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_BLOCKS,
            "description": "Every basic block of the function at disassembly level. From bn_cfg (level disasm): each "
            "block's start and end and the targets of its outgoing edges; the start address of each of its "
            "instructions from fetch_disassembly (or the bn_cfg block listing); its bytes from bn_bytes_at "
            "(at most 256 bytes per call: concatenate the reads of [start, end)).",
            "items": object_schema(
                {
                    "start": address_schema("Address of the block's first instruction."),
                    "end": address_schema("Address just past the block's last instruction."),
                    "successors": {
                        "type": "array",
                        "maxItems": MAX_SUCCESSORS,
                        "items": address_schema("Start address of a successor block."),
                        "description": "Start addresses of the blocks the block's outgoing edges lead to (bn_cfg edges).",
                    },
                    "instructions": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_BLOCK_INSTRUCTIONS,
                        "items": address_schema("Start address of an instruction."),
                        "description": "Start address of every instruction of the block, in order, the first being "
                        "the block start.",
                    },
                    "bytes_hex": hex_bytes_schema(
                        "The block's bytes from start to end (bn_bytes_at), two hex digits per byte.", MAX_BLOCK_BYTES
                    ),
                },
                ["start", "end", "successors", "instructions", "bytes_hex"],
            ),
        },
        "register_values": {
            "type": "array",
            "maxItems": MAX_REGISTER_VALUES,
            "description": "Optional constant values of the registers stored by 'mov [ebp-4], reg' instructions: for "
            "each such instruction, bn_possible_values at its address with operand reg:<name> (a single constant "
            "value only). Stores without a value are skipped.",
            "items": object_schema(
                {
                    "address": address_schema("Address of the 'mov [ebp-4], reg' instruction."),
                    "register": {"type": "string", "enum": list(_REGISTERS), "description": "The stored 32-bit register."},
                    "value": {"type": "integer", "minimum": -(1 << 31), "maximum": (1 << 32) - 1,
                              "description": "Its constant value at that instruction."},  # fmt: skip
                },
                ["address", "register", "value"],
            ),
        },
    },
    ["function", "blocks"],
    description="The function's control flow and instruction bytes, obtained from Binary Ninja.",
)

STATE_DATA_SCHEMA = {
    "type": "object",
    "required": ["function", "initial_state", "blocks", "stores", "unresolved_register_stores", "state_runs", "table",
                 "regions"],  # fmt: skip
    "properties": {
        "function": HEX,
        "initial_state": {"type": "integer"},
        "blocks": {"type": "integer", "minimum": 1},
        "stores": {
            "type": "array",
            "maxItems": MAX_STORES,
            "items": {"type": "object", "required": ["address", "length", "state", "source"],
                      "properties": {"address": dict(HEX, description="Address of the 'mov [ebp-4], ...' store."),
                                     "length": {"type": "integer", "minimum": 0,
                                                "description": "Length of the storing instruction in bytes."},
                                     "state": {"type": "integer", "description": "EH state value written to [ebp-4]."},
                                     "source": {"enum": ["immediate", "register"],
                                                "description": "Whether the stored value is an immediate or came from "
                                                "a register (resolved from the supplied register_values)."}}},  # fmt: skip
        },
        "unresolved_register_stores": {"type": "array", "maxItems": MAX_UNRESOLVED, "items": HEX},
        "state_runs": _page_schema({"type": "object", "required": ["start", "end", "state"],
                                    "properties": {"start": HEX, "end": HEX, "state": {"type": "integer"}}}),  # fmt: skip
        "table": {
            "type": ["object", "null"],
            "required": ["address", "kind", "entries", "lines"],
            "properties": {"address": dict(HEX, description="Virtual address of the table that was read."),
                           "kind": {"enum": ["eh3", "eh4", "funcinfo"],
                                    "description": "Kind of table read: an EH3 or EH4 scope table, or a C++ FuncInfo."},
                           "entries": {"type": "integer", "minimum": 0,
                                       "description": "Number of scope-table entries, or try blocks for a FuncInfo."},
                           "lines": {"type": "array", "maxItems": MAX_LINES, "items": {"type": "string"},
                                     "description": "The plugin's textual description of the table."}},  # fmt: skip
        },
        "regions": {"type": "array", "maxItems": MAX_DETAIL_REGIONS, "items": REGION_SCHEMA},
    },
}


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

_INCLUDE_CLEANUPS = {
    "type": "boolean",
    "default": False,
    "description": "Also report cleanup regions: MSVC unwind actions (destructors, unwind funclets) and DWARF "
    "cleanup-only landing pads (the plugin's Include Cleanups option; default false).",
}

TOOLS = [
    define_tool(
        name="exception-flow.scan",
        title="Recover exception handlers from a binary",
        description=(
            "Recover the exception-handling regions a binary declares: protected address ranges with their "
            "__except/__finally handlers, C++ catch clauses (types, catch-object offsets, continuations) and "
            "exception specifications. Reads PE x64/ARM64 unwind data (C scope tables, MSVC FuncInfo/FuncInfo4, "
            "MinGW GCC LSDAs), x86 SEH scope tables and FuncInfo (unattributed: x86 tables have no ranges), and the "
            "DWARF .eh_frame LSDAs and ARM EHABI tables of ELF files. Returns per-source statistics, the classified "
            "handler routines, a page of regions and the problems met."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "include_cleanups": dict(_INCLUDE_CLEANUPS),
                "function": address_schema("Only return the regions owned by the function starting here (optional)."),
                "offset": offset_schema("Index of the first region to return."),
                "limit": limit_schema(100, 1000, "Most regions to return (default 100)."),
            },
            ["path"],
        ),
        impl=_scan,
        data_schema=SCAN_DATA_SCHEMA,
    ),
    define_tool(
        name="exception-flow.list_runtime_functions",
        title="List the runtime functions of a PE",
        description=(
            "List the RUNTIME_FUNCTION (.pdata) entries of a PE x64 or ARM64 image with their decoded unwind "
            "information: range, owning (primary) function of chained entries, UNWIND_INFO/.xdata location, "
            "version, flags, prolog size, frame register and the language handler with its classified kind "
            "(seh, cxx3, cxx4, gnu_seh, gs). Returns a page of entries."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "offset": offset_schema("Index of the first runtime function to return."),
                "limit": limit_schema(100, 2000, "Most runtime functions to return (default 100)."),
            },
            ["path"],
        ),
        impl=_list_runtime_functions,
        data_schema=LIST_DATA_SCHEMA,
    ),
    define_tool(
        name="exception-flow.parse_unwind_info",
        title="Decode the exception metadata at an address",
        description=(
            "Decode the exception metadata of one PE x64/ARM64 function: the .pdata entry covering the address (or "
            "the entry or UNWIND_INFO/.xdata at it), the unwind chain with every unwind operation, the handler "
            "routine and its decoded handler data (scope records, FuncInfo/FuncInfo4 or GCC LSDA) as regions, plus "
            "the plugin's textual description. An address no entry covers is answered with matched null."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "address": address_schema(
                    "Virtual address (at the image base the file declares): code of the function, its .pdata entry, "
                    "or its UNWIND_INFO/.xdata record."
                ),
                "include_cleanups": dict(_INCLUDE_CLEANUPS),
            },
            ["path", "address"],
        ),
        impl=_parse_unwind_info,
        data_schema=PARSE_DATA_SCHEMA,
    ),
    define_tool(
        name="exception-flow.find_state_ranges",
        title="Find the x86 EH state ranges of a function",
        description=(
            "Follow the stores to an x86 function's EH state variable at [ebp-4] (the SEH try level or the C++ "
            "state) across its supplied basic blocks and return the address runs in which each state is active. "
            "With path, table and table_kind (an EH3/EH4 scope table or FuncInfo address, as exception-flow.scan "
            "lists in x86_tables), also read that table from the PE file and return its regions with exact ranges."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_cfg", "fetch_disassembly", "bn_bytes_at", "bn_possible_values", "function_at"],
        input_schema=object_schema(
            {
                "analysis": STATE_ANALYSIS_SCHEMA,
                "initial_state": {
                    "type": "integer",
                    "minimum": -2,
                    "maximum": 0x7FFFFFFF,
                    "description": "State on function entry; default -2 for an EH4 table, else -1.",
                },
                "path": dict(
                    PATH_SCHEMA,
                    description="Optional: absolute path of the x86 PE file the table is read from (required with table).",
                ),
                "table": address_schema("Optional: virtual address of the function's scope table or FuncInfo."),
                "table_kind": {"type": "string", "enum": ["eh3", "eh4", "funcinfo"],
                               "description": "Kind of table: eh3, eh4 or funcinfo (required with table)."},  # fmt: skip
                "include_cleanups": dict(_INCLUDE_CLEANUPS),
                "offset": offset_schema("Index of the first state run to return."),
                "limit": limit_schema(200, 2000, "Most state runs to return (default 200)."),
            },
            ["analysis"],
        ),
        impl=_find_state_ranges,
        data_schema=STATE_DATA_SCHEMA,
    ),
]
