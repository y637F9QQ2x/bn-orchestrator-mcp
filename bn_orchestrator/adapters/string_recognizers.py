"""Adapter for the string-recognizers plugin (String Recognizers).

Six tools read the file themselves (``raw_bytes``) or take bytes in their
arguments (``none``) and one takes Binary Ninja analysis (``bn_analysis``):

* ``scan`` -- the plugin's "Scan View": every structured string (Delphi /
  Free Pascal literals and RTTI names, ``UNICODE_STRING`` / ``ANSI_STRING``,
  BSTR, ShortString, length-prefixed chains, ``std::string``) plus the
  ``RT_STRING`` tables of a PE image.
* ``identify_string`` -- "Recognize String at Address": every layout that
  matches the bytes at one address, and the string a pointer stored there
  refers to.
* ``resolve_pointers`` -- the decompiler string recognizer: the string a
  constant pointer value refers to.
* ``list_string_tables`` -- the ``RT_STRING`` resources of a PE image with
  their IDs and languages, and the ANSI code page the resources imply.
* ``decode_range`` / ``decode_bytes`` -- "Decode Selection" (with given or
  auto-detected operations) over file bytes or caller-supplied bytes.
* ``find_stack_strings`` -- "Recover Stack Strings": strings assembled from
  the constant stack stores of functions, which the caller reads from
  Binary Ninja's MLIL.  Nothing here lifts or disassembles code.

A PE file is mapped the way a loader maps it (and Binary Ninja's PE view
does): the headers at ``ImageBase`` and every section at ``ImageBase + RVA``,
so that the virtual addresses stored in the file (``UNICODE_STRING.Buffer``,
Delphi VMT pointers) resolve exactly as they do inside Binary Ninja.  Any
other file is mapped flat at ``base`` (default 0: addresses are file offsets).
"""

from __future__ import annotations

import json
import struct
from bisect import bisect_right
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ..envelope import MAX_SAFE_INTEGER
from ..errors import AnalysisError, InputError, LimitExceededError, UnsupportedBinaryError
from .base import (
    BN_ANALYSIS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    SAFE_INTEGER,
    CallContext,
    ToolResult,
    address_schema,
    bytes_preview,
    define_tool,
    hex_address,
    hex_bytes_schema,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
    parse_hex_bytes,
)

PLUGIN_ID = "string-recognizers"
PACKAGE = "string_recognizers"

#: Formats a scan accepts: everything with bytes (an empty file has nothing to recognize).
_SCANNABLE = ("pe", "mz", "elf", "macho", "macho_fat", "raw")
#: Bytes scanned per window and the overlap in front of it (bn_adapter.CHUNK_BYTES / _WINDOW_PREFIX).
CHUNK_BYTES = 4 * 1024 * 1024
_WINDOW_PREFIX = 32
#: Offsets in front of an address tried by "Recognize String at Address" (bn_adapter._RECOGNIZE_PREFIXES).
_RECOGNIZE_PREFIXES = (32, 24, 16, 12, 8, 4, 0)
#: Largest single read through the image (string_recognizers.core.reader.MAX_READ_BYTES).
_MAX_READ = 16 * 1024 * 1024
_MAX_ADDRESS = (1 << 64) - 1
#: Zero-filled (uninitialized) section tails are scanned only this far: they hold no file bytes.
_ZERO_TAIL = 64
#: Most section headers mapped from one PE file (the Windows loader accepts 96).
MAX_PE_SECTIONS = 1024
#: Largest byte range one decode call reads (plugin.MAX_SELECTION).
MAX_SELECTION = 1 << 20
#: Longest string value placed in a result; longer values are cut and flagged.
MAX_VALUE_CHARS = 2048
#: Largest max_string_bytes accepted (the plugin allows 16 MiB; 1 MiB keeps one call's windows small).
MAX_STRING_BYTES = 1 << 20
#: Results a scan keeps before it reports the result list as capped (ScanConfig.max_results).
MAX_RESULTS = 100_000
#: Interpretations kept per pointer in resolve_pointers, and per address in identify_string.
MAX_POINTER_STRINGS = 16
MAX_INTERPRETATIONS = 128
MAX_POINTERS = 256
#: Bounds of the supplied stack-store data (stackstring.MAX_WRITES caps the total).
MAX_FUNCTIONS = 256
MAX_WRITES_PER_FUNCTION = 4096
MAX_TOTAL_WRITES = 65536
MAX_DECODINGS_PER_FUNCTION = 256
#: Auto-detection work one find_stack_strings call may do.  stackstring.guess_decoding costs a fixed share per
#: stack block (about as much as ranking 64 bytes) plus the bytes it samples (GUESS_SAMPLE_BYTES at most), so
#: one function at the schema limits (4096 separate blocks) would take minutes.  Functions beyond the budget
#: are recovered without auto-detection and reported as such.
MAX_AUTO_DECODE_COST = 128 * 1024
_AUTO_BLOCK_COST = 64
MAX_TRANSLATIONS = 64
#: Share of the server's response limit (max_response_bytes) one page of results may fill; items that do not fit
#: are left for the next page (truncated, next_offset) instead of failing the whole call.
PAGE_BUDGET_SHARE = 0.75
_FPC_VERSION_PREFIXES = (b"FPC 2.", b"FPC 3.", b"FPC 4.")
_MAX_FPC_PROBES = 64
_HEX_DETAILS = frozenset({"buffer", "proxy", "origin"})
_MAX_DETAIL_TEXT = 256

KINDS = ("delphi", "delphi_rtti", "delphi_heap", "windows_structs", "bstr", "short_strings", "prefixed_chains",
         "string_tables", "std_strings")
#: The plugin's default scan: Delphi literals and RTTI names, UNICODE_STRING / ANSI_STRING, PE string tables.
DEFAULT_KINDS = ["delphi", "delphi_rtti", "windows_structs", "string_tables"]
_SCAN_FLAGS = {"delphi": "delphi", "delphi_rtti": "delphi_rtti", "delphi_heap": "delphi_heap",
               "windows_structs": "windows_structs", "bstr": "bstr", "short_strings": "short_strings",
               "prefixed_chains": "prefixed_chains", "std_strings": "std_strings"}
STD_COMPILERS = ("auto", "msvc", "msvc-debug", "libstdc++", "libc++", "libc++-alt")
STD_CHAR_TYPES = ("char+wchar_t", "char", "wchar_t", "all")
_FORMAT_COMPILERS = {"pe": "msvc", "mz": "msvc", "elf": "libstdc++", "macho": "libc++", "macho_fat": "libc++"}

_IMAGE_READ = 0x40000000  # IMAGE_SCN_MEM_READ
_IMAGE_EXECUTE = 0x20000000  # IMAGE_SCN_MEM_EXECUTE


# ---------------------------------------------------------------------------
# the mapped file (a core ``Memory``)
# ---------------------------------------------------------------------------

class _Segment:
    __slots__ = ("name", "start", "end", "file_offset", "file_size", "readable", "executable")

    def __init__(self, name: Optional[str], start: int, end: int, file_offset: int, file_size: int,
                 readable: bool, executable: bool) -> None:
        self.name = name
        self.start = start
        self.end = end
        self.file_offset = file_offset
        self.file_size = file_size  # bytes backed by the file; the rest of the segment reads as zeros
        self.readable = readable
        self.executable = executable


class _Image:
    """The file as an address space: ``read`` follows the core's ``Memory`` protocol (stops at a gap)."""

    def __init__(self, data: bytes, mode: str, base: int, segments: List[_Segment], ptrsize: int) -> None:
        self.data = data
        self.mode = mode
        self.base = base
        self.segments = sorted(segments, key=lambda item: item.start)
        self._starts = [item.start for item in self.segments]
        self.ptrsize = ptrsize
        self.start = self.segments[0].start if self.segments else base
        self.end = max((item.end for item in self.segments), default=base)

    def segment_at(self, address: int) -> Optional[_Segment]:
        index = bisect_right(self._starts, address) - 1
        if index >= 0 and address < self.segments[index].end:
            return self.segments[index]
        return None

    def read(self, address: int, length: int) -> bytes:
        if length <= 0 or address < 0:
            return b""
        remaining = min(length, _MAX_READ)
        chunks: List[bytes] = []
        while remaining > 0:
            segment = self.segment_at(address)
            if segment is None:
                break
            count = min(remaining, segment.end - address)
            relative = address - segment.start
            backed = max(0, min(count, segment.file_size - relative))
            if backed:
                low = segment.file_offset + relative
                chunks.append(self.data[low:low + backed])
            if count > backed:
                chunks.append(bytes(count - backed))
            address += count
            remaining -= count
        return b"".join(chunks)

    def file_offset(self, address: int) -> Optional[int]:
        segment = self.segment_at(address)
        if segment is None or address - segment.start >= segment.file_size:
            return None
        return segment.file_offset + address - segment.start

    def address_of(self, file_offset: int) -> Optional[int]:
        for segment in self.segments:
            if segment.file_offset <= file_offset < segment.file_offset + segment.file_size:
                return segment.start + file_offset - segment.file_offset
        return None

    def summary(self) -> Dict[str, Any]:
        return {"mode": self.mode, "base": hex_address(self.base), "end": hex_address(self.end)}


def _u(data: bytes, offset: int, fmt: str, what: str) -> int:
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        raise AnalysisError(f"the PE headers are truncated: the {what} at file offset {offset:#x} lies outside "
                            f"the {len(data)}-byte file")
    return struct.unpack_from(fmt, data, offset)[0]


def _map_pe(data: bytes, warn: Callable[[str], None]) -> _Image:
    """Map a PE file like a loader: headers at ImageBase, each section at ImageBase + VirtualAddress."""
    size = len(data)
    e_lfanew = _u(data, 0x3C, "<I", "e_lfanew field")
    if _u(data, e_lfanew, "<I", "PE signature") != 0x00004550:
        raise AnalysisError("the PE signature is missing at e_lfanew")
    coff = e_lfanew + 4
    sections = _u(data, coff + 2, "<H", "NumberOfSections field")
    optional_size = _u(data, coff + 16, "<H", "SizeOfOptionalHeader field")
    optional = coff + 20
    magic = _u(data, optional, "<H", "optional header magic")
    if magic == 0x10B:
        ptrsize, image_base = 4, _u(data, optional + 28, "<I", "ImageBase field")
    elif magic == 0x20B:
        ptrsize, image_base = 8, _u(data, optional + 24, "<Q", "ImageBase field")
    else:
        raise AnalysisError(f"the optional header magic {magic:#x} is neither PE32 (0x10b) nor PE32+ (0x20b)")
    file_alignment = _u(data, optional + 36, "<I", "FileAlignment field")
    size_of_image = _u(data, optional + 56, "<I", "SizeOfImage field")
    size_of_headers = _u(data, optional + 60, "<I", "SizeOfHeaders field")
    if image_base + max(size_of_image, 1 << 33) > _MAX_ADDRESS:  # RVA and VirtualSize are 32-bit each
        raise AnalysisError(f"the ImageBase {image_base:#x} leaves no room for the image in a 64-bit address space")
    table = optional + optional_size
    count = sections
    if count > MAX_PE_SECTIONS:
        warn(f"the PE header declares {sections} sections; only the first {MAX_PE_SECTIONS} are mapped")
        count = MAX_PE_SECTIONS
    available = max(0, (size - table) // 40) if table <= size else 0
    if count > available:
        warn(f"the section table is truncated: only {available} of {sections} section headers are in the file")
        count = available
    header_bytes = min(size_of_headers or size, size)
    headers = _Segment("headers", image_base, image_base + header_bytes, 0, header_bytes, True, False)
    mapped: List[_Segment] = []
    for index in range(count):
        entry = table + 40 * index
        name = data[entry:entry + 8].split(b"\x00", 1)[0].decode("utf-8", "replace") or None
        virtual_size, rva, raw_size, raw_pointer = struct.unpack_from("<IIII", data, entry + 8)
        flags = struct.unpack_from("<I", data, entry + 36)[0]
        span = virtual_size or raw_size
        if not span:
            continue
        if file_alignment >= 0x200:
            raw_pointer &= ~0x1FF  # the loader rounds PointerToRawData down to a 512-byte boundary
        backed = min(raw_size, span)
        present = max(0, min(backed, size - raw_pointer))
        if present < backed:
            warn(f"section {name or index} is cut short by the end of the file: {backed - present} of its "
                 f"{backed} raw bytes are missing (a truncated file); they read as zeros")
        start = image_base + rva
        mapped.append(_Segment(name or f"#{index}", start, start + span, raw_pointer, present,
                               bool(flags & _IMAGE_READ), bool(flags & _IMAGE_EXECUTE)))
    if not mapped:
        warn("the image has no mappable sections; only its headers are mapped")
    mapped.sort(key=lambda item: item.start)
    if mapped and headers.start < mapped[0].start < headers.end:  # SizeOfHeaders reaching into the first section
        headers.end = mapped[0].start
        headers.file_size = headers.end - headers.start
    segments = [headers]
    for segment in mapped:
        previous_end = segments[-1].end
        if segment.start < previous_end:
            shift = previous_end - segment.start
            if segment.end <= previous_end:
                warn(f"section {segment.name} lies inside an earlier section or the headers; it is not mapped")
                continue
            warn(f"section {segment.name} overlaps the mapping before it; its first {shift} bytes are not mapped")
            segment.start = previous_end
            segment.file_offset += min(shift, segment.file_size)
            segment.file_size = max(0, segment.file_size - shift)
        segments.append(segment)
    return _Image(data, "image", image_base, segments, ptrsize)


def _map_flat(data: bytes, base: int) -> _Image:
    if base + max(len(data), 1) > _MAX_ADDRESS:
        raise InputError(f"base {base:#x} leaves no room for the {len(data)}-byte file in a 64-bit address space")
    return _Image(data, "file", base, [_Segment(None, base, base + max(len(data), 1), 0, len(data), True, False)], 8)


def _open_image(args: Dict[str, Any], ctx: CallContext) -> _Image:
    """The file named by ``path``, mapped as the ``mapping`` argument asks."""
    binary = ctx.binary
    binary.require_format(*_SCANNABLE)
    mapping = args.get("mapping", "auto")
    is_pe = binary.format == "pe"
    if mapping == "image" or (mapping == "auto" and is_pe):
        if not is_pe:
            raise UnsupportedBinaryError(
                f"{binary.name} is {binary.format!r} data; mapping 'image' needs a PE file (use mapping 'file')",
                details={"format": binary.format, "supported": ["pe"]},
            )
        image = _map_pe(binary.data, ctx.warn)
        if "base" in args:
            ctx.warn("base applies only to mapping 'file'; the PE image is mapped at its ImageBase")
        return image
    image = _map_flat(binary.data, parse_address(args.get("base", 0), "base"))
    bits = binary.format_details.get("bits")
    image.ptrsize = 4 if bits == 32 else 8
    return image


def _byteorder(ctx: CallContext) -> str:
    return "big" if ctx.binary.format_details.get("endian") == "big" else "little"


def _target(args: Dict[str, Any], image: _Image) -> int:
    """The address named by exactly one of ``address`` and ``file_offset``; it must be mapped."""
    if ("address" in args) == ("file_offset" in args):
        raise InputError("pass exactly one of address and file_offset")
    if "address" in args:
        address = parse_address(args["address"], "address")
    else:
        found = image.address_of(args["file_offset"])
        if found is None:
            raise InputError(f"file offset {args['file_offset']:#x} is not part of the mapped file "
                             "(outside the file, or in bytes no header or section maps)")
        address = found
    if image.segment_at(address) is None:
        raise InputError(f"address {address:#x} is not mapped; the {image.mode} mapping spans "
                         f"{image.start:#x}..{image.end:#x} (see the segments of string-recognizers.scan)")
    return address


# ---------------------------------------------------------------------------
# configuration (plugin.Options.scan_config without Binary Ninja)
# ---------------------------------------------------------------------------

def _detect_fpc(data: bytes) -> bool:
    """bn_adapter.detect_free_pascal without symbols: an ``FPC x.y`` version string in the file."""
    position = data.find(b"FPC ")
    for _ in range(_MAX_FPC_PROBES):
        if position < 0:
            return False
        if data[position:position + 6] in _FPC_VERSION_PREFIXES:
            return True
        position = data.find(b"FPC ", position + 1)
    return False


def _config(args: Dict[str, Any], ctx: CallContext, image: _Image,
            kinds: Sequence[str] = ()) -> Tuple[Any, Dict[str, Any]]:
    """A ScanConfig built the way plugin.Options.scan_config builds it, and the settings used."""
    scanner = ctx.import_core(PLUGIN_ID, PACKAGE, "scanner")
    encodings = ctx.import_core(PLUGIN_ID, PACKAGE, "encodings")
    codepage = ctx.import_core(PLUGIN_ID, PACKAGE, "codepage")
    binary = ctx.binary
    windows = binary.format == "pe"
    ptrsize = args.get("pointer_size", image.ptrsize)
    byteorder = _byteorder(ctx)
    requested = args.get("ansi_codepage")
    if requested is not None:
        ansi = requested
        encoding = encodings.codepage_encoding(ansi)
        if encoding is None or encodings.code_unit_size(encoding) != 1:
            raise InputError(f"ansi_codepage {ansi} is not a single-byte code page with a codec "
                             "(for example 1252, 1251, 932 or 65001)")
        source = "argument"
    elif windows and image.mode == "image":
        pe = ctx.import_core(PLUGIN_ID, PACKAGE, "pe")
        detected = pe.detect_ansi_codepage(image, image.base)
        ansi, source = (detected, "pe_resources") if detected else (1252, "default_windows")
    elif windows:
        ansi, source = 1252, "default_windows"
    else:
        ansi, source = 65001, "default_non_windows"
    encoding = encodings.codepage_encoding(ansi) or "cp1252"
    oem = encodings.codepage_encoding(codepage.oem_codepage_for_ansi(ansi)) or "cp437"
    fpc_mode = args.get("fpc", "auto")
    fpc = _detect_fpc(binary.data) if fpc_mode == "auto" else fpc_mode == "on"
    compiler = args.get("std_compiler", "auto")
    if compiler == "auto":
        compiler = _FORMAT_COMPILERS.get(binary.format, "msvc")
    wchar = 2 if windows else 4
    char_sizes = {"char": (1,), "wchar_t": (wchar,), "char+wchar_t": (1, wchar),
                  "all": (1, 2, 4)}[args.get("std_char_type", "char+wchar_t")]
    flags = {flag: name in kinds for name, flag in _SCAN_FLAGS.items()}
    try:
        config = scanner.ScanConfig(
            ptrsize=ptrsize, std_compiler=compiler, min_length=args.get("min_length", 4),
            min_printable_ratio=args.get("min_printable_ratio", 0.9),
            max_string_bytes=args.get("max_string_bytes", 64 * 1024), max_results=MAX_RESULTS,
            ansi_encoding=encoding, oem_encoding=oem, byteorder=byteorder, fpc=fpc,
            relaxed_counted=args.get("relaxed_counted", False), std_char_sizes=char_sizes, **flags)
    except ValueError as exc:  # an argument combination the core refuses
        raise InputError(f"the scan options are not valid: {exc}") from None
    settings = {
        "pointer_size": config.ptrsize,
        "byteorder": config.byteorder,
        "ansi_codepage": ansi,
        "ansi_encoding": config.ansi_encoding,
        "ansi_codepage_source": source,
        "free_pascal": config.fpc,
        "free_pascal_source": "argument" if fpc_mode != "auto" else ("detected" if fpc else "not_detected"),
        "std_compiler": config.std_compiler,
        "std_char_sizes": list(config.std_char_sizes),
        "min_length": config.min_length,
        "min_printable_ratio": config.min_printable_ratio,
        "max_string_bytes": config.max_string_bytes,
        "relaxed_counted": config.relaxed_counted,
    }
    return config, settings


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------

def _value(text: str) -> Dict[str, Any]:
    return {"value": text[:MAX_VALUE_CHARS], "value_chars": len(text), "value_truncated": len(text) > MAX_VALUE_CHARS}


def _number(value: int) -> Any:
    if -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
        return value
    return f"{value:#x}" if value >= 0 else f"-{-value:#x}"


def _details(details: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in details:
        if isinstance(value, bool) or value is None:
            out[key] = value
        elif isinstance(value, int):
            out[key] = hex_address(value) if key in _HEX_DETAILS and value >= 0 else _number(value)
        else:
            out[key] = str(value)[:_MAX_DETAIL_TEXT]
    return out


def _kind(kind: str) -> str:
    return kind.replace("-", "_")


def _json_size(value: Any) -> int:
    """An upper bound of the UTF-8 JSON size of ``value`` (ASCII escapes are never shorter than UTF-8)."""
    return len(json.dumps(value, separators=(",", ":"))) + 1


def _budget(ctx: CallContext) -> int:
    return max(1024, int(ctx.config.max_response_bytes * PAGE_BUDGET_SHARE))


def _fit_page(ctx: CallContext, items: Sequence[Any], args: Dict[str, Any], what: str,
              convert: Optional[Callable[[Any], Any]] = None, budget: Optional[int] = None) -> Dict[str, Any]:
    """``ctx.page`` of ``items``, cut short (truncated, next_offset) when its JSON would not fit the response limit.

    A page of long strings (up to MAX_VALUE_CHARS each) could otherwise exceed max_response_bytes and turn the
    whole call into a ``limit_exceeded`` failure.  The first item of a page is always kept.  ``convert`` turns a
    selected item into its output form (only the items of the page are converted).  ``budget`` overrides the
    page budget (default :func:`_budget`).
    """
    selected = ctx.page(items if isinstance(items, (list, tuple)) else list(items), args["offset"], args["limit"])
    budget = _budget(ctx) if budget is None else budget
    kept: List[Any] = []
    used = 0
    for raw in selected["items"]:
        item = convert(raw) if convert is not None else raw
        size = _json_size(item)
        if kept and used + size > budget:
            break
        kept.append(item)
        used += size
    if len(kept) < selected["returned"]:
        end = selected["offset"] + len(kept)
        ctx.mark_truncated(f"only {len(kept)} of the {selected['returned']} requested {what}s fit the response size "
                           f"limit; continue with offset={end}")
        selected.update(returned=len(kept), truncated=True, next_offset=end)
    selected["items"] = kept
    return selected


def _string(result: Any, image: Optional[_Image]) -> Dict[str, Any]:
    item = {"address": hex_address(result.anchor), "kind": _kind(result.kind), "label": result.label}
    item.update(_value(result.value))
    item.update({
        "start": hex_address(result.start),
        "end": hex_address(result.end),
        "size": result.end - result.start,
        "data_start": hex_address(result.data_start),
        "data_length": result.data_length,
        "encoding": result.encoding,
        "file_offset": image.file_offset(result.anchor) if image is not None else None,
        "details": _details(result.details),
    })
    return item


# ---------------------------------------------------------------------------
# data schemas
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
COUNT = {"type": "integer", "minimum": 0}
COUNT_OR_NULL = {"type": ["integer", "null"], "minimum": 0}
PAGE_KEYS = ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]


def _page(item: Dict[str, Any]) -> Dict[str, Any]:
    return {"type": "object", "required": PAGE_KEYS, "properties": {"items": {"type": "array", "items": item}}}


VALUE_KEYS = ["value", "value_chars", "value_truncated"]
VALUE_PROPERTIES = {"value": {"type": "string", "maxLength": MAX_VALUE_CHARS}, "value_chars": COUNT,
                    "value_truncated": {"type": "boolean"}}
STRING_ITEM = {
    "type": "object",
    "required": ["address", "kind", "label", *VALUE_KEYS, "start", "end", "size", "data_start", "data_length",
                 "encoding", "file_offset", "details"],
    "properties": {
        "address": HEX, "kind": {"type": "string", "pattern": "^[a-z0-9_]+$"}, "label": {"type": "string"},
        **VALUE_PROPERTIES, "start": HEX, "end": HEX, "size": COUNT, "data_start": HEX, "data_length": COUNT,
        "encoding": {"type": "string"}, "file_offset": COUNT_OR_NULL,
        "details": {
            "type": "object",
            "description": (
                "Structure facts specific to the string's kind; which keys are present depends on 'kind'. "
                "buffer, proxy and origin are 0x hex-string addresses, and any other integer beyond 2**53-1 is "
                "also a 0x hex string (smaller integers are JSON numbers). Known keys: windows_structs: length, "
                "maximum_length (character-data byte counts) and buffer (the Buffer pointer, hex); "
                "delphi / delphi_rtti / delphi_heap: refcount (int), codepage (int or null) and header (one of "
                "legacy, 2009, fpc64, fpc64-legacy), with an RTTI hit adding source='rtti', role and origin (the "
                "VMT address, hex); bstr: byte_length (int) and terminated (bool); short_strings / "
                "prefixed_chains: prefix, prefix_bytes, length_units (ints) and terminated (bool); string_tables: "
                "string_id, langid (ints), terminated (bool) and source='rt_string'; std_strings: layout (str), "
                "size, capacity, char_size (ints) and optionally proxy (hex) and refcount (int)."
            ),
        },
    },
}
MAPPING = {"type": "object", "required": ["mode", "base", "end"],
           "properties": {"mode": {"enum": ["image", "file"]}, "base": HEX, "end": HEX}}
SEGMENT = {
    "type": "object",
    "required": ["name", "start", "end", "file_offset", "file_size", "readable", "executable", "scanned"],
    "properties": {"name": {"type": ["string", "null"]}, "start": HEX, "end": HEX, "file_offset": COUNT_OR_NULL,
                   "file_size": COUNT, "readable": {"type": "boolean"}, "executable": {"type": "boolean"},
                   "scanned": {"type": "boolean"}},
}
SETTINGS = {
    "type": "object",
    "required": ["kinds", "pointer_size", "byteorder", "ansi_codepage", "ansi_encoding", "ansi_codepage_source",
                 "free_pascal", "free_pascal_source", "std_compiler", "std_char_sizes", "min_length",
                 "min_printable_ratio", "max_string_bytes", "relaxed_counted", "include_code"],
    "properties": {
        "kinds": {"type": "array", "items": {"enum": list(KINDS)}, "maxItems": len(KINDS)},
        "pointer_size": {"enum": [4, 8]}, "byteorder": {"enum": ["little", "big"]},
        "ansi_codepage": COUNT, "ansi_encoding": {"type": "string"},
        "ansi_codepage_source": {"enum": ["argument", "pe_resources", "default_windows", "default_non_windows"]},
        "free_pascal": {"type": "boolean"},
        "free_pascal_source": {"enum": ["argument", "detected", "not_detected"]},
        "std_compiler": {"type": ["string", "null"]},
        "std_char_sizes": {"type": "array", "maxItems": 3, "items": {"enum": [1, 2, 4]},
                           "description": "std::basic_string character widths searched, in bytes (1, 2 and/or 4)."},
        "min_length": {"type": "integer", "minimum": 0, "description": "Fewest characters a string needed."},
        "min_printable_ratio": {"type": "number", "minimum": 0, "maximum": 1,
                                "description": "Share of printable characters a string needed."},
        "max_string_bytes": {"type": "integer", "minimum": 0,
                             "description": "Longest string searched, in bytes of character data."},
        "relaxed_counted": {"type": "boolean",
                            "description": "Memory-dump mode for UNICODE_STRING/ANSI_STRING (nonzero padding, no "
                            "terminator) was on."},
        "include_code": {"type": "boolean", "description": "Whether executable sections were scanned."},
    },
}
SCAN_DATA = {
    "type": "object",
    "required": ["format", "mapping", "segments", "settings", "scanned_bytes", "kind_counts", "complete", "strings"],
    "properties": {
        "format": {"enum": list(_SCANNABLE)},
        "mapping": MAPPING,
        "segments": {"type": "array", "maxItems": MAX_PE_SECTIONS + 1, "items": SEGMENT},
        "settings": SETTINGS,
        "scanned_bytes": COUNT,
        "kind_counts": {"type": "object", "additionalProperties": COUNT},
        "complete": {"type": "boolean"},
        "strings": _page(STRING_ITEM),
    },
}
INTERPRETATION = {
    "type": "object",
    "required": [*STRING_ITEM["required"], "rank", "via_pointer"],
    "properties": {**STRING_ITEM["properties"], "rank": {"type": "integer", "minimum": 1},
                   "via_pointer": {"type": "boolean"}},
}
IDENTIFY_DATA = {
    "type": "object",
    "required": ["address", "file_offset", "mapping", "pointer_size", "ansi_encoding", "pointer_target",
                 "interpretations"],
    "properties": {
        "address": HEX, "file_offset": COUNT_OR_NULL, "mapping": MAPPING, "pointer_size": {"enum": [4, 8]},
        "ansi_encoding": {"type": "string"}, "pointer_target": HEX_OR_NULL,
        "interpretations": {"type": "array", "maxItems": MAX_INTERPRETATIONS + 1, "items": INTERPRETATION},
    },
}
POINTER_ITEM = {
    "type": "object",
    "required": ["address", "mapped", "file_offset", "found_by", "strings", "strings_omitted"],
    "properties": {
        "address": HEX, "mapped": {"type": "boolean"}, "file_offset": COUNT_OR_NULL,
        "found_by": {"enum": ["pointer", "layout", None]},
        "strings": {"type": "array", "maxItems": MAX_POINTER_STRINGS, "items": STRING_ITEM},
        "strings_omitted": {"type": "boolean"},
    },
}
POINTERS_DATA = {
    "type": "object",
    "required": ["mapping", "pointer_size", "ansi_encoding", "resolved", "pointers"],
    "properties": {
        "mapping": MAPPING, "pointer_size": {"enum": [4, 8]}, "ansi_encoding": {"type": "string"},
        "resolved": COUNT, "pointers": {"type": "array", "maxItems": MAX_POINTERS, "items": POINTER_ITEM},
    },
}
TABLE_STRING = {
    "type": "object",
    "required": ["string_id", "langid", *VALUE_KEYS, "address", "file_offset", "length"],
    "properties": {"string_id": COUNT, "langid": COUNT, **VALUE_PROPERTIES, "address": HEX,
                   "file_offset": COUNT_OR_NULL, "length": COUNT},
}
TABLES_DATA = {
    "type": "object",
    "required": ["image_base", "resources", "string_table_blocks", "version_translations", "ansi_codepage",
                 "ansi_encoding", "strings"],
    "properties": {
        "image_base": HEX, "resources": COUNT, "string_table_blocks": COUNT,
        "version_translations": {
            "type": "array", "maxItems": MAX_TRANSLATIONS,
            "items": {"type": "object", "required": ["langid", "codepage", "encoding"],
                      "properties": {"langid": COUNT, "codepage": COUNT, "encoding": {"type": ["string", "null"]}}},
        },
        "ansi_codepage": COUNT_OR_NULL, "ansi_encoding": {"type": ["string", "null"]},
        "strings": _page(TABLE_STRING),
    },
}
GUESS = {
    "type": "object",
    "required": ["operations", "text_bytes_before", "text_bytes_after", "quality", "baseline_quality"],
    "properties": {"operations": {"type": "string"}, "text_bytes_before": COUNT, "text_bytes_after": COUNT,
                   "quality": {"type": "number"}, "baseline_quality": {"type": "number"}},
}
DECODED_STRING = {
    "type": "object",
    "required": ["offset", "length", *VALUE_KEYS, "encoding"],
    "properties": {"offset": COUNT, "length": COUNT, **VALUE_PROPERTIES, "encoding": {"type": "string"}},
}
_DECODE_PROPERTIES = {
    "length": COUNT, "operations": {"type": ["string", "null"]}, "auto_detected": {"type": "boolean"},
    "guesses": {"type": "array", "maxItems": 3, "items": GUESS},
    "decoded": {
        "type": ["object", "null"],
        "required": ["hex", "size", "truncated"],
        "properties": {
            "hex": {"type": "string", "description": "The first bytes of the decoded output as hex."},
            "size": COUNT,
            "truncated": {"type": "boolean", "description": "True when the decoded output is longer than the preview."},
        },
    },
}
_DECODE_KEYS = ["length", "operations", "auto_detected", "guesses", "decoded", "strings"]
DECODE_BYTES_DATA = {"type": "object", "required": _DECODE_KEYS,
                     "properties": {**_DECODE_PROPERTIES, "strings": _page(DECODED_STRING)}}
DECODE_RANGE_DATA = {
    "type": "object",
    "required": ["address", "file_offset", "requested_length", *_DECODE_KEYS],
    "properties": {
        "address": HEX, "file_offset": COUNT_OR_NULL, "requested_length": COUNT, **_DECODE_PROPERTIES,
        "strings": _page({"type": "object", "required": ["address", *DECODED_STRING["required"]],
                          "properties": {"address": HEX, **DECODED_STRING["properties"]}}),
    },
}
STACK_STRING = {
    "type": "object",
    "required": ["function", "function_name", "address", "stack_offset", "stack_offset_text", *VALUE_KEYS,
                 "encoding", "length", "decoded", "overwritten"],
    "properties": {"function": HEX, "function_name": {"type": ["string", "null"]}, "address": HEX,
                   "stack_offset": {"type": ["integer", "string"]}, "stack_offset_text": {"type": "string"},
                   **VALUE_PROPERTIES, "encoding": {"type": "string"}, "length": COUNT,
                   "decoded": {"type": "boolean"}, "overwritten": {"type": "boolean"}},
}
STACK_FUNCTION = {
    "type": "object",
    "required": ["address", "name", "writes", "strings", "auto_decode_skipped", "decodings"],
    "properties": {
        "address": HEX, "name": {"type": ["string", "null"]}, "writes": COUNT, "strings": COUNT,
        "auto_decode_skipped": {"type": "boolean"},
        "decodings": {"type": "array", "maxItems": MAX_DECODINGS_PER_FUNCTION, "items": {
            "type": "object",
            "required": ["stack_offset", "stack_offset_text", "length", "operations", "text_bytes_before",
                         "text_bytes_after"],
            "properties": {
                "stack_offset": {"type": ["integer", "string"],
                                 "description": "Stack offset of the block (an integer, or a signed 0x hex string "
                                 "beyond 2**53-1)."},
                "stack_offset_text": {"type": "string",
                                      "description": "The stack offset as the plugin prints it (for example var_28)."},
                "length": COUNT,
                "operations": {"type": "string", "description": "The decode operations detected for the block."},
                "text_bytes_before": COUNT,
                "text_bytes_after": COUNT,
            },
        }},
    },
}
STACK_DATA = {
    "type": "object",
    "required": ["mode", "operations", "functions", "strings"],
    "properties": {
        "mode": {"enum": ["plain", "decode", "auto"]}, "operations": {"type": ["string", "null"]},
        "functions": {"type": "array", "maxItems": MAX_FUNCTIONS, "items": STACK_FUNCTION},
        "strings": _page(STACK_STRING),
    },
}


# ---------------------------------------------------------------------------
# argument schemas
# ---------------------------------------------------------------------------

def _mapping_arguments() -> Dict[str, Dict[str, Any]]:
    return {
        "mapping": {"enum": ["auto", "image", "file"], "default": "auto",
                    "description": "How addresses are formed: 'image' maps a PE file like the loader (headers at "
                    "ImageBase, sections at ImageBase+RVA, as Binary Ninja does), 'file' maps the whole file flat "
                    "at base; 'auto' (default) uses 'image' for PE files and 'file' otherwise."},
        "base": address_schema("Address the file is mapped at with mapping 'file' (default 0: addresses are file "
                               "offsets); use the load address of a memory dump. Ignored for PE images."),
    }


def _target_arguments() -> Dict[str, Dict[str, Any]]:
    common = _target_config_arguments()
    common.update(_mapping_arguments())
    return common


def _target_config_arguments() -> Dict[str, Dict[str, Any]]:
    return {
        "pointer_size": {"enum": [4, 8], "description": "Pointer size in bytes of the target; default: from the "
                         "file (PE32 4, PE32+ 8, 32-bit ELF/Mach-O 4, otherwise 8)."},
        "ansi_codepage": {"type": "integer", "minimum": 0, "maximum": 65535,
                          "description": "Windows code page of header-less ANSI text (1252, 1251, 932, 65001, ...); "
                          "default: from the PE resources, else 1252 for PE files and 65001 (UTF-8) otherwise."},
        "fpc": {"enum": ["auto", "on", "off"], "default": "auto",
                "description": "64-bit Free Pascal string layouts: 'auto' (default) turns them on when the file "
                "holds an 'FPC x.y' version string."},
        "min_printable_ratio": {"type": "number", "minimum": 0, "maximum": 1, "default": 0.9,
                                "description": "Share of printable characters a string needs (default 0.9)."},
        "max_string_bytes": {"type": "integer", "minimum": 1, "maximum": MAX_STRING_BYTES, "default": 64 * 1024,
                             "description": "Longest string, in bytes of character data (default 65536)."},
    }


def _paging(what: str, default: int = 100, maximum: int = 1000) -> Dict[str, Dict[str, Any]]:
    return {"offset": offset_schema(f"Index of the first {what} to return (paging; default 0)."),
            "limit": limit_schema(default, maximum, f"Most {what}s to return (default {default}, at most {maximum}).")}


_MIN_LENGTH = {"type": "integer", "minimum": 1, "maximum": 1024, "default": 4,
               "description": "Fewest characters a string needs (default 4)."}
_OPERATIONS = {"type": "string", "minLength": 1, "maxLength": 4096,
               "description": "Decode operations as the plugin writes them, for example 'xor_const 0x5a; add 3' or "
               "'xor_key \"key\"' (xor_const, add, sub, rol, ror, not, xor_index, add_index, sub_index, "
               "xor_mul_index, xor_key, add_key, sub_key, xor16, add16, sub16, chain_xor, running_xor; directives "
               "skip n, per_string). Omit to auto-detect the best single-key operation."}


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------

def _scanned(segment: _Segment, include_code: bool) -> bool:
    return segment.readable and (include_code or not segment.executable)


def _scan_ranges(image: _Image, include_code: bool) -> List[Tuple[int, int]]:
    """bn_adapter.scan_ranges over the mapping: readable segments (code only with include_code), merged.

    The zero-filled tail of a segment holds no file bytes, so only its first few bytes (where a terminator
    can lie) are scanned.
    """
    spans = [(segment.start, min(segment.end, segment.start + segment.file_size + _ZERO_TAIL))
             for segment in image.segments if _scanned(segment, include_code)]
    spans.sort()
    merged: List[Tuple[int, int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _scan_image(scanner: Any, image: _Image, config: Any, ranges: Sequence[Tuple[int, int]],
                ctx: CallContext) -> Tuple[List[Any], int, bool, bool]:
    """bn_adapter.scan_view over the mapping: window by window, each result kept by the window it starts in.

    Like scan_view, the sweep stops (capped) once it kept more than twice ``max_results`` results or more than
    ``scanner.MAX_SCAN_CHARS`` characters of text, so memory and the final overlap resolution stay bounded by
    the result cap instead of growing with the file size.  Returns the results, the bytes scanned, whether the
    result list was capped, and whether some window reached its budget for reads behind pointers or for
    rejected text (``follow_limited`` / ``work_limited``: results may be missing although none was dropped).
    """
    bounds = (max(image.start, 1), image.end)
    found: List[Any] = []
    chars = 0
    done = 0
    capped = limited = False
    full = False
    for start, end in ranges:
        position = start
        while position < end:
            ctx.check()
            keep_end = min(end, position + CHUNK_BYTES)
            window_start = max(start, position - _WINDOW_PREFIX)
            window_end = min(end, keep_end + config.max_string_bytes + _WINDOW_PREFIX)
            data = image.read(window_start, window_end - window_start)
            outcome = scanner.scan(data, base=window_start, config=config, memory=image,
                                   should_cancel=ctx.should_stop, pointer_range=bounds)
            if outcome.cancelled:
                ctx.check()  # raises the precise error: timeout or cancelled
            own = [item for item in outcome.results if position <= scanner.result_origin(item) < keep_end]
            found.extend(own)
            chars += sum(len(item.value) for item in own)
            window_capped = bool(getattr(outcome, "capped", False))
            window_limited = bool(getattr(outcome, "follow_limited", False) or getattr(outcome, "work_limited", False))
            if outcome.truncated and not window_capped and not window_limited:
                window_capped = True  # truncated for a reason this adapter does not know: treat it as a cap
            capped = capped or window_capped
            limited = limited or window_limited
            done += keep_end - position
            position = keep_end
            if len(found) > 2 * config.max_results or chars > scanner.MAX_SCAN_CHARS:
                capped = full = True
                break
        if full:
            break
    ctx.check()
    results = scanner.resolve_overlaps(found)
    if len(results) > config.max_results:
        results = results[:config.max_results]
        capped = True
    return results, done, capped, limited


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    image = _open_image(args, ctx)
    kinds = [kind for kind in KINDS if kind in args["kinds"]]
    config, settings = _config(args, ctx, image, kinds)
    scanner = ctx.import_core(PLUGIN_ID, PACKAGE, "scanner")
    include_code = args["include_code"]
    scanning = any(kind in _SCAN_FLAGS for kind in kinds)
    results: List[Any] = []
    scanned = 0
    capped = limited = False
    if scanning:
        ranges = _scan_ranges(image, include_code)
        results, scanned, capped, limited = _scan_image(scanner, image, config, ranges, ctx)
    if "string_tables" in kinds:
        if image.mode == "image":
            pe = ctx.import_core(PLUGIN_ID, PACKAGE, "pe")
            tables = pe.string_table_strings(image, image.base, min_length=1,
                                             min_printable_ratio=config.min_printable_ratio)
            results = scanner.resolve_overlaps(list(results) + list(tables))
            if len(results) > config.max_results:
                results = results[:config.max_results]
                capped = True
        else:
            ctx.warn("string_tables needs a PE image (mapping 'image'); the string tables were not read")
    if capped:
        ctx.mark_truncated(f"more than {config.max_results} strings were found; later strings were dropped")
    if limited:
        ctx.mark_truncated("some windows reached the scanner's budget for reads behind pointers or for rejected "
                           "text, so strings found through later pointers or structures there may be missing")
    if image.mode == "file" and any(kind in kinds for kind in ("windows_structs", "delphi_rtti", "std_strings")):
        ctx.warn(f"with mapping 'file' the pointers inside structures resolve only when they point into the file "
                 f"mapped at {image.base:#x}; UNICODE_STRING, std::string and RTTI names stored elsewhere are missed")
    if not results:
        ctx.warn("no string was recognized with the requested kinds; plain C strings are not reported by this "
                 "tool (it finds structured layouts), and kinds such as bstr or short_strings are opt-in")
    counts: Dict[str, int] = {}
    for item in results:
        counts[_kind(item.kind)] = counts.get(_kind(item.kind), 0) + 1
    segments = [{
        "name": segment.name,
        "start": hex_address(segment.start),
        "end": hex_address(segment.end),
        "file_offset": segment.file_offset if segment.file_size else None,
        "file_size": segment.file_size,
        "readable": segment.readable,
        "executable": segment.executable,
        "scanned": scanning and _scanned(segment, include_code),
    } for segment in image.segments]
    segments = _fit_segments(ctx, segments)
    settings.update({"kinds": kinds, "include_code": include_code})
    if not config.std_strings:
        settings["std_compiler"] = None
    data = {
        "format": ctx.binary.format,
        "mapping": image.summary(),
        "segments": segments,
        "settings": settings,
        "scanned_bytes": scanned,
        "kind_counts": dict(sorted(counts.items())),
        "complete": not (capped or limited),
    }
    # The page of strings gets what the rest of the result leaves of the response budget.
    budget = max(1024, _budget(ctx) - _json_size(data))
    data["strings"] = _fit_page(ctx, results, args, "string", lambda item: _string(item, image), budget=budget)
    return ToolResult(data)


def _fit_segments(ctx: CallContext, segments: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The segment list cut to half the page budget, so that a PE with very many sections cannot push the whole
    scan result over max_response_bytes (which no offset/limit could avoid).  The first segment is always kept."""
    budget = _budget(ctx) // 2
    used = 0
    for index, segment in enumerate(segments):
        used += _json_size(segment)
        if index and used > budget:
            ctx.mark_truncated(f"only the first {index} of {len(segments)} segments are listed (response size "
                               "limit); the strings of every segment were scanned")
            return segments[:index]
    return segments


# ---------------------------------------------------------------------------
# one address, pointers
# ---------------------------------------------------------------------------

def _recognize(scanner: Any, image: _Image, address: int, config: Any) -> Tuple[Any, ...]:
    """bn_adapter.recognize_at over the mapping."""
    window = config.max_string_bytes + 64
    for prefix in _RECOGNIZE_PREFIXES:
        low = address - prefix
        if low < 0:
            continue
        data = image.read(low, prefix + window)
        if len(data) > prefix:
            return scanner.recognize_at(data, prefix, base=low, config=config, memory=image)
    return ()


def _pointer_at(image: _Image, address: int, ptrsize: int, byteorder: str) -> Optional[int]:
    """bn_adapter.pointer_at: the pointer stored at ``address`` when it points into a readable segment."""
    raw = image.read(address, ptrsize)
    if len(raw) != ptrsize:
        return None
    value = int.from_bytes(raw, byteorder)
    segment = image.segment_at(value)
    return value if value and segment is not None and segment.readable else None


def _identify(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    image = _open_image(args, ctx)
    address = _target(args, image)
    config, settings = _config(args, ctx, image)
    scanner = ctx.import_core(PLUGIN_ID, PACKAGE, "scanner")
    results = list(_recognize(scanner, image, address, config))
    if len(results) > MAX_INTERPRETATIONS:  # the core tries a fixed set of layouts, far fewer than this
        ctx.mark_truncated(f"only the {MAX_INTERPRETATIONS} best of {len(results)} interpretations are listed")
        results = results[:MAX_INTERPRETATIONS]
    flags = [False] * len(results)
    target = None
    if args["follow_pointer"]:
        target = _pointer_at(image, address, config.ptrsize, config.byteorder)
        pointed = None if target is None else scanner.recognize_pointer(image, target, config=config,
                                                                         short_strings=True)
        if pointed is not None and pointed not in results:
            results.append(pointed)
            flags.append(True)
    if not results:
        ctx.warn(f"no string layout matches the bytes at {address:#x}; point at the string's first character or "
                 "its header, not at code that references it")
    interpretations = []
    budget, used = _budget(ctx), 0
    for rank, (result, via_pointer) in enumerate(zip(results, flags), 1):
        item = _string(result, image)
        item.update({"rank": rank, "via_pointer": via_pointer})
        size = _json_size(item)
        if interpretations and used + size > budget:
            ctx.mark_truncated(f"only the {len(interpretations)} best of {len(results)} interpretations fit the "
                               "response size limit")
            break
        interpretations.append(item)
        used += size
    data = {
        "address": hex_address(address),
        "file_offset": image.file_offset(address),
        "mapping": image.summary(),
        "pointer_size": settings["pointer_size"],
        "ansi_encoding": settings["ansi_encoding"],
        "pointer_target": None if target is None else hex_address(target),
        "interpretations": interpretations,
    }
    return ToolResult(data)


def _resolve_pointers(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    image = _open_image(args, ctx)
    config, settings = _config(args, ctx, image)
    scanner = ctx.import_core(PLUGIN_ID, PACKAGE, "scanner")
    pointers = []
    resolved = 0
    budget, used = _budget(ctx), 0
    omitted_from: Optional[int] = None
    for index, raw in enumerate(args["addresses"]):
        ctx.check()
        address = parse_address(raw, f"addresses[{index}]")
        mapped = image.segment_at(address) is not None
        pointed = scanner.recognize_pointer(image, address, config=config, short_strings=args["short_strings"])
        found_by = None
        strings: List[Any] = []
        if pointed is not None:
            found_by, strings = "pointer", [pointed]
        elif args["fallback_layouts"] and mapped:
            strings = list(_recognize(scanner, image, address, config))[:MAX_POINTER_STRINGS]
            found_by = "layout" if strings else None
        resolved += found_by is not None
        listed = [_string(item, image) for item in strings]
        size = _json_size(listed)
        omitted = bool(listed) and (omitted_from is not None or (index > 0 and used + size > budget))
        if omitted:
            omitted_from = index if omitted_from is None else omitted_from
            listed = []
        else:
            used += size
        pointers.append({"address": hex_address(address), "mapped": mapped, "file_offset": image.file_offset(address),
                         "found_by": found_by, "strings": listed, "strings_omitted": omitted})
    if omitted_from is not None:
        ctx.mark_truncated(f"the strings of addresses[{omitted_from}:] did not fit the response size limit and are "
                           f"omitted (strings_omitted); resolve them in another call")
    unmapped = sum(1 for item in pointers if not item["mapped"])
    if unmapped:
        ctx.warn(f"{unmapped} of the addresses are outside the {image.mode} mapping "
                 f"{image.start:#x}..{image.end:#x}; nothing can be read there")
    data = {"mapping": image.summary(), "pointer_size": settings["pointer_size"],
            "ansi_encoding": settings["ansi_encoding"], "resolved": resolved, "pointers": pointers}
    return ToolResult(data)


# ---------------------------------------------------------------------------
# PE string tables
# ---------------------------------------------------------------------------

def _string_tables(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary
    binary.require_format("pe")
    image = _map_pe(binary.data, ctx.warn)
    pe = ctx.import_core(PLUGIN_ID, PACKAGE, "pe")
    encodings = ctx.import_core(PLUGIN_ID, PACKAGE, "encodings")
    resources = pe.read_resources(image, image.base)
    if len(resources) >= pe.MAX_RESOURCES:
        ctx.mark_truncated(f"the resource walk stopped at {pe.MAX_RESOURCES} resources; later ones were not read")
    strings = pe.string_table_strings(image, image.base, min_length=args["min_length"],
                                      min_printable_ratio=args["min_printable_ratio"], resources=resources)
    translations = pe.version_translations(image, image.base, resources)
    if len(translations) > MAX_TRANSLATIONS:
        ctx.mark_truncated(f"only the first {MAX_TRANSLATIONS} of {len(translations)} version translations are listed")
    codepage = pe.detect_ansi_codepage(image, image.base)
    blocks = sum(1 for entry in resources if entry.type == pe.RT_STRING)
    if not resources:
        ctx.warn(f"{binary.name} has no readable resource directory, so it has no string tables")
    elif not blocks:
        ctx.warn(f"{binary.name} has resources but no RT_STRING table (localized string tables often live in a "
                 "separate .mui file)")
    items = []
    for result in strings:
        item = {"string_id": result.detail("string_id"), "langid": result.detail("langid")}
        item.update(_value(result.value))
        item.update({"address": hex_address(result.anchor), "file_offset": image.file_offset(result.anchor),
                     "length": len(result.value)})
        items.append(item)
    data = {
        "image_base": hex_address(image.base),
        "resources": len(resources),
        "string_table_blocks": blocks,
        "version_translations": [{"langid": lang, "codepage": cp, "encoding": encodings.codepage_encoding(cp)}
                                 for lang, cp in translations[:MAX_TRANSLATIONS]],
        "ansi_codepage": codepage,
        "ansi_encoding": None if codepage is None else encodings.codepage_encoding(codepage),
        "strings": _fit_page(ctx, items, args, "string"),
    }
    return ToolResult(data)


# ---------------------------------------------------------------------------
# decoding
# ---------------------------------------------------------------------------

def _parse_operations(ctx: CallContext, text: str) -> Tuple[Any, ...]:
    stackstring = ctx.import_core(PLUGIN_ID, PACKAGE, "stackstring")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    try:
        ops = stackstring.parse_opcodes(text)
    except errors.ParseError as exc:
        raise InputError(f"the operations cannot be parsed: {exc}") from None
    if not ops:
        raise InputError("operations names no operation; omit it to auto-detect one")
    return ops


def _decode(args: Dict[str, Any], ctx: CallContext, data: bytes) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """plugin.decode_range_command / decode_range_auto_command over ``data``: (fields, strings)."""
    stackstring = ctx.import_core(PLUGIN_ID, PACKAGE, "stackstring")
    options = {"min_length": args["min_length"], "min_printable_ratio": args["min_printable_ratio"]}
    guesses: List[Dict[str, Any]] = []
    if "operations" in args:
        ops = _parse_operations(ctx, args["operations"])
        auto = False
    else:
        ranked = stackstring.rank_decodings(data, **options)
        guesses = [{"operations": stackstring.format_opcodes(guess.ops), "text_bytes_before": guess.baseline,
                    "text_bytes_after": guess.coverage, "quality": guess.quality,
                    "baseline_quality": guess.baseline_quality} for guess in ranked]
        if not ranked:
            ctx.warn(f"no single-key operation (xor_const, add, xor_index, add_index, sub_index) turns the "
                     f"{len(data)} bytes into text; pass operations to decode with your own")
            return {"length": len(data), "operations": None, "auto_detected": False, "guesses": [],
                    "decoded": None}, []
        ops = ranked[0].ops
        auto = True
    decoded = stackstring.decode_bytes(ops, data)
    strings = stackstring.extract_strings(decoded, **options)
    if not strings:
        ctx.warn("the decoded bytes hold no plausible string")
    fields = {"length": len(data), "operations": stackstring.format_opcodes(ops), "auto_detected": auto,
              "guesses": guesses, "decoded": bytes_preview(decoded)}
    items = []
    for item in strings:
        entry = {"offset": item.offset, "length": item.length}
        entry.update(_value(item.value))
        entry["encoding"] = item.encoding
        items.append(entry)
    return fields, items


def _decode_range(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    image = _open_image(args, ctx)
    address = _target(args, image)
    data = image.read(address, args["length"])
    if len(data) < args["length"]:
        ctx.warn(f"only {len(data)} of the {args['length']} requested bytes at {address:#x} are mapped; "
                 "the rest was not decoded")
    fields, strings = _decode(args, ctx, data)
    for item in strings:
        item["address"] = hex_address(address + item["offset"])
    out = {"address": hex_address(address), "file_offset": image.file_offset(address),
           "requested_length": args["length"]}
    out.update(fields)
    out["strings"] = _fit_page(ctx, strings, args, "decoded string")
    return ToolResult(out)


def _decode_bytes(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    data = parse_hex_bytes(args["data_hex"], "data_hex")
    fields, strings = _decode(args, ctx, data)
    fields["strings"] = _fit_page(ctx, strings, args, "decoded string")
    return ToolResult(fields)


# ---------------------------------------------------------------------------
# stack strings (bn_analysis)
# ---------------------------------------------------------------------------

_INT_TEXT = r"^-?(0[xX][0-9a-fA-F]{1,128}|[0-9]{1,160})$"


def _parse_int(value: Any) -> int:
    """An integer or a string matching ``_INT_TEXT`` (the schema guarantees one of them)."""
    if isinstance(value, int):
        return value
    text = value.strip()
    digits = text.lstrip("-")
    number = int(digits, 16) if digits[:2].lower() == "0x" else int(digits, 10)
    return -number if text.startswith("-") else number


def _writes(stackstring: Any, function: Dict[str, Any], where: str, byteorder: str) -> List[Any]:
    """The supplied stores of one function as core ``StackWrite`` objects."""
    out = []
    for index, write in enumerate(function["writes"]):
        path = f"{where}.writes[{index}]"
        address = parse_address(write["address"], f"{path}.address")
        if ("value" in write) == ("data_hex" in write):
            raise InputError(f"{path}: give exactly one of value (with size) and data_hex")
        if "data_hex" in write:
            data = parse_hex_bytes(write["data_hex"], f"{path}.data_hex")
            if not data or ("size" in write and write["size"] != len(data)):
                raise InputError(f"{path}: data_hex holds {len(data)} bytes; a store writes 1 to 64 bytes"
                                 + (f" and size says {write['size']}" if "size" in write else ""))
            out.append(stackstring.StackWrite(write["offset"], data, address))
        elif "size" not in write:
            raise InputError(f"{path}: a value needs its size in bytes")
        else:
            value = _parse_int(write["value"])
            out.append(stackstring.StackWrite.from_int(write["offset"], write["size"], value, address, byteorder))
    return out


def _auto_decode_cost(stackstring: Any, writes: Sequence[Any], min_length: int) -> int:
    """Estimated work of stackstring.recover_stack_strings_auto over ``writes`` (in bytes ranked).

    It ranks every final and overwritten stack block (stackstring.assemble_stack_history) on at most
    GUESS_SAMPLE_BYTES bytes; a block with fewer non-NUL bytes than min_length is skipped at once.
    """
    final, overwritten = stackstring.assemble_stack_history(writes)
    need = max(min_length, 1)
    cost = 0
    for blob in (*final, *overwritten):
        sample = blob.data[:stackstring.GUESS_SAMPLE_BYTES]
        if len(sample) - sample.count(0) >= need:
            cost += _AUTO_BLOCK_COST + len(sample)
    return cost


def _stack_strings(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    stackstring = ctx.import_core(PLUGIN_ID, PACKAGE, "stackstring")
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    functions = args["analysis"]["functions"]
    total = sum(len(function["writes"]) for function in functions)
    if total > MAX_TOTAL_WRITES:
        raise LimitExceededError(f"the analysis holds {total} stack writes; one call accepts at most "
                                 f"{MAX_TOTAL_WRITES} (split the functions over several calls)",
                                 details={"writes": total, "max_writes": MAX_TOTAL_WRITES})
    if "operations" in args and args["auto_decode"]:
        raise InputError("pass operations or auto_decode, not both")
    ops = _parse_operations(ctx, args["operations"]) if "operations" in args else None
    mode = "auto" if args["auto_decode"] else ("decode" if ops is not None else "plain")
    options = {"min_length": args["min_length"], "min_printable_ratio": args["min_printable_ratio"]}
    seen = set()
    summaries = []
    items = []
    auto_spent = 0
    auto_skipped: List[int] = []
    for index, function in enumerate(functions):
        ctx.check()
        where = f"$.analysis.functions[{index}]"
        start = parse_address(function["address"], f"{where}.address")
        if start in seen:
            raise InputError(f"{where}: the function {start:#x} is listed twice; merge its writes into one entry")
        seen.add(start)
        name = function.get("name")
        writes = _writes(stackstring, function, where, args["byteorder"])
        decodings: List[Any] = []
        skipped = False
        try:
            if mode == "auto":
                cost = _auto_decode_cost(stackstring, writes, args["min_length"])
                skipped = auto_spent + cost > MAX_AUTO_DECODE_COST
                if not skipped:
                    auto_spent += cost
                    strings, decodings = stackstring.recover_stack_strings_auto(writes, **options)
            if mode != "auto" or skipped:
                strings = stackstring.recover_stack_strings(writes, opcodes=ops, **options)
        except errors.ParseError as exc:
            raise InputError(f"{where}: the stack writes cannot be assembled: {exc}") from None
        if skipped:
            auto_skipped.append(start)
        if len(decodings) > MAX_DECODINGS_PER_FUNCTION:
            ctx.mark_truncated(f"function {start:#x}: only the first {MAX_DECODINGS_PER_FUNCTION} of "
                               f"{len(decodings)} block decodings are listed")
        summaries.append({
            "address": hex_address(start), "name": name, "writes": len(writes), "strings": len(strings),
            "auto_decode_skipped": skipped,
            "decodings": [{"stack_offset": _number(item.offset),
                           "stack_offset_text": report.format_stack_offset(item.offset), "length": item.length,
                           "operations": stackstring.format_opcodes(item.guess.ops),
                           "text_bytes_before": item.guess.baseline, "text_bytes_after": item.guess.coverage}
                          for item in decodings[:MAX_DECODINGS_PER_FUNCTION]],
        })
        for item in strings:
            entry = {"function": hex_address(start), "function_name": name, "address": hex_address(item.address),
                     "stack_offset": _number(item.offset), "stack_offset_text": report.format_stack_offset(item.offset)}
            entry.update(_value(item.value))
            entry.update({"encoding": item.encoding, "length": item.length, "decoded": item.decoded,
                          "overwritten": item.overwritten})
            items.append(entry)
    if auto_skipped:
        ctx.mark_truncated(f"auto-detection would take too long for {len(auto_skipped)} function(s) (first "
                           f"{auto_skipped[0]:#x}); their stack strings were recovered without decoding "
                           "(auto_decode_skipped). Call again with fewer functions, or pass operations")
    if not items:
        ctx.warn("no stack string was found in the supplied writes; stores that were not supplied (non-constant "
                 "values, stores through pointers MLIL did not resolve to the stack) can hide strings")
    data = {"mode": mode, "operations": None if ops is None else stackstring.format_opcodes(ops),
            "functions": summaries, "strings": _fit_page(ctx, items, args, "stack string")}
    return ToolResult(data)


# ---------------------------------------------------------------------------
# tool specifications
# ---------------------------------------------------------------------------

_SCAN_ARGUMENTS: Dict[str, Dict[str, Any]] = {
    "path": dict(PATH_SCHEMA),
    "kinds": {"type": "array", "minItems": 1, "maxItems": len(KINDS), "uniqueItems": True,
              "items": {"enum": list(KINDS)}, "default": DEFAULT_KINDS,
              "description": "String layouts to look for (default: the plugin's defaults delphi, delphi_rtti, "
              "windows_structs, string_tables). delphi: Delphi/Free Pascal AnsiString and UnicodeString literals; "
              "delphi_rtti: class, field and method names behind Delphi VMTs; delphi_heap: heap strings (memory "
              "dumps); windows_structs: UNICODE_STRING/ANSI_STRING; bstr; short_strings: Delphi ShortStrings; "
              "prefixed_chains: runs of length-prefixed strings; string_tables: PE RT_STRING resources; "
              "std_strings: std::string/std::wstring objects."},
    "include_code": {"type": "boolean", "default": True,
                     "description": "Also scan executable sections (default true)."},
    "relaxed_counted": {"type": "boolean", "default": False,
                        "description": "Memory-dump mode for UNICODE_STRING/ANSI_STRING: accept nonzero padding "
                        "and buffers without a terminator (default false)."},
    "std_compiler": {"enum": list(STD_COMPILERS), "default": "auto",
                     "description": "std::string layout; 'auto' (default): msvc for PE, libstdc++ for ELF, libc++ "
                     "for Mach-O."},
    "std_char_type": {"enum": list(STD_CHAR_TYPES), "default": "char+wchar_t",
                      "description": "std::basic_string character types to look for (default char+wchar_t; "
                      "wchar_t is 2 bytes for PE files, 4 otherwise)."},
    "min_length": dict(_MIN_LENGTH),
    **_target_arguments(),
    **_paging("string"),
}

_IDENTIFY_ARGUMENTS: Dict[str, Dict[str, Any]] = {
    "path": dict(PATH_SCHEMA),
    "address": address_schema("Address of the string's first character or header (a virtual address for PE "
                              "images, base + file offset with mapping 'file'). Give this or file_offset."),
    "file_offset": {"type": "integer", "minimum": 0, "description": "File offset of the string's first character "
                    "or header, instead of address."},
    "follow_pointer": {"type": "boolean", "default": True,
                       "description": "Also report the string a pointer stored at the address refers to "
                       "(default true)."},
    **_target_arguments(),
}

_POINTER_ARGUMENTS: Dict[str, Dict[str, Any]] = {
    "path": dict(PATH_SCHEMA),
    "addresses": {"type": "array", "minItems": 1, "maxItems": MAX_POINTERS,
                  "items": address_schema("A pointer value: the address a constant in code refers to."),
                  "description": "Pointer values to resolve, for example constant operands of instructions or "
                  "HLIL expressions from Binary Ninja, or any address in the file."},
    "short_strings": {"type": "boolean", "default": True,
                      "description": "Also accept Delphi ShortStrings at the pointer (default true)."},
    "fallback_layouts": {"type": "boolean", "default": True,
                         "description": "When no pointer layout matches, list the layouts that match the bytes "
                         "there, as the plugin's command does (default true)."},
    **_target_arguments(),
}

_TABLE_ARGUMENTS: Dict[str, Dict[str, Any]] = {
    "path": dict(PATH_SCHEMA),
    "min_length": {"type": "integer", "minimum": 1, "maximum": 1024, "default": 1,
                   "description": "Fewest characters a table string needs (default 1)."},
    "min_printable_ratio": {"type": "number", "minimum": 0, "maximum": 1, "default": 0.9,
                            "description": "Share of printable characters a string needs (default 0.9)."},
    **_paging("string"),
}

_DECODE_OPTIONS: Dict[str, Dict[str, Any]] = {
    "operations": dict(_OPERATIONS),
    "min_length": dict(_MIN_LENGTH),
    "min_printable_ratio": {"type": "number", "minimum": 0, "maximum": 1, "default": 0.9,
                            "description": "Share of printable characters a decoded string needs (default 0.9)."},
    **_paging("decoded string"),
}

_RANGE_ARGUMENTS: Dict[str, Dict[str, Any]] = {
    "path": dict(PATH_SCHEMA),
    "address": address_schema("Start of the encoded bytes (a virtual address for PE images, base + file offset "
                              "with mapping 'file'). Give this or file_offset."),
    "file_offset": {"type": "integer", "minimum": 0, "description": "File offset of the encoded bytes, instead "
                    "of address."},
    "length": {"type": "integer", "minimum": 1, "maximum": MAX_SELECTION,
               "description": f"Number of bytes to decode (at most {MAX_SELECTION})."},
    **_DECODE_OPTIONS,
    **_mapping_arguments(),
}

_BYTES_ARGUMENTS: Dict[str, Dict[str, Any]] = {
    "data_hex": {**hex_bytes_schema("The encoded bytes, two hex digits per byte (for example from bn_bytes_at).",
                                    MAX_SELECTION), "minLength": 2},
    **_DECODE_OPTIONS,
}

_WRITE_SCHEMA = object_schema(
    {
        "offset": {"type": "integer", "minimum": -SAFE_INTEGER, "maximum": SAFE_INTEGER,
                   "description": "Stack offset of the first written byte, as Binary Ninja numbers stack "
                   "variables (var_28 is -0x28 = -40; the storage offset bn_stack_frame reports)."},
        "address": address_schema("Address of the MLIL instruction that performs the store (get_il)."),
        "size": {"type": "integer", "minimum": 1, "maximum": 64,
                 "description": "Bytes written by the store (the MLIL instruction's size)."},
        "value": {"type": ["integer", "string"], "pattern": _INT_TEXT,
                  "description": "The constant stored (MLIL_CONST / MLIL_CONST_PTR, or a constant MLIL data flow "
                  "knows); an integer, or a decimal / 0x hex string (needed beyond +-(2**53-1), such as an 8-byte "
                  "immediate), negative values allowed. Needs size."},
        "data_hex": hex_bytes_schema("The stored bytes in memory order instead of value and size (MLIL_CONST_DATA "
                                     "or a constant loaded from read-only data).", 64),
    },
    ["offset", "address"],
)

_ANALYSIS_SCHEMA = object_schema(
    {
        "functions": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_FUNCTIONS,
            "description": "Functions and the constant stores into their stack frame, in MLIL instruction order. "
            "From Binary Ninja: call get_il with the MLIL of the function and keep every instruction that stores "
            "a constant into a stack variable (var_28 = 0x6c6c6548, *(&var_28 + 4) = 0x6f) as {offset, size, "
            "value, address}; bn_stack_frame gives the variables' offsets. Skip stores of non-constant values.",
            "items": object_schema(
                {
                    "address": address_schema("Start address of the function (bn_functions)."),
                    "name": {"type": "string", "maxLength": 1024, "description": "Function name (optional)."},
                    "writes": {"type": "array", "maxItems": MAX_WRITES_PER_FUNCTION, "items": _WRITE_SCHEMA,
                               "description": "The function's constant stack stores in instruction order "
                               "(later stores overwrite earlier bytes)."},
                },
                ["address", "writes"],
            ),
        },
    },
    ["functions"],
    description="Constant stack stores of one or more functions, read from Binary Ninja's MLIL.",
)

_STACK_ARGUMENTS: Dict[str, Dict[str, Any]] = {
    "analysis": _ANALYSIS_SCHEMA,
    "operations": {**_OPERATIONS, "description": "Decode operations applied to every stack block before the "
                   "strings are extracted (the plugin's 'Decode Stack Strings...'), for example 'xor_const 0x5a'. "
                   "Omit for plain stack strings."},
    "auto_decode": {"type": "boolean", "default": False,
                    "description": "Detect the best single-key decoding of each stack block (the plugin's 'Decode "
                    "Stack Strings (Auto-Detect)'); default false. Not together with operations. One call "
                    "auto-detects about 128 KiB of stack blocks; functions beyond that are recovered without "
                    "decoding and flagged auto_decode_skipped."},
    "byteorder": {"enum": ["little", "big"], "default": "little",
                  "description": "Byte order used to turn a value into bytes (the target's; default little)."},
    "min_length": dict(_MIN_LENGTH),
    "min_printable_ratio": {"type": "number", "minimum": 0, "maximum": 1, "default": 0.9,
                            "description": "Share of printable characters a string needs (default 0.9)."},
    **_paging("stack string"),
}

TOOLS = [
    define_tool(
        name="string-recognizers.scan",
        title="Scan a file for structured strings",
        description=(
            "Scan a file for strings stored in layouts a plain string search misses: Delphi/Free Pascal literals "
            "and RTTI names, UNICODE_STRING/ANSI_STRING, BSTR, ShortString, length-prefixed chains, std::string, "
            "and PE string tables. A PE file is mapped like the loader maps it, so addresses are virtual addresses "
            "as in Binary Ninja. Returns the mapping and segments, the settings used (code page, pointer size), "
            "counts per kind and a page of strings with address, kind, text, structure range and file offset."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(_SCAN_ARGUMENTS, ["path"]),
        impl=_scan,
        data_schema=SCAN_DATA,
    ),
    define_tool(
        name="string-recognizers.identify_string",
        title="Identify the string at an address",
        description=(
            "Try every string layout on the bytes at one address of a file (Delphi strings, BSTR, "
            "UNICODE_STRING/ANSI_STRING of both pointer sizes, std::string layouts, ShortString, 8/16/32/64-bit and "
            "ULEB128 length prefixes) and return the matching interpretations best first, plus the string a pointer "
            "stored at the address refers to."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(_IDENTIFY_ARGUMENTS, ["path"]),
        impl=_identify,
        data_schema=IDENTIFY_DATA,
    ),
    define_tool(
        name="string-recognizers.resolve_pointers",
        title="Resolve pointer values to strings",
        description=(
            "Resolve constant pointer values to the strings they refer to in a file, as the plugin's decompiler "
            "string recognizer does: the first character of a Delphi literal or BSTR, a UNICODE_STRING/ANSI_STRING "
            "or a ShortString. Returns, per pointer, whether it is mapped and the string found (or the layouts that "
            "match there)."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(_POINTER_ARGUMENTS, ["path", "addresses"]),
        impl=_resolve_pointers,
        data_schema=POINTERS_DATA,
    ),
    define_tool(
        name="string-recognizers.list_string_tables",
        title="List the string tables of a PE file",
        description=(
            "List the strings of a PE file's RT_STRING resources with their string IDs and language IDs, the "
            "version resource's translations, and the ANSI code page the resources imply."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(_TABLE_ARGUMENTS, ["path"]),
        impl=_string_tables,
        data_schema=TABLES_DATA,
    ),
    define_tool(
        name="string-recognizers.decode_range",
        title="Decode an encoded byte range of a file",
        description=(
            "Decode a byte range of a file with given xor/add/rotate/index/key/16-bit operations, or with the "
            "single-key operation detected automatically, and return the operations used, the detected "
            "alternatives, a preview of the decoded bytes and the plausible strings in them with their addresses."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(_RANGE_ARGUMENTS, ["path", "length"]),
        impl=_decode_range,
        data_schema=DECODE_RANGE_DATA,
    ),
    define_tool(
        name="string-recognizers.decode_bytes",
        title="Decode encoded bytes",
        description=(
            "Decode supplied bytes with given xor/add/rotate/index/key/16-bit operations, or with the single-key "
            "operation detected automatically, and return the operations used, the detected alternatives, a "
            "preview of the decoded bytes and the plausible strings in them with their offsets."
        ),
        requirement=NONE,
        input_schema=object_schema(_BYTES_ARGUMENTS, ["data_hex"]),
        impl=_decode_bytes,
        data_schema=DECODE_BYTES_DATA,
    ),
    define_tool(
        name="string-recognizers.find_stack_strings",
        title="Find stack strings in supplied stack stores",
        description=(
            "Rebuild the strings functions assemble on their stack from the constant stores the caller read from "
            "Binary Ninja's MLIL, optionally decoding each stack block with given or auto-detected operations. "
            "Overwritten versions of a buffer are reported too. Returns per-function counts and decodings and a "
            "page of strings with the storing instruction, stack offset, encoding and text."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["get_il", "bn_stack_frame", "bn_functions"],
        input_schema=object_schema(_STACK_ARGUMENTS, ["analysis"]),
        impl=_stack_strings,
        data_schema=STACK_DATA,
    ),
]
