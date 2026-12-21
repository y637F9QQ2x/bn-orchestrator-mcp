"""Adapter for the nt-types plugin (NT Native Types).

Tools by requirement:

* ``raw_bytes`` -- PE headers and data directories (``parse_pe``), the export and import tables
  (``list_exports``, ``list_imports``) and direct system-call stubs at exported functions or supplied
  addresses (``find_syscall_stubs``), all parsed from the file bytes by ``nt_types.core.pe`` and
  ``nt_types.core.syscalls`` exactly as the plugin parses the file behind a Binary Ninja view.
* ``none`` -- the bundled knowledge of the plugin: the catalogue of NT structures, enumerations and ntdll
  prototypes (``list_types``), the member layout of one structure in a chosen Windows build
  (``list_members``), member path and offset lookups (``resolve_members``) and ntdll prototypes for
  symbol names (``resolve_prototypes``).
* ``bn_analysis`` -- FS/GS segment accesses classified as TEB/KPCR member accesses
  (``classify_segment_accesses``).  Instruction boundaries and known register values are Binary Ninja
  analysis, so the caller supplies the instructions; the tool never disassembles the file itself.
"""

from __future__ import annotations

import difflib
import re
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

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

PLUGIN_ID = "nt-types"
PACKAGE = "nt_types"

# Caps taken from the core (nt_types.core.pe): the parsers never return more than these.
MAX_SECTIONS = 0xFFFF  # pe.MAX_SECTIONS (NumberOfSections is a WORD)
MAX_EXCEPTION_ENTRIES = 0x100000  # pe.MAX_EXCEPTION_ENTRIES (RUNTIME_FUNCTION entries counted)
MAX_IMPORT_MODULES = 4096  # pe.MAX_IMPORT_DESCRIPTORS
MAX_TLS_CALLBACKS = 1024  # pe.MAX_TLS_CALLBACKS
MAX_DEBUG_ENTRIES = 64  # pe.MAX_DEBUG_ENTRIES
MAX_BOUND_IMPORTS = 1024  # pe.MAX_BOUND_IMPORTS
MAX_CERTIFICATES = 64  # pe.MAX_CERTIFICATES
MAX_DIRECTORIES = 16
MAX_LOAD_CONFIG_FIELDS = 14  # pe._LOAD_CONFIG_FIELDS
# Argument bounds of this adapter.
MAX_STUB_ADDRESSES = 4096
MAX_NAMES = 1000
MAX_LOOKUPS = 256
MAX_INSTRUCTIONS = 10_000
MAX_FUNCTIONS = 10_000
MAX_INSTRUCTION_BYTES = 15  # detector.MAX_INSTRUCTION_LENGTH
#: Bytes read at a candidate function start, as the plugin does (``bv.read(func.start, 48)``).
STUB_WINDOW = 48
#: Work limits of one core parse (headers or one directory).  The core caps every table, but some caps
#: multiply (4096 import descriptors x 16384 thunks each, 16384 resource entries naming one 128 KiB string):
#: a crafted file of a few hundred KiB would make the parser run for many minutes or allocate gigabytes.
#: Legitimate directories need a small fraction of these: across the 600 largest System32 PE files no parse
#: needed more than ~17k reads or ~320 KiB (dui70.dll exports, WsmSvc.dll export names); the core's own cap
#: of 65536 named exports needs ~0.33M reads.
MAX_READER_OPS = 500_000
MAX_READER_BYTES = 16 * 1024 * 1024
#: The core parsers poll the call's deadline and cancellation every this many reads.
READER_CHECK_EVERY = 4096
#: Most modules listed in a parse_pe import summary, and most bound-import entries (each name may be 512
#: characters; 4096 of them would not fit a response).  list_imports pages through every import.
MAX_SUMMARY_MODULES = 256
MAX_LISTED_BOUND_IMPORTS = 256
#: Most sections listed by parse_pe.  The core accepts up to MAX_SECTIONS (65535) sections; every one
#: is parsed and counted in headers.number_of_sections, but a response listing all of them would not fit.
MAX_LISTED_SECTIONS = 1024
#: Largest integer JSON carries exactly (larger 64-bit values are emitted as hex strings).
MAX_SAFE_INTEGER = (1 << 53) - 1
#: Builds of nt_types.core.builds.BUILD_KEYS (oldest first); the core rejects any other value.
BUILD_KEYS = ("7sp1", "8.1", "1507", "1809", "22h2", "24h2")
DEFAULT_BUILD = "24h2"
SYSCALL_TABLES = ("24h2", "none")
ARCHITECTURES = ("x86", "x64")

#: The core fills module-level caches lazily (layout tables per build in detector and headers, the
#: support-type table in prototypes): serialize the calls that touch them.
_CORE_LOCK = threading.Lock()

_MACHINES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64", 0xA641: "arm64ec", 0x1C4: "armnt", 0x200: "ia64"}
_SUBSYSTEMS = {
    1: "native", 2: "windows_gui", 3: "windows_cui", 5: "os2_cui", 7: "posix_cui", 8: "native_windows",
    9: "windows_ce_gui", 10: "efi_application", 11: "efi_boot_service_driver", 12: "efi_runtime_driver",
    13: "efi_rom", 14: "xbox", 16: "windows_boot_application",
}
_DIRECTORY_NAMES = (
    "export", "import", "resource", "exception", "security", "base_relocation", "debug", "architecture",
    "global_pointer", "tls", "load_config", "bound_import", "iat", "delay_import", "clr", "reserved",
)
_DEBUG_TYPES = {
    1: "coff", 2: "codeview", 3: "fpo", 4: "misc", 5: "exception", 6: "fixup", 7: "omap_to_src",
    8: "omap_from_src", 9: "borland", 10: "reserved10", 11: "clsid", 12: "vc_feature", 13: "pogo", 14: "iltcg",
    15: "mpx", 16: "repro", 17: "embedded_portable_pdb", 19: "pdb_checksum", 20: "ex_dllcharacteristics",
}
_IDENTIFIER = r"^[A-Za-z_][A-Za-z0-9_]*$"
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
INT = {"type": "integer", "minimum": 0}
INT_OR_NULL = {"type": ["integer", "null"], "minimum": 0}
STR_OR_NULL = {"type": ["string", "null"]}
PAGE_KEYS = ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]


def _page_schema(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": PAGE_KEYS,
        "properties": {"items": {"type": "array", "items": item}, "total": INT, "returned": INT},
    }


def _closed(properties: Dict[str, Any]) -> Dict[str, Any]:
    """Output schema of an object with exactly ``properties``, all required."""
    return {"type": "object", "required": sorted(properties), "properties": properties}


# ---------------------------------------------------------------------------
# shared argument schemas
# ---------------------------------------------------------------------------

MAPPED_SCHEMA = {
    "type": "boolean",
    "default": False,
    "description": "True when the file is a memory image (a dump in which an RVA is the file offset) instead of "
    "a PE file on disk; default false.",
}
BUILD_SCHEMA = {
    "type": "string",
    "enum": list(BUILD_KEYS),
    "default": DEFAULT_BUILD,
    "description": "Windows build whose layouts the PEB, TEB, loader, process-parameter, KPCR and shared-data "
    "structures follow: 7sp1, 8.1, 1507, 1809, 22h2 or 24h2 (default 24h2). Other bundled types are the same "
    "in every build.",
}
TYPE_NAME_SCHEMA = {
    "type": "string",
    "minLength": 1,
    "maxLength": 128,
    "pattern": _IDENTIFIER,
    "description": "Name of a bundled structure, union or enumeration, for example TEB64, PEB32, "
    "KUSER_SHARED_DATA or IMAGE_NT_HEADERS64 (nt-types.list_types lists them).",
}
BITNESS_SCHEMA = {
    "type": "integer",
    "enum": [32, 64],
    "description": "Pointer size in bits for a structure whose layout depends on it; default: the bitness its "
    "name implies (TEB32, TEB64), else 64.",
}


# ---------------------------------------------------------------------------
# core access helpers
# ---------------------------------------------------------------------------

def _core(ctx: CallContext, module: str) -> Any:
    return ctx.import_core(PLUGIN_ID, PACKAGE, module)


def _parse_error(ctx: CallContext) -> type:
    return _core(ctx, "errors").ParseError


def _snake(name: str) -> str:
    return _CAMEL.sub("_", name).lower()


def _section_flags(characteristics: int) -> str:
    return "".join(letter if characteristics & bit else "-" for letter, bit in
                   (("R", 0x40000000), ("W", 0x80000000), ("X", 0x20000000)))


def _json_int(value: int) -> Any:
    """``value`` as a JSON integer, or as hex text when JSON cannot carry it exactly (above 2**53-1)."""
    return value if value <= MAX_SAFE_INTEGER else hex_address(value)


class _WorkLimit(Exception):
    """A core parser exceeded MAX_READER_OPS / MAX_READER_BYTES.

    Deliberately not a ParseError: the core catches its ParseError in places (an unreadable name is
    skipped), and this must leave the core at once.
    """


#: The budgeted reader class, built once per imported nt_types.core.reader (the core is imported lazily).
_SOURCE_CLASSES: Dict[Any, type] = {}


def _source_class(reader: Any) -> type:
    """A ``reader.SourceReader`` over an in-memory buffer that counts the core's reads.

    The core's parsers take a SourceReader where they take bytes (the plugin passes one over a Binary
    Ninja view) and then read only through it.  This one serves the reads from the buffer exactly like
    ``reader.ByteReader`` and adds two things the core lacks: a limit on reads and bytes per parse
    (:class:`_WorkLimit`) and polling of the call's deadline and cancellation, so a slow parse ends
    with ``timeout``/``cancelled`` instead of running on after the call was abandoned.

    Every public ByteReader accessor is served from the buffer and counted, including one a newer core
    adds that is not named below (it is wrapped generically after the class is built), and the paged
    callback path of SourceReader reads from the buffer too, so no inherited method can reach a missing
    callback or skip the budget.
    """
    base, plain = reader.SourceReader, reader.ByteReader
    cached = _SOURCE_CLASSES.get(base)
    if cached is not None:
        return cached

    class _BudgetedSource(base):  # type: ignore[misc,valid-type]
        def __init__(self, data: bytes, ctx: CallContext, what: str) -> None:
            plain.__init__(self, data)  # data and size, as ByteReader
            self._pages = {}
            self.ctx = ctx
            self.what = what
            self.ops = 0
            self.spent = 0

        def _tick(self) -> None:
            self.ops += 1
            if self.ops > MAX_READER_OPS:
                raise _WorkLimit(f"needs more than {MAX_READER_OPS} reads to parse")
            if not self.ops % READER_CHECK_EVERY:
                self.ctx.check()

        def _spend(self, count: int) -> None:
            self.spent += max(count, 0)
            if self.spent > MAX_READER_BYTES:
                raise _WorkLimit(f"needs more than {MAX_READER_BYTES} bytes of reads to parse")

        def has(self, offset: int, length: int) -> bool:
            self._tick()
            return plain.has(self, offset, length)

        # ByteReader's accessors over self.data; each checks bounds through self.has (one tick).
        require = plain.require
        u8 = plain.u8
        u16 = plain.u16
        u32 = plain.u32
        i32 = plain.i32
        u64 = plain.u64
        uint = plain.uint

        def bytes_at(self, offset: int, length: int, what: str = "bytes") -> bytes:
            self._spend(length)
            return plain.bytes_at(self, offset, length, what)

        def cstring(self, offset: int, max_len: int, what: str = "string") -> bytes:
            self._tick()
            raw = plain.cstring(self, offset, max_len, what)
            self._spend(len(raw) + 1)
            return raw

        def _read(self, start: int, length: int) -> bytes:
            # SourceReader's page callback (shadows its slot): any SourceReader method not served from
            # ByteReader still reads this buffer, within the budget.
            self._tick()
            self._spend(length)
            return self.data[max(start, 0):max(start, 0) + max(length, 0)]

    def _counted(method: Callable[..., Any]) -> Callable[..., Any]:
        def accessor(self: Any, *args: Any, **kwargs: Any) -> Any:
            self._tick()
            return method(self, *args, **kwargs)

        accessor.__name__ = getattr(method, "__name__", "accessor")
        accessor.__doc__ = getattr(method, "__doc__", None)
        return accessor

    for name in dir(plain):  # a ByteReader accessor added by a newer core, e.g. readable()
        method = getattr(plain, name)
        if not name.startswith("_") and callable(method) and name not in vars(_BudgetedSource):
            setattr(_BudgetedSource, name, _counted(method))

    _SOURCE_CLASSES[base] = _BudgetedSource
    return _BudgetedSource


class _Image:
    """The PE file of a raw_bytes call: its bytes, parsed headers and the core modules that read it."""

    def __init__(self, ctx: CallContext, mapped: bool) -> None:
        binary = ctx.binary
        binary.require_format("pe")  # unsupported_binary for ELF, Mach-O, DOS-only MZ, raw and empty files
        self.ctx = ctx
        self.name = binary.name
        self.data = binary.data
        self.mapped = mapped
        self.pe = _core(ctx, "pe")
        self.ParseError = _parse_error(ctx)
        self._source = _source_class(_core(ctx, "reader"))
        if binary.size > self.pe.MAX_INPUT:
            raise LimitExceededError(
                f"{binary.name} is {binary.size} bytes; the nt-types PE parser reads at most {self.pe.MAX_INPUT}",
                details={"max_bytes": self.pe.MAX_INPUT},
            )
        try:
            self.headers = self.pe.parse_headers(self.source("PE headers"))
        except self.ParseError as exc:
            raise AnalysisError(f"{binary.name} has a PE signature but its headers cannot be parsed: {exc}") from None
        except _WorkLimit as exc:  # pragma: no cover - the headers need a few hundred reads at most
            raise LimitExceededError(f"the PE headers of {binary.name} {exc}") from None
        self.malformed: List[str] = []

    def source(self, what: str) -> Any:
        """A fresh budgeted reader over the file for one core parse."""
        return self._source(self.data, self.ctx, what)

    def attempt(self, what: str, action: Callable[[], Any]) -> Tuple[bool, Any]:
        """Run one directory parser; a malformed directory becomes a warning, as in the plugin."""
        try:
            return True, action()
        except self.ParseError as exc:
            self.malformed.append(what)
            self.ctx.warn(f"the {what} is malformed and was skipped: {exc}")
            return False, None
        except _WorkLimit as exc:
            self.malformed.append(what)
            self.ctx.mark_truncated(f"the {what} {exc} (a crafted or corrupt table) and was skipped")
            return False, None

    def _parse(self, parser: str) -> Any:
        function = getattr(self.pe, f"parse_{parser}")
        return function(self.source(_DIRECTORY_LABELS[parser]), self.headers, mapped=self.mapped)

    def directory(self, parser: str) -> Tuple[bool, Any]:
        """``(parsed, result)`` of ``pe.parse_<parser>``; ``(False, None)`` when the directory is malformed."""
        return self.attempt(_DIRECTORY_LABELS[parser], lambda: self._parse(parser))

    def require(self, parser: str) -> Any:
        """``pe.parse_<parser>`` for a tool that needs that directory: a malformed one fails the call."""
        label = _DIRECTORY_LABELS[parser]
        try:
            return self._parse(parser)
        except self.ParseError as exc:
            raise AnalysisError(f"the {label} of {self.name} is malformed: {exc}") from None
        except _WorkLimit as exc:
            raise LimitExceededError(
                f"the {label} of {self.name} {exc} (a crafted or corrupt table)",
                details={"max_reads": MAX_READER_OPS, "max_read_bytes": MAX_READER_BYTES},
            ) from None

    @property
    def arch(self) -> Optional[str]:
        return {0x14C: "x86", 0x8664: "x64"}.get(self.headers.machine)

    def va(self, rva: int) -> int:
        """The virtual address of ``rva`` (wrapped to the pointer size, as the loader computes it)."""
        return (self.headers.image_base + rva) & ((1 << self.headers.bitness) - 1)

    def code_at(self, rva: int) -> Optional[bytes]:
        """Up to STUB_WINDOW bytes of the image at ``rva``; ``None`` when no file bytes back it.

        Only bytes that the image maps at consecutive RVAs are returned: at the end of a section's file
        data the next file bytes belong to another section (or the overlay), not to this code.
        """
        headers = self.headers
        offset = headers.rva_to_offset(rva, mapped=self.mapped)
        if offset is None or offset >= len(self.data):
            return None
        length = min(STUB_WINDOW, len(self.data) - offset)
        if headers.rva_to_offset(rva + length - 1, mapped=self.mapped) != offset + length - 1:
            length = 1
            while length < STUB_WINDOW and offset + length < len(self.data) and \
                    headers.rva_to_offset(rva + length, mapped=self.mapped) == offset + length:
                length += 1
        return self.data[offset:offset + length]


#: What each directory parser of nt_types.core.pe reads, as warnings name it.
_DIRECTORY_LABELS = {
    "exports": "export directory", "imports": "import directory", "delay_imports": "delay-load import directory",
    "tls": "TLS directory", "load_config": "load configuration", "debug": "debug directory",
    "exceptions": "exception directory", "relocations": "base relocation directory",
    "resources": "resource directory", "bound_imports": "bound import directory", "clr": "CLR header",
    "certificates": "certificate table",
}


def _resolve_prototype(prototypes: Any, name: Optional[str]) -> Optional[str]:
    return prototypes.resolve(name) if name else None


# ---------------------------------------------------------------------------
# nt-types.parse_pe
# ---------------------------------------------------------------------------

def _modules(descriptors: Any) -> List[Dict[str, Any]]:
    return [{"name": item.dll_name, "functions": len(item.thunks),
             "by_ordinal": sum(1 for thunk in item.thunks if thunk.ordinal is not None)} for item in descriptors]


def _import_summary(ctx: CallContext, what: str, ok: bool, descriptors: Any) -> Optional[Dict[str, Any]]:
    if not ok:
        return None
    modules = _modules(descriptors)
    listed = modules[:MAX_SUMMARY_MODULES]
    if len(listed) < len(modules):
        ctx.mark_truncated(f"the {what} summary lists the first {len(listed)} of {len(modules)} modules "
                           "(nt-types.list_imports pages through all of them)")
    return {"module_count": len(modules), "function_count": sum(item["functions"] for item in modules),
            "modules": listed, "modules_truncated": len(listed) < len(modules)}


def _load_config_fields(values: Dict[str, int]) -> List[Dict[str, Any]]:
    fields = []
    for name in sorted(values, key=_snake):
        value = values[name]
        if name.endswith("Count"):  # a pointer-sized count: 8 bytes in a PE32+ image
            fields.append({"field": _snake(name), "value": _json_int(value)})
        else:  # a VA, or the GuardFlags word; 0 means the field is not set
            fields.append({"field": _snake(name), "value": hex_address(value) if value else None})
    return fields


def _parse_pe(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    image = _Image(ctx, args["mapped"])
    pe, headers = image.pe, image.headers
    prototypes = _core(ctx, "prototypes")

    ok_exports, exports = image.directory("exports")
    ok_imports, imports = image.directory("imports")
    ok_delay, delay = image.directory("delay_imports")
    ok_tls, tls = image.directory("tls")
    ok_config, config = image.directory("load_config")
    ok_debug, debug = image.directory("debug")
    ok_pdata, pdata = image.directory("exceptions")
    ok_relocs, relocs = image.directory("relocations")
    ok_rsrc, rsrc = image.directory("resources")
    ok_bound, bound = image.directory("bound_imports")
    ok_clr, clr = image.directory("clr")
    if image.mapped and headers.directory(pe.DIRECTORY_SECURITY)[0]:
        ctx.warn("the certificate table is not read: its directory holds a file offset, and this is a memory image")
        ok_certs, certs = True, ()
    else:
        ok_certs, certs = image.directory("certificates")

    if ok_imports:
        kind: Optional[str] = pe.image_kind(headers, imports)
    elif headers.subsystem in pe.NO_TEB_SUBSYSTEMS or headers.subsystem == pe.SUBSYSTEM_NATIVE:
        kind = pe.image_kind(headers, ())
    else:
        kind = None
        ctx.warn("the image kind (user or kernel mode) is unknown because the import directory cannot be read")
    segment_structure = {"user": f"TEB{headers.bitness}", "kernel": f"KPCR{headers.bitness}"}.get(kind or "")

    pdb = None
    debug_entries = []
    for entry in debug or ():
        codeview = None
        if entry.codeview is not None:
            codeview = {"guid": entry.codeview.guid, "age": entry.codeview.age,
                        "pdb_name": entry.codeview.pdb_name or None}
            if pdb is None:
                pdb = codeview
        debug_entries.append({
            "type": entry.type, "type_name": _DEBUG_TYPES.get(entry.type), "size": entry.size,
            "rva": hex_address(entry.rva) if entry.rva else None,
            "file_pointer": entry.pointer if entry.pointer else None, "codeview": codeview,
        })

    export_summary = None
    if ok_exports and exports is not None:
        export_summary = {
            "dll_name": exports.dll_name,
            "ordinal_base": exports.ordinal_base,
            "number_of_functions": exports.number_of_functions,
            "number_of_names": exports.number_of_names,
            "listed": len(exports.exports),
            "forwarded": sum(1 for item in exports.exports if item.forwarder is not None),
            "with_nt_prototype": sum(1 for item in exports.exports
                                     if _resolve_prototype(prototypes, item.name) is not None),
        }
    if ok_bound and len(bound) > MAX_LISTED_BOUND_IMPORTS:
        ctx.mark_truncated(f"bound_imports lists the first {MAX_LISTED_BOUND_IMPORTS} of {len(bound)} bound-import "
                           "entries")
    if len(headers.sections) > MAX_LISTED_SECTIONS:
        ctx.mark_truncated(f"sections lists the first {MAX_LISTED_SECTIONS} of {len(headers.sections)} sections")
    if pdata is not None and pdata.truncated:
        ctx.mark_truncated(f"the exception directory holds more than {pe.MAX_EXCEPTION_ENTRIES} entries; "
                           f"exception_entries counts the first {pdata.count}")

    return {
        "layout": "memory_image" if image.mapped else "file",
        "headers": {
            "bitness": headers.bitness,
            "machine": hex_address(headers.machine),
            "machine_name": _MACHINES.get(headers.machine),
            "number_of_sections": headers.number_of_sections,
            "time_date_stamp": headers.time_date_stamp,
            "characteristics": hex_address(headers.characteristics),
            "dll": bool(headers.characteristics & 0x2000),
            "entry_point_rva": hex_address(headers.entry_point),
            "image_base": hex_address(headers.image_base),
            "section_alignment": headers.section_alignment,
            "file_alignment": headers.file_alignment,
            "size_of_image": headers.size_of_image,
            "size_of_headers": headers.size_of_headers,
            "subsystem": headers.subsystem,
            "subsystem_name": _SUBSYSTEMS.get(headers.subsystem),
            "dll_characteristics": hex_address(headers.dll_characteristics),
        },
        "image_kind": kind,
        "segment_structure": segment_structure,
        "sections": [
            {"name": section.name, "virtual_address": hex_address(section.virtual_address),
             "virtual_size": section.virtual_size, "raw_offset": section.raw_offset, "raw_size": section.raw_size,
             "characteristics": hex_address(section.characteristics),
             "flags": _section_flags(section.characteristics)}
            for section in headers.sections[:MAX_LISTED_SECTIONS]
        ],
        "data_directories": [
            {"index": index, "name": _DIRECTORY_NAMES[index], "rva": hex_address(rva), "size": size}
            for index, (rva, size) in enumerate(headers.data_directories) if rva
        ],
        "exports": export_summary,
        "imports": _import_summary(ctx, "import", ok_imports, imports),
        "delay_imports": _import_summary(ctx, "delay-load import", ok_delay, delay),
        "tls": None if tls is None else {
            "start_address": hex_address(tls.start_address), "end_address": hex_address(tls.end_address),
            "index_address": hex_address(tls.index_address),
            "callbacks_address": hex_address(tls.callbacks_address) if tls.callbacks_address else None,
            "callbacks": [hex_address(value) for value in tls.callbacks],
        },
        "load_config": None if config is None else {"size": config.size,
                                                      "fields": _load_config_fields(dict(config.values))},
        "debug": debug_entries if ok_debug else None,
        "pdb": pdb,
        "exception_entries": None if pdata is None else pdata.count,
        "relocations": None if not ok_relocs or not headers.directory(pe.DIRECTORY_BASERELOC)[0] else {
            "blocks": len(relocs), "entries": sum(block.entry_count for block in relocs)},
        "resources": None if rsrc is None else {
            "directories": len(rsrc.directories), "named_entries": len(rsrc.strings),
            "data_entries": len(rsrc.data)},
        "bound_imports": None if not ok_bound else [
            {"module": item.module, "forwarder_refs": item.forwarder_refs}
            for item in bound[:MAX_LISTED_BOUND_IMPORTS]],
        "clr": None if clr is None else {
            "size": clr.size, "flags": hex_address(clr.flags), "metadata_rva": hex_address(clr.metadata_rva),
            "metadata_size": clr.metadata_size},
        "certificates": None if not ok_certs else [
            {"file_offset": item.offset, "length": item.length, "revision": hex_address(item.revision),
             "type": item.type} for item in certs],
        "malformed": list(image.malformed),
    }


_IMPORT_SUMMARY = {
    "type": ["object", "null"],
    "required": ["module_count", "function_count", "modules", "modules_truncated"],
    "properties": {
        "module_count": {"type": "integer", "minimum": 0, "maximum": MAX_IMPORT_MODULES},
        "function_count": INT,
        "modules": {"type": "array", "maxItems": MAX_SUMMARY_MODULES, "items": _closed(
            {"name": STR_OR_NULL, "functions": INT, "by_ordinal": INT})},
        "modules_truncated": {"type": "boolean"},
    },
}

#: One PE section as parse_pe lists it (name and sizes from nt_types.core.pe.Section).
_SECTION_ITEM = _closed({
    "name": {"type": "string", "description": "Section name, for example .text (up to 8 characters)."},
    "virtual_address": dict(HEX, description="RVA where the section is mapped."),
    "virtual_size": dict(INT, description="Size in bytes of the section once mapped."),
    "raw_offset": dict(INT, description="File offset of the section's raw data (PointerToRawData)."),
    "raw_size": dict(INT, description="Size in bytes of the raw data in the file (SizeOfRawData)."),
    "characteristics": dict(HEX, description="IMAGE_SCN_* section characteristics bitmask."),
    "flags": {"type": "string", "description": "Readable/writable/executable summary of the characteristics, "
              "for example R-X; a dash where the bit is clear."},
})
#: One used data directory as parse_pe lists it (only directories with a non-zero RVA are listed).
_DIRECTORY_ITEM = _closed({
    "index": dict(INT, description="Data-directory index, 0 (export) to 15 (reserved)."),
    "name": {"enum": list(_DIRECTORY_NAMES), "description": "Data-directory name for the index."},
    "rva": dict(HEX, description="RVA of the directory."),
    "size": dict(INT, description="Size in bytes of the directory."),
})
#: A CodeView (PDB) record, as the debug entries and the top-level pdb field carry it.
_CODEVIEW = {
    "type": ["object", "null"],
    "required": ["guid", "age", "pdb_name"],
    "properties": {
        "guid": {"type": "string", "description": "PDB GUID as hex text (the signature's GUID part)."},
        "age": dict(INT, description="PDB age (incremented on each rebuild)."),
        "pdb_name": dict(STR_OR_NULL, description="PDB path recorded in the record; null when empty."),
    },
}
#: One debug-directory entry as parse_pe lists it (nt_types.core.pe.DebugEntry).
_DEBUG_ENTRY = _closed({
    "type": dict(INT, description="IMAGE_DEBUG_TYPE_* value."),
    "type_name": {"enum": list(_DEBUG_TYPES.values()) + [None],
                  "description": "Name of the debug type, or null for an unrecognised type."},
    "size": dict(INT, description="Size in bytes of the debug data."),
    "rva": dict(HEX_OR_NULL, description="RVA of the debug data, or null when the entry gives none."),
    "file_pointer": dict(INT_OR_NULL, description="File offset of the debug data, or null when the entry gives none."),
    "codeview": _CODEVIEW,
})

PARSE_PE_DATA = {
    "type": "object",
    "required": ["layout", "headers", "image_kind", "segment_structure", "sections", "data_directories", "exports",
                 "imports", "delay_imports", "tls", "load_config", "debug", "pdb", "exception_entries",
                 "relocations", "resources", "bound_imports", "clr", "certificates", "malformed"],
    "properties": {
        "layout": {"enum": ["file", "memory_image"],
                   "description": "file: a PE on disk (RVAs resolved through the section table); memory_image: a "
                   "dump in which an RVA is the file offset."},
        "headers": {"type": "object", "required": [
            "bitness", "machine", "machine_name", "number_of_sections", "time_date_stamp", "characteristics", "dll",
            "entry_point_rva", "image_base", "section_alignment", "file_alignment", "size_of_image",
            "size_of_headers", "subsystem", "subsystem_name", "dll_characteristics"],
            "properties": {
                "bitness": {"enum": [32, 64], "description": "Pointer size in bits (32 for PE32, 64 for PE32+)."},
                "machine": dict(HEX, description="IMAGE_FILE_HEADER Machine value as a hex string."),
                "machine_name": {"enum": list(_MACHINES.values()) + [None],
                                 "description": "Name of the machine, or null when unrecognised."},
                "number_of_sections": dict(INT, description="Number of sections in the section table."),
                "time_date_stamp": dict(INT, description="PE TimeDateStamp (seconds since 1970, or a hash for a "
                                        "reproducible build)."),
                "characteristics": dict(HEX, description="IMAGE_FILE_* characteristics bitmask."),
                "dll": {"type": "boolean", "description": "True when the IMAGE_FILE_DLL characteristic is set."},
                "entry_point_rva": dict(HEX, description="AddressOfEntryPoint, an RVA."),
                "image_base": dict(HEX, description="Preferred load address (ImageBase)."),
                "section_alignment": dict(INT, description="In-memory section alignment in bytes."),
                "file_alignment": dict(INT, description="On-disk section alignment in bytes."),
                "size_of_image": dict(INT, description="Size in bytes of the image once mapped."),
                "size_of_headers": dict(INT, description="Size in bytes of all headers."),
                "subsystem": dict(INT, description="IMAGE_SUBSYSTEM_* value."),
                "subsystem_name": {"enum": list(_SUBSYSTEMS.values()) + [None],
                                   "description": "Name of the subsystem, or null when unrecognised."},
                "dll_characteristics": dict(HEX, description="IMAGE_DLLCHARACTERISTICS_* bitmask."),
            }},
        "image_kind": {"enum": ["user", "kernel", "no_teb", None],
                       "description": "Whether the image runs in user mode (FS/GS point at the TEB), kernel mode "
                       "(at the KPCR), has no TEB (a native/boot subsystem) or is unknown (null)."},
        "segment_structure": {"enum": ["TEB32", "TEB64", "KPCR32", "KPCR64", None],
                              "description": "Bundled structure FS/GS point at for this image's mode and bitness, "
                              "or null when the image kind is unknown."},
        "sections": {"type": "array", "maxItems": MAX_LISTED_SECTIONS, "items": _SECTION_ITEM},
        "data_directories": {"type": "array", "maxItems": MAX_DIRECTORIES, "items": _DIRECTORY_ITEM},
        "exports": {"type": ["object", "null"],
                    "required": ["dll_name", "ordinal_base", "number_of_functions", "number_of_names", "listed",
                                 "forwarded", "with_nt_prototype"],
                    "properties": {
                        "dll_name": dict(STR_OR_NULL, description="Name in the export directory, or null."),
                        "ordinal_base": dict(INT, description="Ordinal of the first export-address-table slot."),
                        "number_of_functions": dict(INT, description="Entries in the export address table."),
                        "number_of_names": dict(INT, description="Entries in the name pointer table."),
                        "listed": dict(INT, description="Exports the parser produced."),
                        "forwarded": dict(INT, description="Exports that forward to another DLL."),
                        "with_nt_prototype": dict(INT, description="Exports whose name resolves to a bundled ntdll "
                                                  "prototype."),
                    }},
        "imports": _IMPORT_SUMMARY,
        "delay_imports": _IMPORT_SUMMARY,
        "tls": {"type": ["object", "null"],
                "required": ["start_address", "end_address", "index_address", "callbacks_address", "callbacks"],
                "properties": {
                    "start_address": dict(HEX, description="Virtual address of the TLS raw-data start."),
                    "end_address": dict(HEX, description="Virtual address of the TLS raw-data end."),
                    "index_address": dict(HEX, description="Virtual address of the TLS index."),
                    "callbacks_address": dict(HEX_OR_NULL, description="Virtual address of the callback array, or "
                                              "null when there is none."),
                    "callbacks": {"type": "array", "maxItems": MAX_TLS_CALLBACKS, "items": HEX,
                                  "description": "Virtual addresses of the TLS callbacks."}}},
        "load_config": {"type": ["object", "null"], "required": ["size", "fields"], "properties": {
            "size": dict(INT, description="Size in bytes the load-configuration structure declares."),
            "fields": {"type": "array", "maxItems": MAX_LOAD_CONFIG_FIELDS,
                       "description": "Named load-configuration fields present in the structure.",
                       "items": _closed({
                           "field": {"type": "string", "description": "Field name in snake_case."},
                           "value": {"anyOf": [INT, HEX, {"type": "null"}],
                                     "description": "A pointer-sized count as an integer, a virtual address as a "
                                     "hex string, or null when the field is zero (not set)."}})}}},
        "debug": {"type": ["array", "null"], "maxItems": MAX_DEBUG_ENTRIES, "items": _DEBUG_ENTRY},
        "pdb": _CODEVIEW,
        "exception_entries": {"type": ["integer", "null"], "minimum": 0, "maximum": MAX_EXCEPTION_ENTRIES,
                              "description": "Count of RUNTIME_FUNCTION entries, or null when there is no exception "
                              "directory."},
        "relocations": {"type": ["object", "null"], "required": ["blocks", "entries"], "properties": {
            "blocks": dict(INT, description="Base-relocation blocks."),
            "entries": dict(INT, description="Relocation entries across all blocks.")}},
        "resources": {"type": ["object", "null"], "required": ["directories", "named_entries", "data_entries"],
                      "properties": {
                          "directories": dict(INT, description="Resource directory nodes."),
                          "named_entries": dict(INT, description="Named (string) resource entries."),
                          "data_entries": dict(INT, description="Resource data entries (leaves).")}},
        "bound_imports": {"type": ["array", "null"], "maxItems": MAX_LISTED_BOUND_IMPORTS, "items": _closed({
            "module": dict(STR_OR_NULL, description="Bound module name, or null when unreadable."),
            "forwarder_refs": dict(INT, description="Forwarder-reference entries that follow this module.")})},
        "clr": {"type": ["object", "null"], "required": ["size", "flags", "metadata_rva", "metadata_size"],
                "properties": {
                    "size": dict(INT, description="Size in bytes of the CLR header."),
                    "flags": dict(HEX, description="COMIMAGE_FLAGS_* bitmask."),
                    "metadata_rva": dict(HEX, description="RVA of the .NET metadata."),
                    "metadata_size": dict(INT, description="Size in bytes of the .NET metadata.")}},
        "certificates": {"type": ["array", "null"], "maxItems": MAX_CERTIFICATES, "items": _closed({
            "file_offset": dict(INT, description="File offset of the WIN_CERTIFICATE entry."),
            "length": dict(INT, description="Size in bytes of the entry."),
            "revision": dict(HEX, description="WIN_CERTIFICATE wRevision as a hex string."),
            "type": dict(INT, description="WIN_CERTIFICATE wCertificateType value.")})},
        "malformed": {"type": "array", "maxItems": 16, "items": {"type": "string"},
                      "description": "Names of directories that were malformed (or crafted to cost excessive work) "
                      "and were skipped."},
    },
}


# ---------------------------------------------------------------------------
# nt-types.list_exports
# ---------------------------------------------------------------------------

def _matches(name: Optional[str], needle: Optional[str]) -> bool:
    return needle is None or (name is not None and needle in name.lower())


def _list_exports(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    image = _Image(ctx, args["mapped"])
    prototypes = _core(ctx, "prototypes")
    directory = image.require("exports")
    needle = args["name_contains"].lower() if args.get("name_contains") else None
    items = []
    if directory is None:
        ctx.warn(f"{image.name} has no export directory")
    else:
        for export in directory.exports:
            if not _matches(export.name, needle):
                continue
            items.append({
                "ordinal": export.ordinal,
                "name": export.name,
                "rva": hex_address(export.rva),
                "forwarder": export.forwarder,
                "nt_prototype": _resolve_prototype(prototypes, export.name),
            })
    return {
        "dll_name": None if directory is None else directory.dll_name,
        "ordinal_base": None if directory is None else directory.ordinal_base,
        "number_of_functions": 0 if directory is None else directory.number_of_functions,
        "number_of_names": 0 if directory is None else directory.number_of_names,
        "exports": ctx.page(items, args["offset"], args["limit"]),
    }


LIST_EXPORTS_DATA = {
    "type": "object",
    "required": ["dll_name", "ordinal_base", "number_of_functions", "number_of_names", "exports"],
    "properties": {
        "dll_name": STR_OR_NULL,
        "ordinal_base": INT_OR_NULL,
        "number_of_functions": INT,
        "number_of_names": INT,
        "exports": _page_schema(_closed({"ordinal": INT, "name": STR_OR_NULL, "rva": HEX,
                                         "forwarder": STR_OR_NULL, "nt_prototype": STR_OR_NULL})),
    },
}


# ---------------------------------------------------------------------------
# nt-types.list_imports
# ---------------------------------------------------------------------------

def _list_imports(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    image = _Image(ctx, args["mapped"])
    prototypes = _core(ctx, "prototypes")
    descriptors = image.require("imports")
    groups: List[Tuple[bool, Any]] = [(False, descriptors)]
    if args["include_delay"]:
        ok, delay = image.directory("delay_imports")
        if ok:
            groups.append((True, delay))
    wanted = args["module"].lower() if args.get("module") else None
    items = []
    modules = 0
    for delay_load, group in groups:
        for descriptor in group:
            modules += 1
            if wanted is not None and (descriptor.dll_name or "").lower() != wanted:
                continue
            for thunk in descriptor.thunks:
                items.append({
                    "module": descriptor.dll_name,
                    "name": thunk.name,
                    "ordinal": thunk.ordinal,
                    "hint": thunk.hint,
                    "iat_slot_rva": hex_address(thunk.slot_rva),
                    "delay_load": delay_load,
                    "nt_prototype": _resolve_prototype(prototypes, thunk.name),
                })
    if modules == 0:
        ctx.warn(f"{image.name} imports nothing")
    elif wanted is not None and not items:
        ctx.warn(f"{image.name} imports nothing from {args['module']}")
    return {"module_count": modules, "imports": ctx.page(items, args["offset"], args["limit"])}


LIST_IMPORTS_DATA = {
    "type": "object",
    "required": ["module_count", "imports"],
    "properties": {
        "module_count": INT,
        "imports": _page_schema(_closed({
            "module": STR_OR_NULL, "name": STR_OR_NULL, "ordinal": INT_OR_NULL, "hint": INT_OR_NULL,
            "iat_slot_rva": HEX, "delay_load": {"type": "boolean"}, "nt_prototype": STR_OR_NULL})),
    },
}


# ---------------------------------------------------------------------------
# nt-types.find_syscall_stubs
# ---------------------------------------------------------------------------

def _find_syscall_stubs(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    image = _Image(ctx, args["mapped"])
    arch = image.arch
    if arch is None:
        machine = _MACHINES.get(image.headers.machine) or hex_address(image.headers.machine)
        raise UnsupportedBinaryError(
            f"{image.name} is {machine} code; system-call stubs are recognized only in x86 and x64 code",
            details={"machine": hex_address(image.headers.machine)},
        )
    syscalls = _core(ctx, "syscalls")
    table = args["table"]
    candidates: List[Tuple[int, Optional[str]]] = []  # (rva, export name)
    unreadable: List[str] = []
    if "addresses" in args:
        source = "addresses"
        names: Dict[int, str] = {}
        ok, directory = image.directory("exports")
        if ok and directory is not None:
            names = {item.rva: item.name for item in directory.exports if item.name and item.forwarder is None}
        for index, value in enumerate(args["addresses"]):
            address = parse_address(value, f"addresses[{index}]")
            rva = image.headers.va_to_rva(address)
            if rva is None:
                unreadable.append(hex_address(address))
                continue
            candidates.append((rva, names.get(rva)))
    else:
        source = "exports"
        directory = image.require("exports")
        for export in directory.exports if directory is not None else ():
            if export.forwarder is None and export.rva:
                candidates.append((export.rva, export.name))
        if not candidates:
            ctx.warn(f"{image.name} exports no functions to check; pass addresses (for example the function starts "
                     "Binary Ninja lists) to check other code")
    stubs = []
    checked = 0
    for count, (rva, name) in enumerate(candidates):
        if count % 512 == 0:
            ctx.check()
        code = image.code_at(rva)
        if code is None:
            unreadable.append(hex_address(image.va(rva)))
            continue
        checked += 1
        stub = syscalls.find_syscall_stub(code, arch)
        if stub is None:
            continue
        service = syscalls.service_name(stub.number, table)
        stubs.append({
            "address": hex_address(image.va(rva)),
            "rva": hex_address(rva),
            "name": name,
            "number": stub.number,
            "raw_value": hex_address(stub.raw),
            "gate": stub.gate,
            "service_name": service,
        })
    if unreadable:
        shown = ", ".join(unreadable[:10]) + (" ..." if len(unreadable) > 10 else "")
        ctx.warn(f"{len(unreadable)} address(es) are outside the image or not backed by file data: {shown}")
    if checked and not stubs:
        ctx.warn(f"no direct system-call stub found at the {checked} checked {source}")
    return {
        "arch": arch,
        "table": table,
        "source": source,
        "checked": checked,
        "unreadable": len(unreadable),
        "stubs": ctx.page(stubs, args["offset"], args["limit"]),
    }


FIND_STUBS_DATA = {
    "type": "object",
    "required": ["arch", "table", "source", "checked", "unreadable", "stubs"],
    "properties": {
        "arch": {"enum": list(ARCHITECTURES)},
        "table": {"enum": list(SYSCALL_TABLES)},
        "source": {"enum": ["exports", "addresses"]},
        "checked": INT,
        "unreadable": INT,
        "stubs": _page_schema(_closed({
            "address": HEX, "rva": HEX, "name": STR_OR_NULL, "number": INT, "raw_value": HEX,
            "gate": {"enum": ["syscall", "sysenter", "int 2e", "wow64 (fs:[0C0h])", "wow64 (call edx)",
                              "KiFastSystemCall"],
                     "description": "How the stub enters the kernel: syscall (x64 syscall instruction), sysenter or "
                     "int 2e (x86), a WoW64 thunk (wow64 (fs:[0C0h]) or wow64 (call edx)) or KiFastSystemCall "
                     "(the shared-user-data stub)."},
            "service_name": STR_OR_NULL})),
    },
}


# ---------------------------------------------------------------------------
# nt-types.resolve_prototypes
# ---------------------------------------------------------------------------

def _resolve_prototypes(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    prototypes = _core(ctx, "prototypes")
    bitness = args["bitness"]
    results = []
    other_bitness = []
    with ctx.hold(_CORE_LOCK):  # stack_bytes builds the 32-bit support table once (a module-level cache)
        for name in args["names"]:
            canonical = prototypes.resolve(name)
            if canonical is None:
                results.append({"name": name, "canonical": None, "prototype": None, "convention": None,
                                "noreturn": None, "exported_in_bitness": None, "x86_stack_bytes": None,
                                "x86_return_pop": None})
                continue
            exported = prototypes.exported_in(canonical, bitness)
            if not exported:
                other_bitness.append(canonical)
            results.append({
                "name": name,
                "canonical": canonical,
                "prototype": prototypes.render_prototype(canonical, bitness),
                "convention": prototypes.convention(canonical, bitness),
                "noreturn": prototypes.is_noreturn(canonical, bitness),
                "exported_in_bitness": exported,
                "x86_stack_bytes": prototypes.stack_bytes(canonical),
                "x86_return_pop": prototypes.expected_return_pop(canonical),
            })
    warnings = []
    unresolved = sum(1 for item in results if item["canonical"] is None)
    if unresolved:
        warnings.append(f"{unresolved} name(s) have no bundled ntdll prototype")
    if other_bitness:
        other = 32 if bitness == 64 else 64
        warnings.append(f"only the {other}-bit ntdll.dll exports {', '.join(sorted(set(other_bitness))[:10])}")
    return ToolResult({"bitness": bitness, "resolved": len(results) - unresolved, "unresolved": unresolved,
                       "prototypes": results}, warnings=warnings)


RESOLVE_PROTOTYPES_DATA = {
    "type": "object",
    "required": ["bitness", "resolved", "unresolved", "prototypes"],
    "properties": {
        "bitness": {"enum": [32, 64]},
        "resolved": INT,
        "unresolved": INT,
        "prototypes": {"type": "array", "maxItems": MAX_NAMES, "items": _closed({
            "name": {"type": "string"}, "canonical": STR_OR_NULL, "prototype": STR_OR_NULL,
            "convention": {"enum": ["__stdcall", "__cdecl", "__fastcall", None]},
            "noreturn": {"type": ["boolean", "null"]}, "exported_in_bitness": {"type": ["boolean", "null"]},
            "x86_stack_bytes": INT_OR_NULL, "x86_return_pop": INT_OR_NULL})},
    },
}


# ---------------------------------------------------------------------------
# nt-types.list_types
# ---------------------------------------------------------------------------

def _list_types(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    headers = _core(ctx, "headers")
    builds = _core(ctx, "builds")
    kind = args["kind"]
    needle = args["name_contains"].lower() if args.get("name_contains") else None
    items = []
    if kind == "structure":
        versioned = builds.versioned_names()
        for name in headers.layout_names():
            if _matches(name, needle):
                items.append({"name": name, "kind": headers.definition(name).kind,
                              "bitness": headers.implied_bitness(name), "versioned": name in versioned})
    elif kind == "enum":
        for name in sorted(headers.enum_names()):
            if _matches(name, needle):
                items.append({"name": name, "kind": "enum", "bitness": None, "versioned": False})
    else:
        prototypes = _core(ctx, "prototypes")
        for name in prototypes.PROTOTYPES:
            if _matches(name, needle):
                items.append({"name": name, "kind": "prototype", "bitness": prototypes.ARCH_ONLY.get(name),
                              "versioned": False})
    return {
        "kind": kind,
        "builds": [{"key": item.key, "label": item.label, "version": item.version} for item in builds.BUILDS],
        "default_build": builds.DEFAULT_BUILD,
        "types": ctx.page(items, args["offset"], args["limit"]),
    }


LIST_TYPES_DATA = {
    "type": "object",
    "required": ["kind", "builds", "default_build", "types"],
    "properties": {
        "kind": {"enum": ["structure", "enum", "prototype"]},
        "builds": {"type": "array", "maxItems": len(BUILD_KEYS), "items": _closed({
            "key": {"enum": list(BUILD_KEYS), "description": "Build key accepted by the build argument."},
            "label": {"type": "string", "description": "Human-readable build name, for example Windows 11 24H2."},
            "version": {"type": "string", "description": "Build number string, for example 26100."}})},
        "default_build": {"enum": list(BUILD_KEYS)},
        "types": _page_schema(_closed({"name": {"type": "string"}, "kind": {"enum": ["struct", "union", "enum",
                                                                                     "prototype"]},
                                       "bitness": {"enum": [32, 64, None]}, "versioned": {"type": "boolean"}})),
    },
}


# ---------------------------------------------------------------------------
# nt-types.list_members and nt-types.resolve_members
# ---------------------------------------------------------------------------

class _Type:
    """A bundled type laid out for one bitness and build, as the plugin's 'type layout' command does."""

    def __init__(self, ctx: CallContext, args: Dict[str, Any], *, allow_enum: bool) -> None:
        headers = _core(ctx, "headers")
        builds = _core(ctx, "builds")
        layout_module = _core(ctx, "layout")
        name = args["type_name"]
        build = args["build"]
        definition = headers.definitions(build).get(name)
        if definition is None:
            close = difflib.get_close_matches(name, list(headers.layout_names()) + list(headers.enum_names()), 3)
            hint = f" (did you mean {', '.join(close)}?)" if close else ""
            raise InputError(f"nt-types bundles no type named {name!r}{hint}; nt-types.list_types lists them")
        if definition.opaque:
            raise InputError(f"{name} is only declared by nt-types (an opaque kernel type); it has no members")
        if definition.kind == "enum" and not allow_enum:
            raise InputError(f"{name} is an enumeration; it has no members with offsets (use nt-types.list_members)")
        implied = headers.implied_bitness(name)
        bitness = args.get("bitness")
        if implied is not None and bitness is not None and bitness != implied:
            raise InputError(f"{name} is a {implied}-bit structure; omit bitness or pass {implied}")
        self.name = name
        self.kind = definition.kind
        self.text = definition.text
        self.bitness = bitness or implied or 64
        self.build = build
        self.build_label = builds.build(build).label
        self.versioned = name in builds.versioned_names()
        self.table = layout_module.TypeTable.from_text(headers.bundle([name], build))
        self.layout = None if self.kind == "enum" else self.table.layout(name, self.bitness)
        self.parse_path = layout_module.parse_path

    def header(self) -> Dict[str, Any]:
        return {"type_name": self.name, "kind": self.kind, "bitness": self.bitness, "build": self.build,
                "build_label": self.build_label, "versioned": self.versioned}


def _member(name: str, offset: int, member: Any) -> Dict[str, Any]:
    return {"name": name, "offset": offset, "size": member.size, "type": member.type_text,
            "bit_offset": member.bit_offset, "bit_width": member.bit_width, "dims": list(member.dims),
            "padding": member.padding}


def _list_members(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    with ctx.hold(_CORE_LOCK):
        info = _Type(ctx, args, allow_enum=True)
        if info.layout is None:
            enum = info.table.enum(info.name)
            cparser = _core(ctx, "cparser")
            size = cparser.ENUM_BASES[enum.base][1] // 8
            align = size
            items = [{"name": member, "value": f"{value:#x}"} for member, value in enum.members]
        else:
            size, align = info.layout.size, info.layout.align
            if args["expand_nested"]:
                walked = info.table.walk(info.name, info.bitness)
                items = [_member(path, offset, member) for path, offset, member in walked
                         if args["include_padding"] or not member.padding]
            else:
                items = [_member(member.name, member.offset, member) for member in info.layout.members
                         if args["include_padding"] or not member.padding]
    data = info.header()
    data.update({"size": size, "align": align, "definition": info.text,
                 "members": ctx.page(items, args["offset"], args["limit"])})
    return data


_STRUCT_MEMBER = _closed({"name": {"type": "string"}, "offset": INT, "size": INT, "type": {"type": "string"},
                          "bit_offset": INT_OR_NULL, "bit_width": INT_OR_NULL,
                          "dims": {"type": "array", "items": INT}, "padding": {"type": "boolean"}})
_ENUM_MEMBER = _closed({"name": {"type": "string"}, "value": {"type": "string", "pattern": "^-?0x[0-9a-f]+$"}})
_TYPE_HEADER = {
    "type_name": {"type": "string"},
    "kind": {"enum": ["struct", "union", "enum"]},
    "bitness": {"enum": [32, 64]},
    "build": {"enum": list(BUILD_KEYS)},
    "build_label": {"type": "string"},
    "versioned": {"type": "boolean"},
}

LIST_MEMBERS_DATA = {
    "type": "object",
    "required": sorted(list(_TYPE_HEADER) + ["size", "align", "definition", "members"]),
    "properties": dict(_TYPE_HEADER, size=INT, align=INT, definition={"type": "string"},
                       members=_page_schema({"anyOf": [_STRUCT_MEMBER, _ENUM_MEMBER]})),
}


def _resolve_members(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    paths = args["member_paths"]
    offsets = args["struct_offsets"]
    if not paths and not offsets:
        raise InputError("pass at least one entry in member_paths or struct_offsets")
    ParseError = _parse_error(ctx)
    with ctx.hold(_CORE_LOCK):
        info = _Type(ctx, args, allow_enum=False)
        resolved = []
        for index, path in enumerate(paths):
            try:
                info.parse_path(path)
            except ParseError as exc:
                raise InputError(f"member_paths[{index}] is not a member path: {exc}") from None
            found = info.table.resolve(info.name, path, info.bitness)
            if found is None:
                resolved.append({"path": path, "found": False, "offset": None, "size": None, "type": None,
                                 "bit_offset": None, "bit_width": None})
            else:
                resolved.append({"path": path, "found": True, "offset": found.offset, "size": found.size,
                                 "type": found.member.type_text, "bit_offset": found.member.bit_offset,
                                 "bit_width": found.member.bit_width})
        located = []
        for offset in offsets:
            hit = info.table.field_at(info.name, offset, info.bitness)
            located.append({"offset": offset, "member": None if hit is None else hit[0],
                            "delta": None if hit is None else hit[1]})
    missing = [item["path"] for item in resolved if not item["found"]]
    if missing:
        ctx.warn(f"{info.name} has no member {', '.join(missing[:10])}")
    outside = [item["offset"] for item in located if item["member"] is None]
    if outside:
        ctx.warn(f"{len(outside)} offset(s) are outside {info.name} ({info.layout.size:#x} bytes) or in padding")
    data = info.header()
    data.update({"size": info.layout.size, "paths": resolved, "offsets": located})
    return data


RESOLVE_MEMBERS_DATA = {
    "type": "object",
    "required": sorted(list(_TYPE_HEADER) + ["size", "paths", "offsets"]),
    "properties": dict(
        _TYPE_HEADER,
        size=INT,
        paths={"type": "array", "maxItems": MAX_LOOKUPS, "items": _closed({
            "path": {"type": "string"}, "found": {"type": "boolean"}, "offset": INT_OR_NULL, "size": INT_OR_NULL,
            "type": STR_OR_NULL, "bit_offset": INT_OR_NULL, "bit_width": INT_OR_NULL})},
        offsets={"type": "array", "maxItems": MAX_LOOKUPS, "items": _closed({
            "offset": INT, "member": STR_OR_NULL, "delta": INT_OR_NULL})},
    ),
}


# ---------------------------------------------------------------------------
# nt-types.classify_segment_accesses
# ---------------------------------------------------------------------------

def _optional_address(item: Dict[str, Any], key: str, where: str) -> Optional[int]:
    value = item.get(key)
    return None if value is None else parse_address(value, f"{where}.{key}")


def _classify_segment_accesses(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    detector = _core(ctx, "detector")
    report = _core(ctx, "report")
    analysis = args["analysis"]
    arch = analysis["arch"]
    bitness = detector.arch_bitness(arch)
    mode = args["mode"]
    names = {parse_address(item["address"], f"analysis.functions[{index}].address"): item["name"]
             for index, item in enumerate(analysis.get("functions", []))}
    counts = {"instructions": len(analysis["instructions"]), "segment_accesses": 0, "classified": 0,
              "unclassified": 0, "pointer_loads": 0, "build_dependent": 0}
    found = []
    unclassified = []
    with ctx.hold(_CORE_LOCK):
        structures = ("TEB32", "TEB64") if mode == "user" else ("KPCR32", "KPCR64")
        fields = detector.SegmentFields(structures, args["build"])
        for index, item in enumerate(analysis["instructions"]):
            if index % 256 == 0:
                ctx.check()
            where = f"analysis.instructions[{index}]"
            address = parse_address(item["address"], f"{where}.address")
            code = parse_hex_bytes(item["code_hex"], f"{where}.code_hex")
            access = detector.decode_segment_access(code, arch)
            if access is None:
                continue
            counts["segment_accesses"] += 1
            function = _optional_address(item, "function", where)
            reference = detector.classify(access, bitness, base_value=_optional_address(item, "base_value", where),
                                          index_value=_optional_address(item, "index_value", where),
                                          fields=fields, mode=mode)
            instruction = f"{'lock ' if access.lock else ''}{access.mnemonic} {report.format_operand(access)}"
            if reference is None:
                counts["unclassified"] += 1
                unclassified.append(hex_address(address))
                continue
            counts["classified"] += 1
            counts["pointer_loads"] += reference.type_name is not None
            counts["build_dependent"] += bool(reference.layout)
            found.append({
                "address": hex_address(address),
                "function": None if function is None else hex_address(function),
                "function_name": names.get(function) if function is not None else None,
                "instruction": instruction,
                "operation": access.operation,
                "width": access.width,
                "structure": reference.structure,
                "kind": reference.kind,
                # the effective address in the segment (wrapped to the address size): an x64 operand such as
                # gs:[-8] or gs:[rax] with a large supplied base_value is far beyond 2**53, so hex text
                "offset": hex_address(reference.offset),
                "member": reference.field,
                "delta": reference.delta,
                "type_name": reference.type_name,
                "bits": list(reference.bits),
                "layout_note": reference.layout or None,
                "comment": report.access_comment(reference),
            })
    if unclassified:
        shown = ", ".join(unclassified[:10]) + (" ..." if len(unclassified) > 10 else "")
        ctx.warn(f"{len(unclassified)} FS/GS access(es) could not be classified (another segment than the "
                 f"{'fs' if bitness == 32 else 'gs'} the platform uses, RIP-relative, or a base register without a "
                 f"supplied base_value): {shown}")
    if counts["segment_accesses"] == 0:
        ctx.warn("no supplied instruction is an FS/GS memory access the decoder recognizes; results cover only the "
                 "supplied instructions")
    if counts["build_dependent"]:
        ctx.warn(f"{counts['build_dependent']} access(es) touch members that other Windows builds lay out "
                 f"differently; they are named after the {fields.label} layout (set build to match the target)")
    return {"arch": arch, "bitness": bitness, "mode": mode, "build": args["build"], "counts": counts,
            "accesses": ctx.page(found, args["offset"], args["limit"])}


ANALYSIS_SCHEMA = object_schema(
    {
        "arch": {
            "type": "string",
            "enum": list(ARCHITECTURES),
            "description": "Architecture of the code: x86 or x64 (bn_binary_info reports it; Binary Ninja's "
            "x86_64 is x64).",
        },
        "instructions": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_INSTRUCTIONS,
            "description": "Instructions to classify, one entry per instruction Binary Ninja decoded: typically "
            "those whose fetch_disassembly text has an fs: or gs: operand (bn_il_search or fetch_disassembly finds "
            "them), with their bytes from bn_bytes_at (instruction length from the disassembly).",
            "items": object_schema(
                {
                    "address": address_schema("Address of the instruction."),
                    "code_hex": dict(hex_bytes_schema("The instruction's bytes, two hex digits per byte (for example "
                                                      "65488b042560000000 for mov rax, gs:[0x60]).",
                                                      MAX_INSTRUCTION_BYTES), minLength=2),
                    "function": address_schema("Optional start address of the function holding the instruction "
                                               "(bn_functions or function_at)."),
                    "base_value": address_schema("Optional constant value of the operand's base register at this "
                                                 "instruction (bn_possible_values); needed for fs:[eax+0x30]-style "
                                                 "operands, which are otherwise not classified."),
                    "index_value": address_schema("Optional constant value of the operand's index register "
                                                  "(bn_possible_values); without it an indexed operand is named by "
                                                  "its array (TlsSlots[ecx])."),
                },
                ["address", "code_hex"],
            ),
        },
        "functions": {
            "type": "array",
            "maxItems": MAX_FUNCTIONS,
            "description": "Optional {address, name} pairs from bn_functions, used to label the functions of the "
            "accesses.",
            "items": object_schema(
                {
                    "address": address_schema("Function start address."),
                    "name": {"type": "string", "maxLength": 1024, "description": "Function name."},
                },
                ["address", "name"],
            ),
        },
    },
    ["arch", "instructions"],
    description="Instructions with FS/GS operands obtained from Binary Ninja.",
)

CLASSIFY_DATA = {
    "type": "object",
    "required": ["arch", "bitness", "mode", "build", "counts", "accesses"],
    "properties": {
        "arch": {"enum": list(ARCHITECTURES)},
        "bitness": {"enum": [32, 64]},
        "mode": {"enum": ["user", "kernel"]},
        "build": {"enum": list(BUILD_KEYS)},
        "counts": _closed({key: INT for key in ("instructions", "segment_accesses", "classified", "unclassified",
                                                "pointer_loads", "build_dependent")}),
        "accesses": _page_schema(_closed({
            "address": HEX, "function": HEX_OR_NULL, "function_name": STR_OR_NULL,
            "instruction": {"type": "string"}, "operation": {"type": "string"}, "width": INT,
            "structure": {"enum": ["TEB32", "TEB64", "KPCR32", "KPCR64"]},
            "kind": {"enum": ["peb_pointer", "teb_pointer", "kpcr_pointer", "prcb_pointer", "thread_pointer",
                              "indexed", "teb_field", "field"],
                     "description": "What the access is: peb_pointer/teb_pointer (a full PEB/TEB pointer load), "
                     "kpcr_pointer/prcb_pointer/thread_pointer (a kernel pointer load), indexed (an element of an "
                     "array such as TlsSlots[ecx]), teb_field (any other TEB member, user mode) or field (any "
                     "other KPCR member, kernel mode)."},
            "offset": HEX, "member": STR_OR_NULL, "delta": INT, "type_name": STR_OR_NULL,
            "bits": {"type": "array", "items": {"type": "string"}}, "layout_note": STR_OR_NULL,
            "comment": {"type": "string"}})),
    },
}


# ---------------------------------------------------------------------------
# the tools
# ---------------------------------------------------------------------------

def _name_filter(what: str) -> Dict[str, Any]:
    return {"type": "string", "minLength": 1, "maxLength": 256,
            "description": f"Only {what} whose name contains this text (case-insensitive)."}


TOOLS = [
    define_tool(
        name="nt-types.parse_pe",
        title="Parse the PE headers and directories",
        description=(
            "Parse a Windows PE file (or a memory image of one) with the nt-types PE parser: header facts, "
            "sections, data directories, whether the image runs in user or kernel mode (and so whether FS/GS point "
            "at the TEB or the KPCR), export and import summaries, TLS callbacks, load-configuration fields, debug "
            "entries with the PDB (CodeView) record, and counts for exceptions, relocations, resources, bound "
            "imports, CLR header and certificates. A malformed directory (or one crafted to make the parser do "
            "excessive work) is skipped with a warning and listed in malformed. Import summaries list at most "
            "256 modules (modules_truncated; nt-types.list_imports pages through all imports); sections lists at "
            "most 1024 sections and exception_entries counts at most 1048576 entries (both marked truncated)."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema({"path": dict(PATH_SCHEMA), "mapped": dict(MAPPED_SCHEMA)}, ["path"]),
        impl=_parse_pe,
        data_schema=PARSE_PE_DATA,
    ),
    define_tool(
        name="nt-types.list_exports",
        title="List PE exports with the ntdll prototypes they resolve to",
        description=(
            "List the export table of a PE file: ordinal, name, RVA and forwarder of every export, and the "
            "bundled ntdll prototype the export name resolves to (nt_prototype), if any."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "mapped": dict(MAPPED_SCHEMA),
                "name_contains": _name_filter("exports"),
                "offset": offset_schema("Index of the first export to return."),
                "limit": limit_schema(100, 1000, "Most exports to return (default 100, at most 1000)."),
            },
            ["path"],
        ),
        impl=_list_exports,
        data_schema=LIST_EXPORTS_DATA,
    ),
    define_tool(
        name="nt-types.list_imports",
        title="List PE imports with the ntdll prototypes they resolve to",
        description=(
            "List the imported functions of a PE file, delay-load imports included: module, name or ordinal, hint, "
            "import-address-table slot RVA, and the bundled ntdll prototype the name resolves to (nt_prototype)."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "mapped": dict(MAPPED_SCHEMA),
                "include_delay": {"type": "boolean", "default": True,
                                  "description": "Also list delay-load imports (default true)."},
                "module": {"type": "string", "minLength": 1, "maxLength": 256,
                           "description": "Only imports from this module, for example ntdll.dll (case-insensitive)."},
                "offset": offset_schema("Index of the first import to return."),
                "limit": limit_schema(100, 1000, "Most imports to return (default 100, at most 1000)."),
            },
            ["path"],
        ),
        impl=_list_imports,
        data_schema=LIST_IMPORTS_DATA,
    ),
    define_tool(
        name="nt-types.find_syscall_stubs",
        title="Find direct system-call stubs",
        description=(
            "Find direct system-call stubs (mov r10, rcx; mov eax, N; syscall on x64; mov eax, N with sysenter, "
            "int 2Eh or the WoW64 gate on x86) at the start of every exported function of an x86/x64 PE file, or "
            "at supplied function addresses, and name each service number with the Windows 11 24H2 table. "
            "Returns each stub's address, export name, service number, gate and service name."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "mapped": dict(MAPPED_SCHEMA),
                "addresses": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_STUB_ADDRESSES,
                    "items": address_schema("Virtual address (image base + RVA) of a function start."),
                    "description": "Function start addresses to check instead of the exports (for example the "
                    "functions Binary Ninja lists in a binary that calls the kernel directly).",
                },
                "table": {"type": "string", "enum": list(SYSCALL_TABLES), "default": "24h2",
                          "description": "Service-number table used to name the numbers: 24h2 (Windows 11 24H2, "
                          "default) or none."},
                "offset": offset_schema("Index of the first stub to return."),
                "limit": limit_schema(100, 2000, "Most stubs to return (default 100, at most 2000)."),
            },
            ["path"],
        ),
        impl=_find_syscall_stubs,
        data_schema=FIND_STUBS_DATA,
    ),
    define_tool(
        name="nt-types.resolve_prototypes",
        title="Resolve ntdll prototypes for names",
        description=(
            "Resolve function or symbol names (exports, Zw* aliases, decorated names such as __imp_NtClose or "
            "_NtClose@4) to the bundled ntdll prototypes: canonical name, C prototype for the bitness, x86 calling "
            "convention, whether it never returns, whether that bitness's ntdll exports it, and the x86 argument "
            "bytes and ret N."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "names": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_NAMES,
                    "items": {"type": "string", "minLength": 1, "maxLength": 256},
                    "description": "Function or symbol names, for example NtCreateFile, ZwClose or __imp_RtlGetVersion.",
                },
                "bitness": dict(BITNESS_SCHEMA, default=64,
                                description="Bitness of the code the prototypes are for: 32 or 64 (default 64)."),
            },
            ["names"],
        ),
        impl=_resolve_prototypes,
        data_schema=RESOLVE_PROTOTYPES_DATA,
    ),
    define_tool(
        name="nt-types.list_types",
        title="List the bundled NT types and prototypes",
        description=(
            "List what nt-types bundles: NT structures and unions with known layouts (PEB, TEB, KPCR, loader, "
            "KUSER_SHARED_DATA, PE headers, ...), native-API enumerations, or ntdll function prototypes, and the "
            "Windows builds whose layouts it knows."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "kind": {"type": "string", "enum": ["structure", "enum", "prototype"], "default": "structure",
                         "description": "What to list: structure (default), enum or prototype."},
                "name_contains": _name_filter("types"),
                "offset": offset_schema("Index of the first type to return."),
                "limit": limit_schema(200, 2000, "Most types to return (default 200, at most 2000)."),
            },
        ),
        impl=_list_types,
        data_schema=LIST_TYPES_DATA,
    ),
    define_tool(
        name="nt-types.list_members",
        title="List the members of a bundled NT type",
        description=(
            "Lay out a bundled NT structure or union for a bitness and Windows build and list its members with "
            "offset, size, type and bitfield position (nested members with expand_nested), with its C definition; "
            "for an enumeration, list its members and values."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "type_name": dict(TYPE_NAME_SCHEMA),
                "bitness": dict(BITNESS_SCHEMA),
                "build": dict(BUILD_SCHEMA),
                "expand_nested": {"type": "boolean", "default": False,
                                  "description": "Also list the members of nested structures and unions as dotted "
                                  "paths with absolute offsets (default false)."},
                "include_padding": {"type": "boolean", "default": False,
                                    "description": "Also list padding members (default false)."},
                "offset": offset_schema("Index of the first member to return."),
                "limit": limit_schema(200, 2000, "Most members to return (default 200, at most 2000)."),
            },
            ["type_name"],
        ),
        impl=_list_members,
        data_schema=LIST_MEMBERS_DATA,
    ),
    define_tool(
        name="nt-types.resolve_members",
        title="Resolve member paths and offsets of an NT type",
        description=(
            "Resolve member paths of a bundled NT structure (TEB64 ProcessEnvironmentBlock, NtTib.Self, "
            "TlsSlots[3]) to offset, size and type, and byte offsets in it (TEB64+0x60) to the member path and the "
            "offset inside that member, for a bitness and Windows build."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "type_name": dict(TYPE_NAME_SCHEMA),
                "bitness": dict(BITNESS_SCHEMA),
                "build": dict(BUILD_SCHEMA),
                "member_paths": {
                    "type": "array",
                    "maxItems": MAX_LOOKUPS,
                    "default": [],
                    "items": {"type": "string", "minLength": 1, "maxLength": 512},
                    "description": "Dotted member paths with optional array indexes, for example "
                    "ProcessEnvironmentBlock, NtTib.Self or TlsSlots[3].",
                },
                "struct_offsets": {
                    "type": "array",
                    "maxItems": MAX_LOOKUPS,
                    "default": [],
                    "items": {"type": "integer", "minimum": 0, "maximum": 2147483647},
                    "description": "Byte offsets inside the structure to name, for example 96 for TEB64+0x60.",
                },
            },
            ["type_name"],
        ),
        impl=_resolve_members,
        data_schema=RESOLVE_MEMBERS_DATA,
    ),
    define_tool(
        name="nt-types.classify_segment_accesses",
        title="Classify FS/GS accesses as TEB or KPCR members",
        description=(
            "Decode supplied x86/x64 instructions with FS/GS memory operands and name the TEB member (user mode) "
            "or KPCR member (kernel mode) each one reads or writes, in the layout of a Windows build: PEB and TEB "
            "pointer loads with their pointer type, bitfields an immediate tests or changes, indexed arrays "
            "(TlsSlots), and the annotation comment the plugin writes."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["fetch_disassembly", "bn_il_search", "bn_bytes_at", "bn_possible_values", "bn_binary_info",
                    "bn_functions"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "mode": {"type": "string", "enum": ["user", "kernel"], "default": "user",
                         "description": "user (FS/GS point at the TEB; default) or kernel (at the KPCR: drivers, the "
                         "kernel; nt-types.parse_pe reports image_kind)."},
                "build": dict(BUILD_SCHEMA),
                "offset": offset_schema("Index of the first classified access to return."),
                "limit": limit_schema(100, 1000, "Most classified accesses to return (default 100, at most 1000)."),
            },
            ["analysis"],
        ),
        impl=_classify_segment_accesses,
        data_schema=CLASSIFY_DATA,
    ),
]
