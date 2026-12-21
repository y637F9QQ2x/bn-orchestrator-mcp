"""Adapter for the driver-triage plugin (Driver Triage): raw_bytes, none and bn_analysis tools.

The plugin recovers WDM/KMDF dispatch routines and IOCTL codes of Windows kernel drivers and flags IOCTL
risks.  What its core can compute from the file alone is exposed as ``raw_bytes`` tools:

* ``driver-triage.scan`` -- PE header facts (``core.pe.parse_pe_header``), the imported names and the
  driver-model verdict (``core.model.detect_driver_model`` / ``kernel_imports``), the KMDF binding
  (``core.wdf.find_utf16_string`` + ``scan_wdf_bind_info``, exactly as the plugin locates it through the
  ``L"KmdfLibrary"`` component string) and the import-based risk findings (``core.risk.assess_risk``).
* ``driver-triage.find_ioctl_tables`` -- ``{code, handler}`` dispatch arrays in non-executable sections
  (``core.tables.scan_ioctl_tables``, the plugin's data-scan fallback).  Runs whose "codes" are the low
  halves of pointers into the image (arrays of function pointers) are discarded and counted.

Decoding control codes needs nothing but the code (``driver-triage.decode_ioctl``, requirement ``none``).

The dispatch recovery itself runs on MLIL/HLIL expression trees inside Binary Ninja, which a model cannot
relay faithfully; it is NOT re-derived from bytes here.  Instead two ``bn_analysis`` tools take what a
caller can read from the Binary Ninja MCP server and feed it to the same core functions the plugin uses:

* ``driver-triage.resolve_dispatch`` -- ``DRIVER_OBJECT`` member stores seen in ``DriverEntry`` folded
  into a dispatch table (``core.dispatch.build_dispatch_table``, ``suggest_handler_name``).
* ``driver-triage.assess_risk`` -- IOCTL codes, control-code handlers, imports and privileged-instruction
  intrinsics assessed by ``core.risk.assess_risk``.

The section table, import and delay-load import directories and ``.pdata`` begin addresses are read here with bounds checks: in
production Binary Ninja supplies them (sections, import symbols, functions); they are file metadata, not
analysis, and no IL, cross-reference or function is synthesised from bytes.
"""

from __future__ import annotations

import bisect
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from ..errors import AnalysisError, InputError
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
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "driver-triage"
PACKAGE = "driver_triage"

#: Bounds of the PE metadata read by this adapter (file metadata only; see the module docstring).
MAX_SECTIONS = 2048
MAX_IMPORT_DESCRIPTORS = 4096
MAX_THUNKS_PER_DLL = 65536
MAX_IMPORTS = 100_000
MAX_NAME_BYTES = 512
#: Deadline checks inside long loops happen every this many iterations.
CHECK_EVERY = 1024
#: The same scan budgets as the plugin's Binary Ninja adapter (``bn_adapter._PER_REGION_BYTES`` ...).
WDF_REGION_BYTES = 64 * 1024 * 1024
WDF_TOTAL_BYTES = 256 * 1024 * 1024
TABLE_REGION_BYTES = 4 * 1024 * 1024  # bn_adapter._scan_tables_fallback
TABLE_TOTAL_BYTES = 16 * 1024 * 1024
TABLES_PER_SECTION = 16  # core.tables.scan_ioctl_tables default max_tables
MAX_TABLE_ENTRIES = 512  # core.tables.MAX_TABLE_ENTRIES
MAX_RISK_FINDINGS = 1024
#: Most ``L"KmdfLibrary"`` strings tried as the ``WDF_BIND_INFO`` component (a real driver holds one).
MAX_COMPONENTS = 64
MAX_MAJOR = 0x1B  # core.dispatch.IRP_MJ_MAXIMUM_FUNCTION
MAX_CODES = 256
MAX_STORES = 4096
MAX_FUNCTIONS = 20_000
MAX_IMPORT_NAMES = 20_000
MAX_HANDLERS = 64
MAX_IOCTL_ITEMS = 4096
MAX_INTRINSICS = 4096
MAX_ROUTINES = 512
MAX_VA = (1 << 64) - 1

_SCN_CNT_CODE = 0x00000020
_SCN_MEM_EXECUTE = 0x20000000
_MACHINE_AMD64 = 0x8664
_MACHINE_ARM64 = 0xAA64
_MAJOR_RE = re.compile(r"^MajorFunction\s*\[\s*([^\]]{1,64}?)\s*\]$")
_EXTENSION_MEMBERS = frozenset({"AddDevice", "DriverExtension->AddDevice", "DriverExtension.AddDevice"})

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
CODE_HEX = {"type": "string", "pattern": "^0x[0-9a-f]{8}$"}
NAME_LIST = {"type": "array", "items": {"type": "string"}}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array"}, "total": {"type": "integer", "minimum": 0}},
}
SEVERITIES = ["critical", "high", "medium", "low", "info"]
LEVELS = ["critical", "high", "medium", "low", "info", "none", "not_assessed"]
CODE_HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]{8}$"}
DEVICE_TYPE_HEX = {"type": "string", "pattern": "^0x[0-9a-f]{4}$"}
#: The complete transfer-method and required-access name sets (driver_triage.core.ioctl METHOD_NAMES / ACCESS_NAMES).
METHOD_NAME_VALUES = ["METHOD_BUFFERED", "METHOD_IN_DIRECT", "METHOD_OUT_DIRECT", "METHOD_NEITHER"]
ACCESS_NAME_VALUES = ["FILE_ANY_ACCESS", "FILE_READ_ACCESS", "FILE_WRITE_ACCESS", "FILE_READ_ACCESS | FILE_WRITE_ACCESS"]
#: The closed risk-category taxonomy (driver_triage.core.risk). Documented in text rather than an enum because it
#: spans several groups and both tools that emit findings share it.
RISK_CATEGORY_DESC = (
    "Risk category (machine value) from a fixed taxonomy. Buffer/validation: unvalidated_user_buffer, "
    "probe_not_on_path, no_probe_observed, probe_observed, probe_pairing, probe_outside_try, weak_validation, "
    "raw_irp_access, buffer_length_unchecked, system_buffer_unchecked, copy_length_from_user, "
    "information_from_length, mdl_null_check. IOCTL: method_neither, file_any_access, internal_ioctl, "
    "method_not_validated. Dispatch/recovery: handler_not_analyzed, handler_not_found, no_ioctls_recovered. "
    "Device exposure: device_exposure, world_accessible_device, missing_secure_open. Privileged instructions: "
    "cpu_privileged. Dangerous imports: physical_memory, memory_mapping, process_memory, process_control, "
    "code_execution, driver_loading, file_access, registry_access, information_disclosure, hardware_access, "
    "port_io, dynamic_resolution."
)
#: One risk finding (driver_triage.core.risk.RiskFinding via ``_finding``), shared by scan and assess_risk.
FINDING_ITEM = {
    "type": "object",
    "required": ["severity", "category", "title", "detail", "ioctl", "address"],
    "properties": {
        "severity": {"enum": SEVERITIES, "description": "Severity of this review pointer (critical to info)."},
        "category": {"type": "string", "description": RISK_CATEGORY_DESC},
        "title": {"type": "string", "description": "One-line title of the finding."},
        "detail": {"type": "string", "description": "Human-readable explanation of the finding."},
        "ioctl": dict(CODE_HEX_OR_NULL,
                      description="The IOCTL control code the finding concerns as an 8-digit 0x hex string, or null."),
        "address": dict(HEX_OR_NULL, description="The code address the finding concerns as a 0x hex string, or null."),
    },
}


def _page_of(item: Dict[str, Any]) -> Dict[str, Any]:
    """A paged result (the envelope page shape) whose items have schema ``item``."""
    return {
        "type": "object",
        "required": PAGE["required"],
        "properties": {"items": {"type": "array", "items": item},
                       "total": {"type": "integer", "minimum": 0}},
    }


# ---------------------------------------------------------------------------
# PE metadata (sections, imports, .pdata begin addresses), bounds-checked
# ---------------------------------------------------------------------------

def _u(data: bytes, offset: int, width: int) -> Optional[int]:
    if offset < 0 or offset + width > len(data):
        return None
    return int.from_bytes(data[offset:offset + width], "little")


class _Section:
    __slots__ = ("name", "rva", "virtual_size", "raw_size", "raw_offset", "characteristics", "data")

    def __init__(self, name: str, rva: int, virtual_size: int, raw_size: int, raw_offset: int,
                 characteristics: int, data: Union[bytes, memoryview]) -> None:
        self.name = name
        self.rva = rva
        self.virtual_size = virtual_size
        self.raw_size = raw_size
        self.raw_offset = raw_offset
        self.characteristics = characteristics
        # The section's initialised bytes present in the file: a zero-copy view of the file (sections may all
        # point at the same large raw range), turned into bytes only at the bounded use sites.
        self.data = data

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & (_SCN_CNT_CODE | _SCN_MEM_EXECUTE))

    def contains(self, rva: int) -> bool:
        return self.rva <= rva < self.rva + max(self.virtual_size, self.raw_size)


class _PeImage:
    """The mapping facts Binary Ninja would supply in production: image base, sections, data directories."""

    def __init__(self, data: bytes, header: Any, name: str) -> None:
        self.data = data
        self.header = header
        self.pointer_size = 8 if header.pe32_plus else 4
        e_lfanew = _u(data, 0x3C, 4) or 0  # validated by core.pe.parse_pe_header
        coff = e_lfanew + 4
        optional = coff + 20
        count = _u(data, coff + 2, 2) or 0
        optional_size = _u(data, coff + 16, 2) or 0
        # parse_pe_header read the subsystem at optional + 68, so these fields lie inside the file.
        self.image_base = (_u(data, optional + 24, 8) if header.pe32_plus else _u(data, optional + 28, 4)) or 0
        self.entry_rva = _u(data, optional + 16, 4) or 0
        self.headers_size = min(_u(data, optional + 60, 4) or 0, len(data))
        directories = optional + (112 if header.pe32_plus else 96)
        declared = _u(data, optional + (108 if header.pe32_plus else 92), 4) or 0
        room = max(0, (optional_size - (directories - optional)) // 8)
        self.directories: List[Tuple[int, int]] = []
        for index in range(min(declared, 16, room)):
            rva, size = _u(data, directories + 8 * index, 4), _u(data, directories + 8 * index + 4, 4)
            self.directories.append((rva or 0, size or 0))
        if count > MAX_SECTIONS:
            raise AnalysisError(f"{name} declares {count} sections, more than the {MAX_SECTIONS} this tool reads")
        table = optional + optional_size
        if table + 40 * count > len(data):
            raise AnalysisError(f"{name} has a PE signature but its section table is truncated")
        self.sections: List[_Section] = []
        self.clipped: List[str] = []
        view = memoryview(data)
        for index in range(count):
            at = table + 40 * index
            raw_name = data[at:at + 8].split(b"\0", 1)[0]
            label = "".join(ch if 0x20 <= ord(ch) < 0x7F else "?" for ch in raw_name.decode("latin-1"))
            virtual_size, rva, raw_size, raw_offset = (_u(data, at + 8 + 4 * k, 4) or 0 for k in range(4))
            characteristics = _u(data, at + 36, 4) or 0
            length = raw_size if not virtual_size else min(raw_size, virtual_size)
            content = view[raw_offset:raw_offset + length] if raw_offset < len(data) else b""
            if len(content) < length:
                self.clipped.append(label)
            self.sections.append(_Section(label, rva, virtual_size, raw_size, raw_offset, characteristics, content))

        # Section lookup by RVA: bisect over the sections sorted by start (first match in table order on a tie).
        self._by_rva = sorted(range(len(self.sections)), key=lambda k: (self.sections[k].rva, k))
        self._starts = [self.sections[k].rva for k in self._by_rva]
        # Executable RVA ranges merged into disjoint spans, so ``is_executable_va`` (called many times per scanned
        # position by the table scan) is one bisect instead of a walk over up to MAX_SECTIONS sections.
        spans: List[List[int]] = []
        for begin, end in sorted((section.rva, section.rva + max(section.virtual_size, section.raw_size))
                                 for section in self.sections if section.executable):
            if end <= begin:
                continue
            if spans and begin <= spans[-1][1]:
                spans[-1][1] = max(spans[-1][1], end)
            else:
                spans.append([begin, end])
        self._code_starts = [begin for begin, _end in spans]
        self._code_ends = [end for _begin, end in spans]

    def directory(self, index: int) -> Tuple[int, int]:
        return self.directories[index] if index < len(self.directories) else (0, 0)

    def _section_at(self, rva: int) -> Optional[_Section]:
        position = bisect.bisect_right(self._starts, rva) - 1
        if position >= 0:
            candidate = self.sections[self._by_rva[position]]
            if candidate.contains(rva):
                return candidate
        # Overlapping sections (malformed, but possible): an earlier-starting, longer section may hold ``rva``.
        for index in self._by_rva[:max(position, 0)]:
            if self.sections[index].contains(rva):
                return self.sections[index]
        return None

    def read_rva(self, rva: int, size: int) -> bytes:
        """Bytes of the file at ``rva`` (at most ``size``; shorter at the end of the containing region).

        Sections take precedence over the headers, as in the loader's mapping, so a malformed ``SizeOfHeaders``
        that spans section RVAs cannot make header bytes stand in for section contents.
        """
        if rva < 0:
            return b""
        section = self._section_at(rva)
        if section is not None:
            start = rva - section.rva
            return bytes(section.data[start:start + size])
        if rva < self.headers_size:
            return self.data[rva:min(rva + size, self.headers_size)]
        return b""

    def c_string(self, rva: int) -> Optional[str]:
        if not rva:
            return None
        raw = self.read_rva(rva, MAX_NAME_BYTES)
        end = raw.find(b"\0")
        text = raw[:end] if end >= 0 else raw
        if not text:
            return None
        return text.decode("ascii", "replace")

    def imports(self, ctx: CallContext) -> List[Tuple[str, Optional[str], Optional[int], bool]]:
        """``(dll, name, ordinal, delay_load)`` of every import of the import and delay-load import directories
        (bounded).  Binary Ninja creates import symbols for both, so the plugin sees both."""
        found: List[Tuple[str, Optional[str], Optional[int], bool]] = []
        rva, _size = self.directory(1)
        if rva and self._read_descriptors(ctx, found, rva, 20, False):
            return found
        rva, _size = self.directory(13)
        if rva:
            self._read_descriptors(ctx, found, rva, 32, True)
        return found

    def _read_descriptors(self, ctx: CallContext, found: List[Tuple[str, Optional[str], Optional[int], bool]],
                          rva: int, size: int, delay: bool) -> bool:
        """Append the imports of one descriptor table; True when the import cap was reached."""
        width = self.pointer_size
        ordinal_flag = 1 << (8 * width - 1)
        what = "delay-load import directory" if delay else "import directory"
        for index in range(MAX_IMPORT_DESCRIPTORS):
            ctx.check()
            descriptor = self.read_rva(rva + size * index, size)
            if len(descriptor) < size:
                ctx.warn(f"The {what} runs past the end of the file; later imports were not read.")
                return False
            fields = [_u(descriptor, 4 * k, 4) or 0 for k in range(size // 4)]
            by_va = False
            if delay:  # ImgDelayDescr: grAttrs, rvaDLLName, rvaHmod, rvaIAT, rvaINT, ...
                attributes, name_rva, _module, iat, lookup = fields[:5]
                if not (name_rva or iat or lookup):
                    return False
                by_va = not attributes & 1
                if by_va:  # version 1 descriptors (and their name thunks) hold VAs instead of RVAs
                    name_rva, iat, lookup = (self._va_to_rva(value) for value in (name_rva, iat, lookup))
                thunks = lookup or iat
            else:  # IMAGE_IMPORT_DESCRIPTOR: OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk
                lookup, _stamp, _chain, name_rva, first_thunk = fields
                if not (lookup or name_rva or first_thunk):
                    return False
                thunks = lookup or first_thunk
            dll = self.c_string(name_rva) or "?"
            for slot in range(MAX_THUNKS_PER_DLL):
                if slot and not slot % CHECK_EVERY:
                    ctx.check()
                value = _u(self.read_rva(thunks + width * slot, width), 0, width)
                if not value:
                    break
                if len(found) >= MAX_IMPORTS:
                    ctx.mark_truncated(f"the import list was cut at {MAX_IMPORTS} entries")
                    return True
                if value & ordinal_flag:
                    found.append((dll, None, value & 0xFFFF, delay))
                else:
                    hint = self._va_to_rva(value) if by_va else value & 0x7FFFFFFF
                    found.append((dll, self.c_string(hint + 2) if hint else None, None, delay))
        return False

    def _va_to_rva(self, value: int) -> int:
        return value - self.image_base if value >= self.image_base else 0

    def function_starts(self) -> Tuple[Set[int], str]:
        """Function start VAs from ``.pdata`` (x64/ARM64) plus the entry point; empty without ``.pdata``."""
        machine = self.header.machine
        entry_size = {_MACHINE_AMD64: 12, _MACHINE_ARM64: 8}.get(machine)
        rva, size = self.header.exception_rva, self.header.exception_size
        starts: Set[int] = set()
        if entry_size is None or not rva or not size:
            return starts, "executable_sections"
        blob = self.read_rva(rva, min(size, 200_000 * entry_size))  # core.pe.MAX_RUNTIME_FUNCTIONS entries
        for at in range(0, len(blob) - entry_size + 1, entry_size):
            begin = _u(blob, at, 4) or 0
            if begin:
                starts.add(self.image_base + begin)
        if not starts:
            return starts, "executable_sections"
        if self.entry_rva:
            starts.add(self.image_base + self.entry_rva)
        return starts, "pdata"

    def is_executable_va(self, va: int) -> bool:
        rva = va - self.image_base
        position = bisect.bisect_right(self._code_starts, rva) - 1
        return position >= 0 and rva < self._code_ends[position]


def _load_pe(ctx: CallContext) -> Tuple[_PeImage, Any]:
    """The loaded file as a PE image; ``unsupported_binary`` for other formats, ``analysis_failed`` if damaged."""
    binary = ctx.binary
    binary.require_format("pe")
    pe = ctx.import_core(PLUGIN_ID, PACKAGE, "pe")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    try:
        header = pe.parse_pe_header(binary.data)
    except errors.ParseError as exc:
        raise AnalysisError(f"{binary.name} has a PE signature but its headers cannot be parsed: {exc}") from None
    image = _PeImage(binary.data, header, binary.name)
    if image.clipped:
        ctx.warn(f"The file ends inside section(s) {', '.join(sorted(set(image.clipped))[:8])}; only the bytes "
                 "present were scanned (the file may be truncated).")
    return image, header


def _machine(header: Any, pe: Any) -> Dict[str, Any]:
    name = pe.MACHINE_NAMES.get(header.machine)
    subsystem = pe.SUBSYSTEM_NAMES.get(header.subsystem)
    return {
        "machine": name.lower() if name else None,
        "machine_id": f"0x{header.machine:x}",
        "pe32_plus": header.pe32_plus,
        "subsystem": subsystem.lower() if subsystem else None,
        "subsystem_id": header.subsystem,
        "native_subsystem": header.is_native,
    }


def _code_hex(code: int) -> str:
    return f"0x{code:08x}"


# ---------------------------------------------------------------------------
# driver-triage.scan
# ---------------------------------------------------------------------------

def _find_kmdf(ctx: CallContext, image: _PeImage, wdf: Any, errors: Any) -> Tuple[Optional[Tuple[int, Any]], int]:
    """``bn_adapter.find_wdf_bind_info`` over the file's sections: the component string, then the structure."""
    blobs: List[Tuple[int, bytes]] = []
    components: List[int] = []
    total = 0
    for section in image.sections:
        ctx.check()
        blob = bytes(section.data[:WDF_REGION_BYTES])
        if total + len(blob) > WDF_TOTAL_BYTES:
            ctx.mark_truncated(f"the KMDF search stopped after {WDF_TOTAL_BYTES} bytes of section data")
            break
        total += len(blob)
        if not blob:
            continue
        start = image.image_base + section.rva
        blobs.append((start, blob))
        for offset in wdf.find_utf16_string(blob, wdf.KMDF_COMPONENT_NAME, max_hits=8, check=ctx.check):
            components.append(start + offset)
    if len(components) > MAX_COMPONENTS:  # each candidate is matched against every section: keep the work bounded
        ctx.mark_truncated(f"{len(components)} L\"KmdfLibrary\" strings were found; only the first {MAX_COMPONENTS} "
                           "were tried as the WDF_BIND_INFO component")
    for component in components[:MAX_COMPONENTS]:
        for start, blob in blobs:
            ctx.check()
            try:
                hits = wdf.scan_wdf_bind_info(blob, base_va=start, pointer_size=image.pointer_size,
                                              component_va=component, image_base=image.image_base, max_results=4,
                                              check=ctx.check)
            except errors.ParseError:
                continue  # a component address the pointer width cannot hold: no structure can reference it
            # A structure past the end of the 64-bit address space (huge image base) has no address to report.
            hits = [item for item in hits if start + item.offset <= MAX_VA]
            if hits:
                return (start + hits[0].offset, hits[0]), len(components)
    return None, len(components)


def _kmdf_data(hit: Optional[Tuple[int, Any]], components: int) -> Optional[Dict[str, Any]]:
    if hit is None:
        return None
    address, info = hit
    return {
        "bind_info_address": hex_address(address),
        "version": str(info.version),
        "version_major": info.version.major,
        "version_minor": info.version.minor,
        "version_build": info.version.build,
        "func_count": info.func_count,
        "known_function_count": info.known_function_count,
        "functions_symbol": info.functions_symbol_name,
        "func_table": hex_address(info.func_table_va),
        "func_table_rva": None if info.func_table_rva is None else hex_address(info.func_table_rva),
        "component": hex_address(info.component_va),
        "extended": info.is_extended,
        "component_strings_found": components,
    }


def _finding(item: Any) -> Dict[str, Any]:
    return {
        "severity": item.severity,
        "category": item.category,
        "title": item.title,
        "detail": item.detail,
        "ioctl": None if item.ioctl is None else _code_hex(item.ioctl),
        "address": None if item.address is None else hex_address(item.address),
    }


def _level(level: str) -> str:
    return level.replace(" ", "_")


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    image, header = _load_pe(ctx)
    pe = ctx.import_core(PLUGIN_ID, PACKAGE, "pe")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    wdf = ctx.import_core(PLUGIN_ID, PACKAGE, "wdf")
    model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")
    risk = ctx.import_core(PLUGIN_ID, PACKAGE, "risk")
    flow = ctx.import_core(PLUGIN_ID, PACKAGE, "flow")

    raw_imports = image.imports(ctx)
    names = sorted({flow.normalize_import_name(name) for _dll, name, _ord, _delay in raw_imports if name} - {""})
    kernel_only = set(model.kernel_imports(names))
    hit, components = _find_kmdf(ctx, image, wdf, errors)
    if hit is None and "WdfVersionBind" in names:
        ctx.warn("WdfVersionBind is imported but no WDF_BIND_INFO referencing L\"KmdfLibrary\" was found.")
    verdict = model.detect_driver_model(has_dispatch=False, has_wdf=hit is not None, imports=names,
                                        native_subsystem=header.is_native)
    report = risk.assess_risk([], {}, imports=names)
    findings = [_finding(item) for item in report.findings]
    if len(findings) > MAX_RISK_FINDINGS:  # pragma: no cover - one finding per DANGEROUS_IMPORTS entry at most
        ctx.mark_truncated(f"only the first {MAX_RISK_FINDINGS} import risk findings are listed")
        findings = findings[:MAX_RISK_FINDINGS]
    if verdict.kernel:
        ctx.warn("Dispatch routines, IOCTL codes and handler checks need Binary Ninja analysis; pass what the Binary "
                 "Ninja MCP server shows to driver-triage.resolve_dispatch and driver-triage.assess_risk.")
    imports = []
    for dll, name, ordinal, delay in raw_imports:
        normal = flow.normalize_import_name(name) if name else ""
        imports.append({"dll": dll, "name": name, "ordinal": ordinal, "kernel_only": normal in kernel_only,
                        "delay_load": delay})
    return ToolResult({
        "file": {"name": ctx.binary.name, "size": ctx.binary.size},
        "pe": dict(_machine(header, pe), pointer_size=image.pointer_size,
                   image_base=hex_address(image.image_base), size_of_image=header.size_of_image,
                   sections=len(image.sections), exception_directory=bool(header.exception_size)),
        "driver": {
            "model": verdict.model.lower(),
            "kernel": verdict.kernel,
            "reasons": list(verdict.reasons),
            "kernel_only_imports": len(kernel_only),
        },
        "kmdf": _kmdf_data(hit, components),
        "import_risk": {
            "level": _level(report.level) if verdict.kernel else "not_assessed",
            "score": report.score,
            "findings": findings,
        },
        "imports": ctx.page(imports, args["offset"], args["limit"]),
    })


SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "pe", "driver", "kmdf", "import_risk", "imports"],
    "properties": {
        "file": {"type": "object", "required": ["name", "size"],
                 "properties": {"name": {"type": "string", "description": "The file name."},
                                "size": {"type": "integer", "minimum": 0, "description": "The file size in bytes."}}},
        "pe": {
            "type": "object",
            "required": ["machine", "machine_id", "pe32_plus", "subsystem", "subsystem_id", "native_subsystem",
                         "pointer_size", "image_base", "size_of_image", "sections", "exception_directory"],
            "properties": {
                "machine": {"type": ["string", "null"],
                            "description": "Machine name, lowercased (x86_64, aarch64, x86); null when unrecognised."},
                "machine_id": dict(HEX, description="IMAGE_FILE_HEADER Machine value as a 0x hex string."),
                "pe32_plus": {"type": "boolean", "description": "True for a PE32+ (64-bit) image."},
                "subsystem": {"type": ["string", "null"],
                              "description": "Subsystem name, lowercased (native, native_windows); null when unrecognised."},
                "subsystem_id": {"type": "integer", "minimum": 0, "description": "IMAGE_OPTIONAL_HEADER Subsystem value."},
                "native_subsystem": {"type": "boolean", "description": "True for the Native subsystem (kernel drivers)."},
                "pointer_size": {"enum": [4, 8], "description": "4 for x86, 8 for x64/ARM64."},
                "image_base": dict(HEX, description="Preferred image base as a 0x hex string."),
                "size_of_image": {"type": "integer", "minimum": 0, "description": "SizeOfImage in bytes."},
                "sections": {"type": "integer", "minimum": 0, "description": "Number of sections."},
                "exception_directory": {"type": "boolean",
                                        "description": "True when the image has a .pdata exception directory."},
            },
        },
        "driver": {
            "type": "object",
            "required": ["model", "kernel", "reasons", "kernel_only_imports"],
            "properties": {"model": {"enum": ["wdm", "kmdf", "unknown"],
                                     "description": "The driver-model verdict (wdm, kmdf, or unknown/not a driver)."},
                           "kernel": {"type": "boolean", "description": "True when the file is a kernel driver."},
                           "reasons": {"type": "array", "maxItems": 8, "items": {"type": "string"},
                                       "description": "Human-readable reasons behind the model verdict."},
                           "kernel_only_imports": {"type": "integer", "minimum": 0,
                                                   "description": "Number of imported names that only kernel drivers use."}},
        },
        "kmdf": {
            "type": ["object", "null"],
            "required": ["bind_info_address", "version", "version_major", "version_minor", "version_build",
                         "func_count", "known_function_count", "functions_symbol", "func_table", "func_table_rva",
                         "component", "extended", "component_strings_found"],
            "properties": {
                "bind_info_address": dict(HEX, description="Address of the WDF_BIND_INFO structure."),
                "version": {"type": "string", "description": "KMDF library version as major.minor.build text."},
                "version_major": {"type": "integer", "minimum": 0, "description": "KMDF major version."},
                "version_minor": {"type": "integer", "minimum": 0, "description": "KMDF minor version."},
                "version_build": {"type": "integer", "minimum": 0, "description": "KMDF build number."},
                "func_count": {"type": "integer", "minimum": 0,
                               "description": "FuncCount: number of entries in the KMDF function table."},
                "known_function_count": {"type": ["integer", "null"], "minimum": 0,
                                         "description": "Expected function count for this version, or null when the "
                                         "version is not in the known table."},
                "functions_symbol": {"type": "string",
                                     "description": "Name of the WDFFUNCTIONS struct symbol for this version."},
                "func_table": dict(HEX, description="Address of the KMDF function table."),
                "func_table_rva": dict(HEX_OR_NULL,
                                       description="RVA of the function table as a 0x hex string, or null when outside the image."),
                "component": dict(HEX, description="Address of the L\"KmdfLibrary\" component string."),
                "extended": {"type": "boolean", "description": "True for an extended WDF_BIND_INFO layout."},
                "component_strings_found": {"type": "integer", "minimum": 0,
                                            "description": "How many L\"KmdfLibrary\" strings were found while locating the binding."},
            },
        },
        "import_risk": {
            "type": "object",
            "required": ["level", "score", "findings"],
            "properties": {
                "level": {"enum": LEVELS,
                          "description": "Overall risk level: the worst finding's severity, none when clean, or "
                          "not_assessed when the file is not a kernel driver."},
                "score": {"type": "integer", "minimum": 0, "maximum": 100, "description": "Aggregate risk score 0-100."},
                "findings": {"type": "array", "maxItems": MAX_RISK_FINDINGS, "items": FINDING_ITEM,
                             "description": "Import-based risk findings (dangerous imported kernel routines)."},
            },
        },
        "imports": {
            "type": "object",
            "required": PAGE["required"],
            "properties": {"items": {"type": "array", "items": {
                "type": "object",
                "required": ["dll", "name", "ordinal", "kernel_only", "delay_load"],
                "properties": {"dll": {"type": "string"}, "name": {"type": ["string", "null"]},
                               "ordinal": {"type": ["integer", "null"], "minimum": 0, "maximum": 0xFFFF},
                               "kernel_only": {"type": "boolean"}, "delay_load": {"type": "boolean"}},
            }}},
        },
    },
}


# ---------------------------------------------------------------------------
# driver-triage.find_ioctl_tables
# ---------------------------------------------------------------------------

def _entry_data(entry: Any, ioctl: Any) -> Dict[str, Any]:
    info = ioctl.decode_ioctl(entry.code)
    return {
        "code": _code_hex(entry.code),
        "address": hex_address(entry.address),
        "handler": None if entry.handler is None else hex_address(entry.handler),
        "ctl_code": info.ctl_code_expression(),
        "method": info.method_name,
        "access": info.access_name,
        "sdk_name": info.sdk_names[0] if info.sdk_names else None,
    }


def _pointer_run(table: Any, blob: bytes, start: int, image: _PeImage, header: Any,
                 is_code: Callable[[int], bool]) -> bool:
    """True when every entry's "code" is really (the low half of) a pointer into the image.

    ``core.tables.scan_ioctl_tables`` reads the code as the low 32 bits of a pointer-sized slot, so an array of
    function pointers whose low halves look IOCTL-shaped (``0x18000bc40`` -> ``0x8000bc40``, device type 0x8000)
    passes its checks.  A genuine ``{code, handler}`` entry holds the code zero-extended (or with a small flags
    word), never an address of the image itself; 32-bit images are judged by the code check alone, because
    their codes and addresses share one range.  So are zero-extended 64-bit slots (an x64 image based below
    4 GiB): such a slot is a genuine code or a low pointer alike, and only the code check tells them apart.
    """
    width = image.pointer_size
    low = image.image_base
    high = low + max(header.size_of_image or 0, 1)
    for entry in table.entries:
        at = entry.address - start
        slot = _u(blob, at, width)
        if slot is None:
            return False
        if width == 8 and slot >> 32:
            if not low <= slot < high:
                return False
        elif not is_code(slot):
            return False
    return True


def _find_ioctl_tables(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    image, header = _load_pe(ctx)
    tables_core = ctx.import_core(PLUGIN_ID, PACKAGE, "tables")
    ioctl = ctx.import_core(PLUGIN_ID, PACKAGE, "ioctl")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    starts, source = image.function_starts()
    if source == "pdata":
        def is_code(value: int) -> bool:
            return value in starts
    else:
        is_code = image.is_executable_va
        ctx.warn("The image has no usable .pdata, so a table handler only has to point into an executable section "
                 "(weaker than the function-start check used for x64 and ARM64 images).")
    found: List[Dict[str, Any]] = []
    scanned: List[str] = []
    rejected = 0
    cut = 0
    total = 0
    for section in image.sections:
        if section.executable or not section.data:
            continue
        if image.image_base + section.rva + len(section.data) > MAX_VA:
            ctx.warn(f"Section {section.name} lies beyond the 64-bit address space at this image base and was not "
                     "scanned.")
            continue
        ctx.check()
        blob = bytes(section.data[:TABLE_REGION_BYTES])
        if total + len(blob) > TABLE_TOTAL_BYTES:
            ctx.mark_truncated(f"the table scan stopped after {TABLE_TOTAL_BYTES} bytes of data sections")
            break
        if len(blob) < len(section.data):
            ctx.mark_truncated(f"only the first {TABLE_REGION_BYTES} bytes of section {section.name} were scanned")
        total += len(blob)
        start = image.image_base + section.rva
        try:
            tables = tables_core.scan_ioctl_tables(blob, start, image.pointer_size, is_code, min_run=args["min_run"],
                                                   check=ctx.check)
        except errors.ParseError as exc:  # pragma: no cover - arguments are validated; kept as a precise message
            raise AnalysisError(f"section {section.name} could not be scanned: {exc}") from None
        scanned.append(section.name)
        if len(tables) >= TABLES_PER_SECTION:
            ctx.mark_truncated(f"section {section.name} holds at least {TABLES_PER_SECTION} candidate tables; the "
                               "scan reports at most that many per section")
        for table in tables:
            if _pointer_run(table, blob, start, image, header, is_code):
                rejected += 1
                continue
            shown = table.entries[:args["max_entries"]]
            if len(shown) < len(table.entries):
                cut += 1
            entries = [_entry_data(entry, ioctl) for entry in shown]
            found.append({
                "base": hex_address(table.base),
                "section": section.name,
                "stride": table.stride,
                "code_offset": table.code_offset,
                "device_type": f"0x{table.entries[0].code >> 16:04x}",
                "entry_count": len(table.entries),
                "confidence": "medium",
                "entries": entries,
                "entries_truncated": len(shown) < len(table.entries),
            })
    if cut:
        ctx.mark_truncated(f"{cut} table(s) list only their first {args['max_entries']} entries (raise max_entries)")
    if rejected:
        ctx.warn(f"{rejected} candidate run(s) whose codes are really pointers into the image (arrays of function "
                 "pointers) were discarded.")
    if found:
        ctx.warn("Tables found by scanning data are not tied to a comparison in a handler (medium confidence); "
                 "confirm them with the handler's IL in Binary Ninja.")
    return ToolResult({
        "pointer_size": image.pointer_size,
        "image_base": hex_address(image.image_base),
        "handler_check": source,
        "sections_scanned": scanned,
        "pointer_runs_rejected": rejected,
        "tables": ctx.page(found, args["offset"], args["limit"]),
    })


#: One decoded table entry (``_entry_data``).
ENTRY_DATA = {
    "type": "object",
    "required": ["code", "address", "handler", "ctl_code", "method", "access", "sdk_name"],
    "properties": {
        "code": dict(CODE_HEX, description="The IOCTL control code as an 8-digit 0x hex string."),
        "address": dict(HEX, description="Address of this table entry."),
        "handler": dict(HEX_OR_NULL, description="Handler routine address, or null when the slot holds no pointer."),
        "ctl_code": {"type": "string", "description": "The decoded CTL_CODE(...) expression."},
        "method": {"enum": METHOD_NAME_VALUES, "description": "Transfer-method name from the code's low two bits."},
        "access": {"enum": ACCESS_NAME_VALUES, "description": "Required-access name from the code's access bits."},
        "sdk_name": {"type": ["string", "null"],
                     "description": "First documented SDK/WDK name of the code, or null when none is known."},
    },
}

TABLES_DATA_SCHEMA = {
    "type": "object",
    "required": ["pointer_size", "image_base", "handler_check", "sections_scanned", "pointer_runs_rejected",
                 "tables"],
    "properties": {
        "pointer_size": {"enum": [4, 8], "description": "4 for x86, 8 for x64/ARM64."},
        "image_base": dict(HEX, description="Preferred image base as a 0x hex string."),
        "handler_check": {"enum": ["pdata", "executable_sections"],
                          "description": "How a candidate handler was validated: pdata (a .pdata function start) or "
                          "executable_sections (any executable-section address, weaker)."},
        "sections_scanned": {"type": "array", "maxItems": MAX_SECTIONS, "items": {"type": "string"},
                             "description": "Names of the non-executable sections that were scanned."},
        "pointer_runs_rejected": {"type": "integer", "minimum": 0,
                                  "description": "Candidate runs discarded as arrays of function pointers, not codes."},
        "tables": {
            "type": "object",
            "required": PAGE["required"],
            "properties": {"items": {"type": "array", "items": {
                "type": "object",
                "required": ["base", "section", "stride", "code_offset", "device_type", "entry_count", "entries",
                             "entries_truncated"],
                "properties": {
                    "base": dict(HEX, description="Start address of the table."),
                    "section": {"type": "string", "description": "Name of the section the table lies in."},
                    "stride": {"type": "integer", "minimum": 0, "description": "Bytes between consecutive entries."},
                    "code_offset": {"type": "integer", "minimum": 0,
                                    "description": "Byte offset of the code field within an entry."},
                    "device_type": dict(DEVICE_TYPE_HEX,
                                        description="Common device type of the table's codes as a 4-digit 0x hex string."),
                    "entry_count": {"type": "integer", "minimum": 1, "maximum": MAX_TABLE_ENTRIES,
                                    "description": "Full number of entries (the listed entries may be fewer)."},
                    "confidence": {"const": "medium",
                                   "description": "Always medium: a data-scan table is not tied to a handler comparison."},
                    "entries": {"type": "array", "maxItems": MAX_TABLE_ENTRIES, "items": ENTRY_DATA,
                                "description": "The decoded entries (at most max_entries of them)."},
                    "entries_truncated": {"type": "boolean",
                                          "description": "True when entries lists fewer than entry_count."}},
            }},
                           "total": {"type": "integer", "minimum": 0}},
        },
    },
}


# ---------------------------------------------------------------------------
# driver-triage.decode_ioctl
# ---------------------------------------------------------------------------

def _decoded(info: Any, ioctl: Any) -> Dict[str, Any]:
    code = info.code
    return {
        "code": _code_hex(code),
        "device_type": info.device_type,
        "device_name": info.device_name,
        "function": info.function,
        "method": info.method,
        "method_name": info.method_name,
        "access": info.access,
        "access_name": info.access_name,
        "ctl_code": info.ctl_code_expression(),
        "symbol": ioctl.ioctl_symbol(code),
        "known_names": list(info.known_names),
        "possible_names": list(info.possible_names),
        "vendor_device": info.is_vendor_device,
        "vendor_function": info.is_vendor_function,
        "standard_range": info.is_standard_range,
        "confidence": ioctl.ioctl_confidence(code),
    }


def _decode_ioctl(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    ioctl = ctx.import_core(PLUGIN_ID, PACKAGE, "ioctl")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    items = []
    for index, value in enumerate(args["codes"]):
        try:
            code = value if isinstance(value, int) else ioctl.parse_ioctl_text(value)
            info = ioctl.decode_ioctl(code)
        except errors.ParseError as exc:
            raise InputError(f"codes[{index}] is not a control code: {exc}",
                             details={"path": f"$.codes[{index}]"}) from None
        item = _decoded(info, ioctl)
        item["input"] = value if isinstance(value, str) else _code_hex(value)
        items.append(item)
    return {"items": items}


DECODE_DATA_SCHEMA = {
    "type": "object",
    "required": ["items"],
    "properties": {"items": {"type": "array", "maxItems": MAX_CODES, "items": {
        "type": "object",
        "required": ["input", "code", "device_type", "device_name", "function", "method", "method_name", "access",
                     "access_name", "ctl_code", "symbol", "known_names", "possible_names", "vendor_device",
                     "vendor_function", "standard_range", "confidence"],
        "properties": {
            "input": {"type": "string", "description": "The code as supplied, echoed back (text, or a 0x hex string for an integer)."},
            "code": dict(CODE_HEX, description="The 32-bit control code as an 8-digit 0x hex string."),
            "device_type": {"type": "integer", "minimum": 0, "maximum": 0xFFFF,
                            "description": "Device type (CTL_CODE bits 16-31)."},
            "device_name": {"type": "string",
                            "description": "Decoded FILE_DEVICE_* name, or a VENDOR_/UNRECOGNIZED_ placeholder."},
            "function": {"type": "integer", "minimum": 0, "maximum": 0xFFF,
                         "description": "The CTL_CODE Function number (bits 2-12), NOT a routine."},
            "method": {"enum": [0, 1, 2, 3],
                       "description": "Transfer method (bits 0-1): 0 BUFFERED, 1 IN_DIRECT, 2 OUT_DIRECT, 3 NEITHER (see method_name)."},
            "method_name": {"enum": METHOD_NAME_VALUES, "description": "Name of the transfer method."},
            "access": {"enum": [0, 1, 2, 3],
                       "description": "Required access (bits 14-15): 0 ANY, 1 READ, 2 WRITE, 3 READ|WRITE (see access_name)."},
            "access_name": {"enum": ACCESS_NAME_VALUES, "description": "Name of the required access."},
            "ctl_code": {"type": "string", "description": "The CTL_CODE(...) expression."},
            "symbol": {"type": "string",
                       "description": "A C identifier for the code: its SDK name, else IOCTL_<CODE>."},
            "known_names": dict(NAME_LIST, description="Documented Microsoft SDK/WDK names (empty for vendor/shared-range codes)."),
            "possible_names": dict(NAME_LIST,
                                   description="SDK/WDK names for a code in a shared/vendor range, where a vendor code may collide."),
            "vendor_device": {"type": "boolean", "description": "True when the Common bit is set (device type >= 0x8000)."},
            "vendor_function": {"type": "boolean", "description": "True when the Custom bit is set (function >= 0x800)."},
            "standard_range": {"type": "boolean",
                               "description": "True when the code lies in the range Microsoft reserves for itself."},
            "confidence": {"enum": ["high", "medium", "low", None],
                           "description": "How IOCTL-like the value is, or null when it cannot be a useful control code."},
        },
    }}},
}


# ---------------------------------------------------------------------------
# driver-triage.resolve_dispatch (bn_analysis)
# ---------------------------------------------------------------------------

def _major_index(text: str, dispatch: Any) -> Optional[int]:
    token = text.strip()
    if re.fullmatch(r"0[xX][0-9a-fA-F]{1,4}", token):
        index = int(token, 16)
    elif re.fullmatch(r"[0-9]{1,4}", token):
        index = int(token)
    else:
        wanted = token.upper()
        wanted = wanted if wanted.startswith("IRP_MJ_") else "IRP_MJ_" + wanted
        matches = [key for key, value in dispatch.MAJOR_FUNCTION_TABLE.items() if value == wanted]
        return matches[0] if matches else None
    return index if index in dispatch.MAJOR_FUNCTION_TABLE else None


def _store_offset(store: Mapping[str, Any], where: str, layout: Any, dispatch: Any, pointer_size: int
                  ) -> Tuple[int, bool]:
    """``(offset, via_extension)`` of one supplied store (``member`` names are mapped with the core's layout)."""
    has_member, has_offset = "member" in store, "offset" in store
    if has_member == has_offset:
        raise InputError(f"{where} needs exactly one of 'member' and 'offset'", details={"path": where})
    via_extension = bool(store.get("via_extension", False))
    if has_offset:
        return store["offset"], via_extension
    member = store["member"].strip()
    if member in _EXTENSION_MEMBERS:
        return layout.extension_add_device, True
    if via_extension:
        raise InputError(f"{where}: the only DRIVER_EXTENSION member this tool reads is AddDevice",
                         details={"path": where})
    match = _MAJOR_RE.match(member)
    if match:
        index = _major_index(match.group(1), dispatch)
        if index is None:
            raise InputError(f"{where}: {match.group(1)!r} is not an IRP_MJ_* index (0..0x1b) or name",
                             details={"path": where})
        return dispatch.major_function_offset(index, pointer_size), False
    try:
        return layout.offset_of(member), False
    except KeyError:
        known = ", ".join(name for name, _ in layout.fields)
        raise InputError(f"{where}: {member!r} is not a DRIVER_OBJECT member (MajorFunction[n], AddDevice or "
                         f"one of {known})", details={"path": where}) from None


_POINTER_MEMBERS = frozenset({"DriverUnload", "DriverStartIo", "FastIoDispatch"})


def _store_used(store: Any, layout: Any, dispatch: Any, pointer_size: int) -> bool:
    """Whether ``core.dispatch.build_dispatch_table`` takes ``store`` into the table (mirrors its rules)."""
    if store.value <= 0:
        return False
    if store.fill and not store.via_extension:
        return True  # a fill loop sets every MajorFunction slot whatever offset it was reported at
    if store.via_extension:
        return store.offset == layout.extension_add_device
    if dispatch.major_function_index(store.offset, pointer_size) is not None:
        return True
    return layout.field_at(store.offset) in _POINTER_MEMBERS


def _pointer_value(value: Any, name: str, where: str, pointer_size: int) -> int:
    number = parse_address(value, name)
    if number >> (8 * pointer_size):
        raise InputError(f"{where}.{name.split()[-1]} {hex_address(number)} does not fit a {pointer_size}-byte pointer "
                         "(check pointer_size)", details={"path": where})
    return number


def _names(functions: Sequence[Mapping[str, Any]]) -> Dict[int, str]:
    return {parse_address(item["address"], "function address"): item["name"] for item in functions}


def _resolve_dispatch(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    dispatch = ctx.import_core(PLUGIN_ID, PACKAGE, "dispatch")
    model = ctx.import_core(PLUGIN_ID, PACKAGE, "model")
    flow = ctx.import_core(PLUGIN_ID, PACKAGE, "flow")
    analysis = args["analysis"]
    pointer_size = args["pointer_size"]
    layout = dispatch.driver_object_layout(pointer_size)
    names = _names(analysis.get("functions", []))
    stores = []
    unrecognised = 0
    ignored = 0
    for index, item in enumerate(analysis["stores"]):
        where = f"$.analysis.stores[{index}]"
        offset, via_extension = _store_offset(item, where, layout, dispatch, pointer_size)
        fill = bool(item.get("fill", False))
        if fill and not via_extension:
            recognised = True
        elif via_extension:
            recognised = offset == layout.extension_add_device
        else:
            recognised = dispatch.classify_driver_object_offset(offset, pointer_size) is not None
        if not recognised:
            unrecognised += 1
        address = _pointer_value(item["address"], "store address", where, pointer_size) if "address" in item else 0
        store = dispatch.DriverObjectStore(offset, _pointer_value(item["value"], "store value", where, pointer_size),
                                           address, via_extension, fill)
        if not _store_used(store, layout, dispatch, pointer_size):
            ignored += 1
        stores.append(store)
    table = dispatch.build_dispatch_table(stores, pointer_size)
    if not stores:
        ctx.warn("No stores were supplied, so the dispatch table is empty in the supplied data.")
    if unrecognised:
        ctx.warn(f"{unrecognised} store(s) do not target a DRIVER_OBJECT member or DriverExtension->AddDevice and "
                 "were ignored; check the offsets against the pointer size.")
    if ignored > unrecognised:
        ctx.warn(f"{ignored - unrecognised} store(s) were ignored because they store zero or target a member that "
                 "holds no routine (only MajorFunction[n], DriverUnload, DriverStartIo, FastIoDispatch and "
                 "DriverExtension->AddDevice make up the dispatch table).")
    fill = set(table.fill_handlers())
    handlers = []
    for handler, majors in table.handlers_by_address().items():
        handlers.append({
            "address": hex_address(handler),
            "function_name": names.get(handler),
            "majors": list(majors),
            "major_names": [dispatch.MAJOR_FUNCTION_TABLE[m] for m in majors],
            "suggested_name": dispatch.suggest_handler_name(majors, handler in fill),
            "installed_by_fill": handler in fill,
        })
    overwritten = []
    for store in table.overwritten:
        member = dispatch.classify_driver_object_offset(store.offset, pointer_size)
        overwritten.append({
            "offset": store.offset,
            "member": "AddDevice" if store.via_extension else (member.name if member else None),
            "value": hex_address(store.value),
            "store_address": hex_address(store.address) if store.address else None,
        })
    imports = [flow.normalize_import_name(name) for name in analysis.get("imports", [])]
    verdict = model.detect_driver_model(has_dispatch=not table.is_empty, has_wdf=False, imports=imports,
                                        native_subsystem=None)
    if "imports" not in analysis:
        ctx.warn("No imports were supplied; the driver-model verdict rests on the supplied stores alone.")

    def optional(value: Optional[int]) -> Optional[str]:
        return None if value is None else hex_address(value)

    return ToolResult({
        "pointer_size": pointer_size,
        "entries": [
            {"major": entry.major, "major_name": entry.name, "handler": hex_address(entry.handler),
             "function_name": names.get(entry.handler),
             "store_address": hex_address(entry.store_address) if entry.store_address else None,
             "via_fill": entry.via_fill}
            for entry in table.entries
        ],
        "handlers": handlers,
        "control_handlers": [
            {"major": major, "major_name": dispatch.MAJOR_FUNCTION_TABLE[major],
             "handler": hex_address(table.handler_for(major))}
            for major in dispatch.CONTROL_MAJORS if table.handler_for(major) is not None
        ],
        "unload": optional(table.unload),
        "start_io": optional(table.start_io),
        "add_device": optional(table.add_device),
        "fast_io_dispatch": optional(table.fast_io_dispatch),
        "driver_model": {"model": verdict.model.lower(), "kernel": verdict.kernel, "reasons": list(verdict.reasons)},
        "stores": {"supplied": len(stores), "unrecognised": unrecognised, "ignored": ignored},
        "overwritten": ctx.page(overwritten, args["offset"], args["limit"]),
    })


STORE_ITEM = object_schema(
    {
        "member": {"type": "string", "minLength": 1, "maxLength": 96,
                   "description": "DRIVER_OBJECT member as HLIL shows it: MajorFunction[0xe], "
                   "MajorFunction[IRP_MJ_DEVICE_CONTROL], DriverUnload, DriverStartIo, FastIoDispatch, or AddDevice "
                   "(DriverExtension->AddDevice). Give this or offset."},
        "offset": {"type": "integer", "minimum": 0, "maximum": 0x1000,
                   "description": "Byte offset of the store relative to the DRIVER_OBJECT pointer (MLIL [arg1 + 0xe0]), "
                   "or relative to DriverExtension when via_extension is true. Give this or member."},
        "value": address_schema("The address stored (the handler routine)."),
        "address": address_schema("Address of the store instruction (optional)."),
        "via_extension": {"type": "boolean", "description": "True when the store goes through DriverExtension."},
        "fill": {"type": "boolean",
                 "description": "True for a loop that writes value into every MajorFunction slot."},
    },
    ["value"],
)

FUNCTION_ITEM = object_schema(
    {
        "address": address_schema("Function start address."),
        "name": {"type": "string", "maxLength": 1024, "description": "Function name."},
    },
    ["address", "name"],
)

IMPORTS_FIELD = {
    "type": "array",
    "maxItems": MAX_IMPORT_NAMES,
    "items": {"type": "string", "maxLength": MAX_NAME_BYTES},
    "description": "Imported function names from list_imports (module! and __imp_ decorations are normalised).",
}

RESOLVE_ANALYSIS = object_schema(
    {
        "stores": {
            "type": "array",
            "maxItems": MAX_STORES,
            "description": "Constant stores into the DRIVER_OBJECT seen in DriverEntry and the functions it passes "
            "the DRIVER_OBJECT to, in program order (later stores win). From decompile_function / get_il (hlil) of "
            "DriverEntry: for every 'arg1->MajorFunction[0xe] = sub_140001100' add {member: 'MajorFunction[0xe]', "
            "value: '0x140001100', address: <instruction address>}; from get_il (mlil) '[arg1 + 0xe0].q = ...' "
            "use offset 0xe0 instead of member.",
            "items": STORE_ITEM,
        },
        "functions": {
            "type": "array",
            "maxItems": MAX_FUNCTIONS,
            "description": "Optional {address, name} pairs from bn_functions or function_at, used to name handlers.",
            "items": FUNCTION_ITEM,
        },
        "imports": IMPORTS_FIELD,
    },
    ["stores"],
    description="DriverEntry data obtained from Binary Ninja.",
)

ENTRY = {
    "type": "object",
    "required": ["major", "major_name", "handler", "function_name", "store_address", "via_fill"],
    "properties": {
        "major": {"type": "integer", "minimum": 0, "maximum": MAX_MAJOR, "description": "IRP_MJ_* major function index."},
        "major_name": {"type": "string", "description": "The IRP_MJ_* name of the major."},
        "handler": dict(HEX, description="Handler routine address."),
        "function_name": {"type": ["string", "null"],
                          "description": "Function name of the handler, or null when no name was supplied for it."},
        "store_address": dict(HEX_OR_NULL, description="Address of the store instruction, or null."),
        "via_fill": {"type": "boolean",
                     "description": "True when installed by a fill loop writing every MajorFunction slot."},
    },
}

#: One recovered handler grouped by address (``_resolve_dispatch`` handlers rows).
HANDLER_ITEM = {
    "type": "object",
    "required": ["address", "function_name", "majors", "major_names", "suggested_name", "installed_by_fill"],
    "properties": {
        "address": dict(HEX, description="The handler routine address."),
        "function_name": {"type": ["string", "null"], "description": "Function name at that address, or null."},
        "majors": {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": MAX_MAJOR},
                   "description": "The IRP_MJ_* indices this routine serves."},
        "major_names": {"type": "array", "items": {"type": "string"},
                        "description": "The IRP_MJ_* names of those majors."},
        "suggested_name": {"type": "string",
                           "description": "A conventional handler name (DispatchDeviceControl, ...)."},
        "installed_by_fill": {"type": "boolean", "description": "True when installed by a MajorFunction fill loop."},
    },
}

#: One IOCTL/FSCTL control handler to analyse next (``_resolve_dispatch`` control_handlers rows).
CONTROL_HANDLER_ITEM = {
    "type": "object",
    "required": ["major", "major_name", "handler"],
    "properties": {
        "major": {"type": "integer", "minimum": 0, "maximum": MAX_MAJOR, "description": "IRP_MJ_* major index."},
        "major_name": {"type": "string", "description": "The IRP_MJ_* name of the major."},
        "handler": dict(HEX, description="The control handler's address."),
    },
}

#: One overwritten DRIVER_OBJECT store (``_resolve_dispatch`` overwritten page rows).
OVERWRITTEN_ITEM = {
    "type": "object",
    "required": ["offset", "member", "value", "store_address"],
    "properties": {
        "offset": {"type": "integer", "minimum": 0,
                   "description": "Byte offset of the overwritten member within the DRIVER_OBJECT."},
        "member": {"type": ["string", "null"],
                   "description": "The DRIVER_OBJECT member name (AddDevice for DriverExtension->AddDevice), or null."},
        "value": dict(HEX, description="The address that was stored."),
        "store_address": dict(HEX_OR_NULL, description="Address of the store instruction, or null."),
    },
}

RESOLVE_DATA_SCHEMA = {
    "type": "object",
    "required": ["pointer_size", "entries", "handlers", "control_handlers", "unload", "start_io", "add_device",
                 "fast_io_dispatch", "driver_model", "stores", "overwritten"],
    "properties": {
        "pointer_size": {"enum": [4, 8], "description": "Pointer size of the image (4 or 8)."},
        "entries": {"type": "array", "maxItems": MAX_MAJOR + 1, "items": ENTRY,
                    "description": "The dispatch table: one entry per resolved IRP_MJ_* major."},
        "handlers": {"type": "array", "maxItems": MAX_MAJOR + 1, "items": HANDLER_ITEM,
                     "description": "Handlers grouped by address, each with the majors it serves."},
        "control_handlers": {"type": "array", "maxItems": 3, "items": CONTROL_HANDLER_ITEM,
                             "description": "The IOCTL/FSCTL control handlers to analyse next."},
        "unload": dict(HEX_OR_NULL, description="DriverUnload routine address, or null."),
        "start_io": dict(HEX_OR_NULL, description="DriverStartIo routine address, or null."),
        "add_device": dict(HEX_OR_NULL, description="AddDevice routine address, or null."),
        "fast_io_dispatch": dict(HEX_OR_NULL, description="FastIoDispatch table address, or null."),
        "driver_model": {"type": "object", "required": ["model", "kernel", "reasons"],
                         "properties": {"model": {"enum": ["wdm", "kmdf", "unknown"],
                                                  "description": "The driver-model verdict."},
                                        "kernel": {"type": "boolean", "description": "True when the file is a kernel driver."},
                                        "reasons": {"type": "array", "items": {"type": "string"},
                                                    "description": "Human-readable reasons behind the verdict."}}},
        "stores": {"type": "object", "required": ["supplied", "unrecognised", "ignored"],
                   "properties": {"supplied": {"type": "integer", "minimum": 0,
                                               "description": "Number of stores supplied."},
                                  "unrecognised": {"type": "integer", "minimum": 0,
                                                   "description": "Stores not targeting a known DRIVER_OBJECT member."},
                                  "ignored": {"type": "integer", "minimum": 0,
                                              "description": "Stores not folded into the dispatch table (zero value or a non-routine member)."}}},
        "overwritten": _page_of(OVERWRITTEN_ITEM),
    },
}


# ---------------------------------------------------------------------------
# driver-triage.assess_risk (bn_analysis)
# ---------------------------------------------------------------------------

def _assess_risk(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    ioctl = ctx.import_core(PLUGIN_ID, PACKAGE, "ioctl")
    risk = ctx.import_core(PLUGIN_ID, PACKAGE, "risk")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    analysis = args["analysis"]
    dispatch = ctx.import_core(PLUGIN_ID, PACKAGE, "dispatch")
    handlers: Dict[int, List[Any]] = {}
    known: Set[int] = set()
    other_majors: Set[int] = set()
    for index, item in enumerate(analysis.get("handlers", [])):
        address = parse_address(item["address"], f"handlers[{index}].address")
        framework = item.get("framework", "wdm")
        handlers.setdefault(item["major"], []).append(
            risk.HandlerInfo(item["major"], address, item.get("name", ""), None, framework))
        known.add(address)
        if item["major"] not in dispatch.CONTROL_MAJORS:
            other_majors.add(item["major"])
    if other_majors:
        ctx.warn("Handlers of " + ", ".join(dispatch.MAJOR_FUNCTION_TABLE[m] for m in sorted(other_majors)) +
                 " receive no control codes, so they were not assessed; pass the IRP_MJ_DEVICE_CONTROL (14), "
                 "IRP_MJ_INTERNAL_DEVICE_CONTROL (15) and IRP_MJ_FILE_SYSTEM_CONTROL (13) routines.")
    infos = []
    code_majors: Dict[int, Set[int]] = {}
    handler_codes: Dict[int, Set[int]] = {}
    for index, item in enumerate(analysis.get("ioctls", [])):
        where = f"$.analysis.ioctls[{index}]"
        try:
            info = ioctl.decode_ioctl(parse_address(item["code"], "code"))
        except errors.ParseError as exc:
            raise InputError(f"{where}.code is not a 32-bit control code: {exc}", details={"path": where}) from None
        infos.append(info)
        if "handler" in item:
            handler = parse_address(item["handler"], "handler")
            if handler not in known:
                raise InputError(f"{where}.handler {hex_address(handler)} is not one of the supplied handlers",
                                 details={"path": where})
            handler_codes.setdefault(handler, set()).add(info.code)
        if "major" in item:
            code_majors.setdefault(info.code, set()).add(item["major"])
    intrinsics = [
        risk.IntrinsicSite(parse_address(item["address"], "intrinsic address"), item["name"], item.get("function", ""))
        for item in analysis.get("intrinsics", [])
    ]
    report = risk.assess_risk(
        infos, handlers,
        imports=analysis.get("imports", []),
        code_majors=code_majors or None,
        handler_codes=handler_codes or None,
        runtime_routines=analysis.get("runtime_routines", []),
        image_intrinsics=intrinsics,
    )
    if not (infos or handlers or analysis.get("imports") or intrinsics or analysis.get("runtime_routines")):
        ctx.warn("The supplied analysis is empty, so nothing could be assessed.")
    if handlers:
        ctx.warn("Handler facts (probes, length checks, buffer use) come from IL data flow inside Binary Ninja and "
                 "were not supplied, so mitigations in the handlers were not credited; treat findings as review "
                 "pointers.")
    findings = [_finding(item) for item in report.findings]
    return ToolResult({
        "level": _level(report.level),
        "score": report.score,
        "counts": report.counts(),
        "ioctls_assessed": len({info.code for info in infos}),
        "handlers_assessed": sum(len(items) for major, items in handlers.items()
                                 if major in dispatch.CONTROL_MAJORS),
        "findings": ctx.page(findings, args["offset"], args["limit"]),
    })


RISK_ANALYSIS = object_schema(
    {
        "ioctls": {
            "type": "array",
            "maxItems": MAX_IOCTL_ITEMS,
            "description": "IOCTL codes the control-code handlers compare IoControlCode against. From "
            "decompile_function of each handler (switch cases / '== 0x222003' tests) or bn_il_search "
            "(function=<handler>, operation=CMP_E): one {code, handler, major} per code; handler must be one of "
            "handlers, major is 14 for IRP_MJ_DEVICE_CONTROL, 15 for INTERNAL_DEVICE_CONTROL.",
            "items": object_schema(
                {
                    "code": address_schema("The 32-bit control code (integer or 0x hex)."),
                    "handler": address_schema("Start address of the handler that compares it (optional)."),
                    "major": {"type": "integer", "minimum": 0, "maximum": MAX_MAJOR,
                              "description": "IRP_MJ_* index of that handler (optional)."},
                },
                ["code"],
            ),
        },
        "handlers": {
            "type": "array",
            "maxItems": MAX_HANDLERS,
            "description": "Control-code handlers: the IRP_MJ_DEVICE_CONTROL / INTERNAL_DEVICE_CONTROL / "
            "FILE_SYSTEM_CONTROL routines (driver-triage.resolve_dispatch control_handlers), KMDF EvtIoDeviceControl "
            "callbacks (framework kmdf, major 14) or FastIoDeviceControl (framework fastio, major 14).",
            "items": object_schema(
                {
                    "major": {"type": "integer", "minimum": 0, "maximum": MAX_MAJOR,
                              "description": "IRP_MJ_* index the routine serves."},
                    "address": address_schema("Start address of the routine."),
                    "name": {"type": "string", "maxLength": 256, "description": "Function name (optional)."},
                    "framework": {"enum": ["wdm", "kmdf", "fastio"],
                                  "description": "wdm (default), kmdf or fastio."},
                },
                ["major", "address"],
            ),
        },
        "imports": dict(IMPORTS_FIELD),
        "intrinsics": {
            "type": "array",
            "maxItems": MAX_INTRINSICS,
            "description": "Privileged-instruction intrinsics in the image: bn_il_search with operation=INTRINSIC "
            "over the whole binary; one {address, name, function} per hit (name as Binary Ninja prints it, e.g. "
            "__wrmsr, __out_dx_al).",
            "items": object_schema(
                {
                    "address": address_schema("Instruction address."),
                    "name": {"type": "string", "minLength": 1, "maxLength": 128, "description": "Intrinsic name."},
                    "function": {"type": "string", "maxLength": 256, "description": "Containing function name."},
                },
                ["address", "name"],
            ),
        },
        "runtime_routines": {
            "type": "array",
            "maxItems": MAX_ROUTINES,
            "items": {"type": "string", "maxLength": 256},
            "description": "Routine names passed to MmGetSystemRoutineAddress (the UNICODE_STRING texts found with "
            "bn_strings / bn_xrefs at its call sites).",
        },
    },
    [],
    description="IOCTL interface data obtained from Binary Ninja.",
)

RISK_DATA_SCHEMA = {
    "type": "object",
    "required": ["level", "score", "counts", "ioctls_assessed", "handlers_assessed", "findings"],
    "properties": {
        "level": {"enum": LEVELS,
                  "description": "Overall risk level: the worst finding's severity, or none when there are no findings."},
        "score": {"type": "integer", "minimum": 0, "maximum": 100, "description": "Aggregate risk score 0-100."},
        "counts": {"type": "object", "required": SEVERITIES,
                   "properties": {severity: {"type": "integer", "minimum": 0,
                                             "description": f"Number of {severity} findings."}
                                  for severity in SEVERITIES}},
        "ioctls_assessed": {"type": "integer", "minimum": 0, "description": "Number of distinct IOCTL codes assessed."},
        "handlers_assessed": {"type": "integer", "minimum": 0,
                              "description": "Number of control-code handler routines assessed."},
        "findings": _page_of(FINDING_ITEM),
    },
}


TOOLS = [
    define_tool(
        name="driver-triage.scan",
        title="Triage a Windows kernel driver file",
        description=(
            "Triage a PE file as a Windows kernel driver from its bytes: machine and subsystem, the driver model "
            "verdict (WDM, KMDF or not a driver) with its reasons, the KMDF binding (WDF_BIND_INFO: version, "
            "function-table address and count), the import list with kernel-only imports flagged, and risk "
            "findings for dangerous imported kernel routines. Dispatch routines and IOCTL codes are not recovered "
            "here (they need Binary Ninja IL); see driver-triage.resolve_dispatch and driver-triage.assess_risk."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "offset": offset_schema("Index of the first import to return."),
                "limit": limit_schema(200, 5000, "Most imports to return (default 200)."),
            },
            ["path"],
        ),
        impl=_scan,
        data_schema=SCAN_DATA_SCHEMA,
    ),
    define_tool(
        name="driver-triage.find_ioctl_tables",
        title="Find IOCTL dispatch tables in a driver file",
        description=(
            "Scan the non-executable sections of a PE driver for {code, handler} arrays: runs of IOCTL-shaped "
            "codes of one device type at a fixed stride, each entry holding a pointer to a function start "
            "(.pdata begin addresses on x64/ARM64; an executable section otherwise). Returns each table's address, "
            "stride, and entries with decoded CTL_CODE fields and handler addresses."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "min_run": {"type": "integer", "minimum": 2, "maximum": 64, "default": 3,
                            "description": "Fewest consecutive entries that make a table (default 3, the plugin's)."},
                "max_entries": {"type": "integer", "minimum": 1, "maximum": MAX_TABLE_ENTRIES, "default": 64,
                                "description": "Most entries listed per table (default 64; entry_count is always the "
                                "full count and entries_truncated tells when the list was cut)."},
                "offset": offset_schema("Index of the first table to return."),
                "limit": limit_schema(20, 200, "Most tables to return (default 20)."),
            },
            ["path"],
        ),
        impl=_find_ioctl_tables,
        data_schema=TABLES_DATA_SCHEMA,
    ),
    define_tool(
        name="driver-triage.decode_ioctl",
        title="Decode Windows IOCTL control codes",
        description=(
            "Decode 32-bit Windows I/O control codes into their CTL_CODE fields: device type and name, function, "
            "transfer method, required access, the CTL_CODE expression, documented SDK/WDK names, and how "
            "IOCTL-like the value is. Accepts integers or text such as 0x222003, 222003h or "
            "CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "codes": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_CODES,
                    "items": {"type": ["integer", "string"], "minimum": 0, "maximum": 0xFFFFFFFF, "minLength": 1,
                              "maxLength": 512},
                    "description": "Control codes: integers, or hex/decimal/CTL_CODE(...) text.",
                },
            },
            ["codes"],
        ),
        impl=_decode_ioctl,
        data_schema=DECODE_DATA_SCHEMA,
    ),
    define_tool(
        name="driver-triage.resolve_dispatch",
        title="Resolve WDM dispatch routines from DRIVER_OBJECT stores",
        description=(
            "Fold the DRIVER_OBJECT stores a caller read from DriverEntry into the driver's dispatch table: the "
            "routine of every IRP_MJ_* major (fill loops included, later stores win), DriverUnload, DriverStartIo, "
            "AddDevice and FastIoDispatch, conventional handler names (DispatchDeviceControl ...), the IOCTL/FSCTL "
            "handlers to analyse next, overwritten stores, and a driver-model verdict."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["decompile_function", "get_il", "bn_functions", "function_at", "list_imports"],
        input_schema=object_schema(
            {
                "analysis": RESOLVE_ANALYSIS,
                "pointer_size": {"enum": [4, 8], "default": 8,
                                 "description": "Pointer size of the image (8 for x64/ARM64, 4 for x86; "
                                 "bn_binary_info)."},
                "offset": offset_schema("Index of the first overwritten store to return."),
                "limit": limit_schema(100, 1000, "Most overwritten stores to return."),
            },
            ["analysis"],
        ),
        impl=_resolve_dispatch,
        data_schema=RESOLVE_DATA_SCHEMA,
    ),
    define_tool(
        name="driver-triage.assess_risk",
        title="Assess the IOCTL attack surface of a driver",
        description=(
            "Assess a driver's IOCTL interface from data a caller read in Binary Ninja: METHOD_NEITHER and "
            "FILE_ANY_ACCESS codes, internal-only codes, control-code handlers, dangerous imported or "
            "dynamically resolved kernel routines, and privileged instructions. Returns review pointers with "
            "severity, category and the code or address concerned, a 0-100 score and the overall level."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["decompile_function", "bn_il_search", "list_imports", "bn_strings", "bn_xrefs"],
        input_schema=object_schema(
            {
                "analysis": RISK_ANALYSIS,
                "offset": offset_schema("Index of the first finding to return."),
                "limit": limit_schema(100, 1000, "Most findings to return."),
            },
            ["analysis"],
        ),
        impl=_assess_risk,
        data_schema=RISK_DATA_SCHEMA,
    ),
]
