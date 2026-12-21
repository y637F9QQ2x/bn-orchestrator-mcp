"""Adapter for the pe-rebuilder plugin (PE Rebuilder).

The core rebuilds a loadable PE file from the memory image of a module.  Four
tools read a file themselves (``raw_bytes``): the headers, the import and
delay-load directories, the run-time state in the data directories
(relocations, TLS callbacks, load config) and the exports of a DLL.  Two tools
also need the exports of the *other* modules of the process the image was
dumped from (``bn_analysis``): which IAT slots are imports, and a dry-run
rebuild.  Those exports come from the caller (the Binary Ninja debugger's
module list, Binary Ninja's export list of each DLL, or ``pe-rebuilder.list_exports``);
the tools never guess them.  The rebuilt file is reported by size, SHA-256 and
format, never written or returned.

Every tool takes ``layout``: ``file`` for a PE file as stored on disk (it is
mapped the way the Windows loader maps it, :func:`layout.map_pe`), ``memory``
for a dump of a loaded module (headers at offset 0, every section at its RVA),
as the plugin reads it from the debugger or a Raw view.
"""

from __future__ import annotations

import contextlib
import hashlib
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from ..errors import AnalysisError, InputError, LimitExceededError
from ..loader import sniff_format
from .base import (
    BN_ANALYSIS,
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

PLUGIN_ID = "pe-rebuilder"
PACKAGE = "pe_rebuilder"

MAX_SECTIONS = 1024  # pe_rebuilder.core.constants.MAX_SECTIONS: the parser refuses more
MAX_DIRECTORIES = 16  # NUMBER_OF_DIRECTORY_ENTRIES
MAX_TLS_CALLBACKS = 256  # pe_rebuilder.core.fixups.MAX_TLS_CALLBACKS
MAX_CFG_SLOTS = 5  # the five Control Flow Guard pointer fields of the load config
MAX_RELOCATION_PROBLEMS = 8  # pe_rebuilder.core.fixups._MAX_PROBLEMS
MAX_EXPORTS_PER_MODULE = 0x10000  # pe_rebuilder.core.constants.MAX_EXPORTS
MAX_MAPPED_IMAGE = 0x10000000  # 256 MiB: largest memory image a file may expand to (the core allows 512 MiB)
MAX_ROWS = 256  # detail lists (rejected slots, runs, ...) are capped here; the main list of a tool is paginated
MAX_MODULE_ROWS = 1024
MAX_NOTES = 64
MAX_ALIASES = 32
MAX_MODULES = 512
MAX_TOTAL_EXPORTS = 500_000
MAX_NAME = 4096  # pe_rebuilder.core.constants.MAX_NAME_LENGTH
MAX_DLL_NAME = 255  # pe_rebuilder.core.constants.MAX_DLL_NAME_LENGTH
MAX_RUN_MODULES = 16  # module names listed per IAT run
MAX_OFFSET = (1 << 53) - 1  # paging offsets stay safe JSON integers (they are echoed in the page object)
_PATH_CHARACTERS = "\\/:"  # a module name is a file name: pe_rebuilder.core.module_map refuses these too

LAYOUT_FILE = "file"
LAYOUT_MEMORY = "memory"

# ---------------------------------------------------------------------------
# schema fragments
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
COUNT = {"type": "integer", "minimum": 0}
SHA256 = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
STRINGS = {"type": "array", "items": {"type": "string"}}
PAGE = {"type": "object", "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]}


def _page(item_schema: Dict[str, Any]) -> Dict[str, Any]:
    """The envelope page shape ``{items, total, offset, limit, returned, truncated, next_offset}`` with its
    ``items`` element documented by ``item_schema``."""
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {"items": {"type": "array", "items": item_schema}, "total": COUNT},
    }


def _described(schema: Dict[str, Any], description: str) -> Dict[str, Any]:
    """``schema`` with a ``description`` added (the shared fragments carry none of their own)."""
    return dict(schema, description=description)

LAYOUT_SCHEMA = {
    "type": "string",
    "enum": [LAYOUT_FILE, LAYOUT_MEMORY],
    "default": LAYOUT_FILE,
    "description": "How the bytes are laid out: 'file' (default) for a PE file as stored on disk, 'memory' for a "
    "dump of a loaded module (headers at offset 0, every section at its RVA, as a debugger or a Raw view reads it).",
}
IMAGE_BASE_SCHEMA = address_schema(
    "Address the module was loaded at (the load base); default: the ImageBase in its headers. Give it for a memory "
    "dump whose headers do not record where it was loaded."
)

SECTION_SCHEMA = {
    "type": "object",
    "required": ["name", "virtual_address", "virtual_size", "raw_offset", "raw_size", "characteristics", "flags"],
    "properties": {
        "name": {"type": "string"},
        "virtual_address": HEX,
        "virtual_size": COUNT,
        "raw_offset": COUNT,
        "raw_size": COUNT,
        "characteristics": HEX,
        "flags": {"type": "string", "pattern": "^[r-][w-][x-]$"},
    },
}

ANALYSIS_SCHEMA = object_schema(
    {
        "modules": {
            "type": "array",
            "maxItems": MAX_MODULES,
            "description": "The other modules loaded in the process the image was dumped from (not the image itself), "
            "each with the absolute addresses of its exported functions in that process. From Binary Ninja: "
            "bn_dbg_modules gives each module's name, base and size; for the exports, open the module's DLL in Binary "
            "Ninja and page through list_exports, rebasing every address to the module's base in the process "
            "(address - that view's image base + base), or call pe-rebuilder.list_exports on the DLL file with "
            "base set. bn_dbg_symbols can load a live module's symbols first. An empty list means only the import "
            "and delay-load directories found in the image are used.",
            "items": object_schema(
                {
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_DLL_NAME,
                        "description": "Module file name as loaded, for example KERNEL32.DLL.",
                    },
                    "base": address_schema("Address the module is loaded at in the process."),
                    "size": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 0x20000000,
                        "description": "SizeOfImage of the module in the process (0 or absent when unknown); when "
                        "given, every export address must lie inside base .. base + size.",
                    },
                    "exports": {
                        "type": "array",
                        "maxItems": MAX_EXPORTS_PER_MODULE,
                        "description": "Exported functions: {address, name}; an export by ordinal only is named "
                        "'#<ordinal>' (for example '#17'). Several names may share an address.",
                        "items": object_schema(
                            {
                                "address": address_schema("Absolute address of the function in the process."),
                                "name": {
                                    "type": "string",
                                    "minLength": 1,
                                    "maxLength": MAX_NAME,
                                    "description": "Export name, or '#<ordinal>'.",
                                },
                            },
                            ["address", "name"],
                        ),
                    },
                    "forwarded": {
                        "type": "array",
                        "maxItems": MAX_EXPORTS_PER_MODULE,
                        "description": "Optional forwarded exports whose target address is known: {address of the "
                        "forwarded-to function (in another module), name this module exports it under}; for example "
                        "KERNEL32 HeapAlloc at the address of ntdll's RtlAllocateHeap. Lets a slot holding the "
                        "forwarded-to address be attributed to this module.",
                        "items": object_schema(
                            {
                                "address": address_schema("Absolute address of the forwarded-to function."),
                                "name": {
                                    "type": "string",
                                    "minLength": 1,
                                    "maxLength": MAX_NAME,
                                    "description": "Name (or '#<ordinal>') this module exports it under.",
                                },
                            },
                            ["address", "name"],
                        ),
                    },
                },
                ["name", "base", "exports"],
            ),
        }
    },
    ["modules"],
    description="Exports of the other modules of the process, obtained through Binary Ninja.",
)

BN_SOURCES = ("bn_dbg_modules", "list_exports", "bn_dbg_symbols")

ANALYSIS_OPTIONS = {
    "use_import_directory": {
        "type": "boolean",
        "default": True,
        "description": "Use the import directory found in the image as evidence (default true).",
    },
    "trace_stubs": {
        "type": "boolean",
        "default": True,
        "description": "Follow redirection stubs (jmp, push/ret, ...) inside the image to the export they lead to "
        "(default true).",
    },
    "require_code_refs": {
        "type": "boolean",
        "default": True,
        "description": "Accept an isolated slot only when code reads it with call/jmp/mov (default true).",
    },
    "delay_imports": {
        "type": "string",
        "enum": ["keep", "import"],
        "default": "keep",
        "description": "'keep' (default): delay-loaded DLLs stay delay-loaded; 'import': import them normally.",
    },
}

FILE_SCHEMA = {
    "type": "object",
    "required": ["name", "size", "sha256"],
    "properties": {
        "name": {"type": "string", "description": "File name of the analysed binary."},
        "size": _described(COUNT, "File size in bytes."),
        "sha256": _described(SHA256, "SHA-256 of the file's bytes, lower-case hex."),
    },
}

#: One import row, as :func:`_import_item` builds it (used by list_imports slots, resolve_imports and rebuild).
IMPORT_ITEM = {
    "type": "object",
    "required": ["slot_rva", "module", "name", "ordinal", "hint", "source"],
    "properties": {
        "slot_rva": _described(HEX, "RVA of the IAT slot in the image."),
        "module": {"type": "string", "description": "DLL that provides the function."},
        "name": {"type": "string", "description": "Function name, or '#<ordinal>' for an import by ordinal."},
        "ordinal": {"type": ["integer", "null"], "description": "Import ordinal when the name is '#<ordinal>', else null."},
        "hint": _described(COUNT, "Hint index into the exporting module's name table (0 when unknown)."),
        "source": {
            "enum": ["scan", "traced", "directory", "delay", "override"],
            "description": "How the slot was identified: 'scan' (its value is an export address), 'traced' (through a "
            "redirection stub to its export), 'directory' (named by the import directory), 'delay' (the delay-load "
            "directory), or 'override' (supplied by the caller).",
        },
    },
}

#: An IAT slot of list_imports: an import row plus which directory it comes from and the value the slot holds.
IMPORT_SLOT_ITEM = {
    "type": "object",
    "required": IMPORT_ITEM["required"] + ["kind", "slot_value"],
    "properties": {
        **IMPORT_ITEM["properties"],
        "kind": {"enum": ["import", "delay"], "description": "Which directory the slot comes from: the import "
                 "directory ('import') or the delay-load directory ('delay')."},
        "slot_value": _described(HEX_OR_NULL, "Value the slot holds: a lookup value (ordinal, or hint/name RVA) in a "
                     "file layout, a resolved import address in a memory dump; null when a delay slot's value is "
                     "unavailable."),
    },
}

#: A resolved import row (resolve_imports): an import row plus the IAT slot value it was found at.
IMPORT_RESOLVE_ITEM = {
    "type": "object",
    "required": IMPORT_ITEM["required"] + ["slot_value"],
    "properties": {
        **IMPORT_ITEM["properties"],
        "slot_value": _described(HEX_OR_NULL, "The export address the IAT slot holds; null when the slot is 0 or "
                     "its value is unavailable."),
    },
}

#: One export row of list_exports.
EXPORT_ITEM = {
    "type": "object",
    "required": ["address", "name", "ordinal", "other_names", "hint", "forwarder"],
    "properties": {
        "address": _described(HEX_OR_NULL, "Absolute address of the export at the load base; null for a forwarded "
                   "export (which has no address in this module)."),
        "name": {"type": "string", "description": "Preferred export name, or '#<ordinal>' for an export by ordinal only."},
        "ordinal": {"type": ["integer", "null"], "description": "Export ordinal, when known."},
        "other_names": _described(STRINGS, "Other names that resolve to the same address (aliases)."),
        "hint": {"type": ["integer", "null"], "description": "Export name-table hint index, when known."},
        "forwarder": {"type": ["string", "null"], "description": "Forwarder string (for example "
                      "'NTDLL.RtlAllocateHeap') for a forwarded export; null for a normal export."},
    },
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _core(ctx: CallContext, module: str = "") -> Any:
    return ctx.import_core(PLUGIN_ID, PACKAGE, module)


@contextlib.contextmanager
def _core_errors(ctx: CallContext, core: Any, what: str) -> Iterator[None]:
    """Translate the core's own exceptions: cancellation, bad scan input, malformed image."""
    try:
        yield
    except core.Cancelled:
        ctx.check()  # timeout or cancelled
        raise
    except core.ScanError as exc:
        raise InputError(f"{what}: {exc}") from None
    except core.PERebuilderError as exc:
        raise AnalysisError(f"{what}: {exc}") from None


def _cap(ctx: CallContext, items: Sequence[Any], limit: int, what: str) -> List[Any]:
    if len(items) > limit:
        ctx.mark_truncated(f"only the first {limit} of {len(items)} {what} are listed")
    return list(items[:limit])


def _parse_header(ctx: CallContext, core: Any, data: bytes, name: str) -> Any:
    with _core_errors(ctx, core, f"{name} has a PE signature but its headers cannot be parsed"):
        return core.parse_pe_header(data)


def _load_base(args: Dict[str, Any], header: Any) -> int:
    if args.get("image_base") is None:
        return header.image_base
    base = parse_address(args["image_base"], "image_base")
    if not header.is_pe32_plus and base > 0xFFFFFFFF:
        raise InputError(f"image_base {hex_address(base)} does not fit the 32-bit address space of a PE32 image")
    return base


def _image(args: Dict[str, Any], ctx: CallContext) -> Tuple[Any, Any, bytes, int]:
    """``(core, header, memory image, load base)`` of the ``path`` argument in its ``layout``."""
    binary = ctx.binary
    binary.require_format("pe")
    core = _core(ctx)
    header = _parse_header(ctx, core, binary.data, binary.name)
    base = _load_base(args, header)
    if args["layout"] == LAYOUT_MEMORY:
        if len(binary.data) < header.size_of_image:
            ctx.warn(
                f"the dump holds {len(binary.data):#x} bytes, fewer than its SizeOfImage {header.size_of_image:#x}; "
                "the missing part is treated as absent"
            )
        return core, header, binary.data, base
    layout = _core(ctx, "layout")
    with _core_errors(ctx, core, f"{binary.name} cannot be mapped into memory"):
        size = layout.image_size(header)
        if size > MAX_MAPPED_IMAGE:
            raise LimitExceededError(
                f"{binary.name} maps to a {size:#x}-byte image; the limit is {MAX_MAPPED_IMAGE:#x}",
                details={"image_size": size, "max_image_size": MAX_MAPPED_IMAGE},
            )
        image = core.map_pe(binary.data, header)
    ctx.check()
    return core, header, image, base


def _ordinal(core_models: Any, name: str) -> Optional[int]:
    return core_models.parse_ordinal_name(name)


def _sections(report: Any, sections: Sequence[Any]) -> List[Dict[str, Any]]:
    return [
        {
            "name": section.name,
            "virtual_address": hex_address(section.vaddr),
            "virtual_size": section.vsize,
            "raw_offset": section.raw_offset,
            "raw_size": section.raw_size,
            "characteristics": hex_address(section.characteristics),
            "flags": report.section_flags(section.characteristics),
        }
        for section in sections
    ]


def _import_item(models: Any, entry: Any) -> Dict[str, Any]:
    return {
        "slot_rva": hex_address(entry.rva),
        "module": entry.module,
        "name": entry.name,
        "ordinal": _ordinal(models, entry.name),
        "hint": entry.hint,
        "source": entry.source,
    }


def _rank(name: str) -> Tuple[bool, str]:
    return (name.startswith("#"), name)


def _module_name(core: Any, models: Any, name: str, where: str) -> str:
    """A supplied module name, checked the way the core checks the names of a module map and of an import
    descriptor (otherwise the core silently rejects every slot of the module)."""
    if "\x00" in name or not name.strip():
        raise InputError(f"{where}.name: a module name must not be blank or contain a NUL character")
    if any(char in name for char in _PATH_CHARACTERS):
        raise InputError(f"{where}.name: {name[:80]!r} must be a file name without a path (for example KERNEL32.DLL)")
    try:
        models.encode_dll_name(name)
    except core.PERebuilderError as exc:
        raise InputError(f"{where}.name: {exc}") from None
    return name


def _export_name(core: Any, models: Any, name: str, where: str) -> str:
    """A supplied export name: an ordinal ('#n') or a name the core can write into an import directory."""
    if name.startswith("#"):
        if models.parse_ordinal_name(name) is None:
            raise InputError(
                f"{where}.name: {name[:80]!r} is neither a function name nor an ordinal ('#' followed by a decimal "
                "number from 0 to 65535)"
            )
        return name
    if "\x00" in name:
        raise InputError(f"{where}.name: an export name must not contain a NUL character")
    try:
        models.encode_function_name(name)
    except core.PERebuilderError as exc:
        raise InputError(f"{where}.name: {exc}") from None
    return name


def _export_index(args: Dict[str, Any], ctx: CallContext, core: Any) -> Tuple[Any, int]:
    """The caller's module exports as the core's ExportIndex (None when empty), and the export count."""
    modules = args["analysis"]["modules"]
    total = sum(len(item["exports"]) + len(item.get("forwarded", ())) for item in modules)
    if total > MAX_TOTAL_EXPORTS:
        raise LimitExceededError(
            f"the supplied modules hold {total} exports; at most {MAX_TOTAL_EXPORTS} are accepted per call",
            details={"exports": total, "max_exports": MAX_TOTAL_EXPORTS},
        )
    models = _core(ctx, "models")
    exports_module = _core(ctx, "exports")
    seen: Dict[str, int] = {}
    built = []
    for index, item in enumerate(modules):
        where = f"$.analysis.modules[{index}]"
        module_name = _module_name(core, models, item["name"], where)
        key = exports_module.module_key(module_name)  # the core's identity: KERNEL32 and kernel32.dll are one module
        if key in seen:
            raise InputError(f"{where}: module {module_name!r} is listed twice (first at modules[{seen[key]}])")
        seen[key] = index
        base = parse_address(item["base"], f"{where}.base")
        size = item.get("size") or 0
        labels: Dict[int, List[str]] = {}
        for position, export in enumerate(item["exports"]):
            _export_name(core, models, export["name"], f"{where}.exports[{position}]")
            address = parse_address(export["address"], f"{where}.exports[{position}].address")
            if address < base or (size and address >= base + size):
                raise InputError(
                    f"{where}.exports[{position}]: {export['name']!r} at {hex_address(address)} lies outside the "
                    f"module ({hex_address(base)} + {size:#x}); export addresses must be absolute addresses in the "
                    "process"
                )
            labels.setdefault(address, []).append(export["name"])
        resolved: Dict[int, str] = {}
        for position, export in enumerate(item.get("forwarded", ())):
            _export_name(core, models, export["name"], f"{where}.forwarded[{position}]")
            address = parse_address(export["address"], f"{where}.forwarded[{position}].address")
            if address == 0:
                raise InputError(f"{where}.forwarded[{position}]: the address must not be 0")
            current = resolved.get(address)
            if current is None or _rank(export["name"]) < _rank(current):
                resolved[address] = export["name"]
        exports = {address: min(names, key=_rank) for address, names in labels.items()}
        symbols: Dict[str, int] = {}
        for address in sorted(labels):
            for name in labels[address]:
                symbols.setdefault(name, address)
        built.append(
            core.ModuleExports(
                name=item["name"], base=base, exports=exports, symbols=symbols, size=size, resolved=resolved
            )
        )
        ctx.check()
    if not built:
        return None, 0
    with _core_errors(ctx, core, "the supplied module exports cannot be indexed"):
        index = core.build_export_index(built, resolve_forwarders=True)
    if not index.export_count:
        return None, 0
    return index, index.export_count


def _flag_core_caps(ctx: CallContext, relocations: Any, tls: Any = None) -> None:
    """Mark the data truncated where the core itself stopped listing: relocation problems and TLS callbacks."""
    if len(relocations.problems) >= MAX_RELOCATION_PROBLEMS:
        ctx.mark_truncated(
            f"the core lists at most {MAX_RELOCATION_PROBLEMS} relocation problems; the relocation directory may "
            "have more"
        )
    if tls is not None and len(tls.callbacks) >= MAX_TLS_CALLBACKS and any(
        problem.startswith(f"more than {MAX_TLS_CALLBACKS} TLS callbacks") for problem in tls.problems
    ):
        ctx.mark_truncated(f"only the first {MAX_TLS_CALLBACKS} TLS callbacks are listed")


def _analysis_options(args: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "use_import_directory": args["use_import_directory"],
        "trace_stubs": args["trace_stubs"],
        "require_code_refs": args["require_code_refs"],
        "delay_imports": args["delay_imports"],
    }


# ---------------------------------------------------------------------------
# pe-rebuilder.parse_headers
# ---------------------------------------------------------------------------

HEADERS_SCHEMA = {
    "type": "object",
    "required": ["file", "layout", "pe", "checksum", "sections", "data_directories", "overlay", "repairs"],
    "properties": {
        "file": FILE_SCHEMA,
        "layout": {"enum": [LAYOUT_FILE, LAYOUT_MEMORY],
                   "description": "The layout the file was read in: 'file' or 'memory'."},
        "pe": {
            "type": "object",
            "required": [
                "machine", "machine_id", "pe32_plus", "dll", "subsystem", "image_base", "entry_point_rva",
                "entry_section", "size_of_image", "size_of_headers", "section_alignment", "file_alignment",
                "characteristics", "dll_characteristics", "timestamp",
            ],
            "properties": {
                "machine": {"type": "string", "description": "Machine architecture name (for example 'x86_64'); a "
                            "'0xNNNN' hex string for an unrecognised machine id."},
                "machine_id": _described(HEX, "IMAGE_FILE_HEADER Machine field as a hex string."),
                "pe32_plus": {"type": "boolean", "description": "True for a PE32+ (64-bit) image, false for PE32 (32-bit)."},
                "dll": {"type": "boolean", "description": "True when the IMAGE_FILE_DLL characteristic is set."},
                "subsystem": _described(COUNT, "IMAGE_OPTIONAL_HEADER Subsystem as an integer (for example 2 = GUI, "
                             "3 = console, 1 = native)."),
                "image_base": _described(HEX, "Preferred load address (ImageBase) as a hex string."),
                "entry_point_rva": _described(HEX, "AddressOfEntryPoint as an RVA hex string."),
                "entry_section": {"type": ["string", "null"], "description": "Name of the section the entry point "
                                  "falls in; null for a zero entry point or one in no section."},
                "size_of_image": _described(COUNT, "SizeOfImage: the image's size in memory, in bytes."),
                "size_of_headers": _described(COUNT, "SizeOfHeaders in bytes."),
                "section_alignment": _described(COUNT, "Section alignment in memory, in bytes."),
                "file_alignment": _described(COUNT, "Raw-data alignment in the file, in bytes."),
                "characteristics": _described(HEX, "IMAGE_FILE_HEADER Characteristics flags as a hex string."),
                "dll_characteristics": _described(HEX, "DllCharacteristics flags (for example DYNAMIC_BASE, "
                                      "NX_COMPAT) as a hex string."),
                "timestamp": _described(COUNT, "TimeDateStamp as a Unix time (seconds since 1970)."),
            },
        },
        "checksum": {
            "type": "object",
            "required": ["stored", "computed", "matches"],
            "properties": {
                "stored": _described(HEX, "CheckSum recorded in the optional header."),
                "computed": _described(HEX_OR_NULL, "CheckSum recomputed over the file; null for a memory layout."),
                "matches": {"type": ["boolean", "null"], "description": "Whether stored equals computed; null when "
                            "not computed (memory layout)."},
            },
        },
        "sections": {"type": "array", "maxItems": MAX_SECTIONS, "items": SECTION_SCHEMA},
        "data_directories": {
            "type": "array",
            "maxItems": MAX_DIRECTORIES,
            "items": {
                "type": "object",
                "required": ["index", "name", "rva", "size"],
                "properties": {
                    "index": _described(COUNT, "Data-directory index (0..15)."),
                    "name": {"type": "string", "description": "Directory name (for example 'Import', 'Export')."},
                    "rva": _described(HEX, "RVA of the directory as a hex string."),
                    "size": _described(COUNT, "Size of the directory in bytes."),
                },
            },
        },
        "overlay": {
            "type": ["object", "null"],
            "required": ["offset", "size", "certificate_size"],
            "properties": {
                "offset": _described(COUNT, "File offset where the overlay (data after the last section) begins."),
                "size": _described(COUNT, "Overlay size in bytes."),
                "certificate_size": _described(COUNT, "Bytes of the overlay that are the Authenticode certificate table."),
            },
        },
        "repairs": {"type": "array", "maxItems": MAX_NOTES, "items": {"type": "string"},
                    "description": "Header repairs a rebuild would make (damaged alignments, overlapping or unsized "
                    "sections), each a short English note."},
    },
}


def _parse_headers(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    binary.require_format("pe")
    core = _core(ctx)
    constants = _core(ctx, "constants")
    report = _core(ctx, "report")
    rebuild = _core(ctx, "rebuild")
    header = _parse_header(ctx, core, binary.data, binary.name)
    file_layout = args["layout"] == LAYOUT_FILE
    computed = None
    overlay = None
    if file_layout:
        checksum = _core(ctx, "checksum")
        with _core_errors(ctx, core, f"{binary.name} cannot be checksummed"):
            computed = checksum.pe_checksum(binary.data)
            found = core.find_overlay(binary.data, header)
        overlay = {"offset": found.offset, "size": len(found.data), "certificate_size": found.certificate_size}
    image_length = header.size_of_image if file_layout else len(binary.data)
    with _core_errors(ctx, core, f"the headers of {binary.name} cannot be checked"):
        _repaired, notes = rebuild.repair_header(header, image_length)
    entry = header.section_for_rva(header.entry_point) if header.entry_point else None
    directories = [
        {"index": index, "name": constants.DIRECTORY_NAMES[index], "rva": hex_address(item.rva), "size": item.size}
        for index, item in enumerate(header.data_directories)
        if item.is_present
    ]
    return {
        "file": {"name": binary.name, "size": binary.size, "sha256": binary.sha256},
        "layout": args["layout"],
        "pe": {
            "machine": header.machine_name,
            "machine_id": hex_address(header.machine),
            "pe32_plus": header.is_pe32_plus,
            "dll": header.is_dll,
            "subsystem": header.subsystem,
            "image_base": hex_address(header.image_base),
            "entry_point_rva": hex_address(header.entry_point),
            "entry_section": entry.name if entry is not None else None,
            "size_of_image": header.size_of_image,
            "size_of_headers": header.size_of_headers,
            "section_alignment": header.section_alignment,
            "file_alignment": header.file_alignment,
            "characteristics": hex_address(header.characteristics),
            "dll_characteristics": hex_address(header.dll_characteristics),
            "timestamp": header.timestamp,
        },
        "checksum": {
            "stored": hex_address(header.checksum),
            "computed": hex_address(computed) if computed is not None else None,
            "matches": (computed == header.checksum) if computed is not None else None,
        },
        "sections": _sections(report, header.sections),
        "data_directories": directories,
        "overlay": overlay,
        "repairs": _cap(ctx, notes, MAX_NOTES, "header repairs"),
    }


# ---------------------------------------------------------------------------
# pe-rebuilder.list_imports
# ---------------------------------------------------------------------------

IMPORTS_SCHEMA = {
    "type": "object",
    "required": ["layout", "load_base", "import_directory", "delay_directory", "modules", "slots", "problems"],
    "properties": {
        "load_base": _described(HEX, "Address the image is treated as loaded at (the load base)."),
        "import_directory": {
            "type": "object",
            "required": ["present", "descriptors", "functions", "without_lookup"],
            "properties": {
                "present": {"type": "boolean", "description": "Whether the image has an import directory."},
                "descriptors": _described(COUNT, "Number of import descriptors (imported DLLs) read."),
                "functions": _described(COUNT, "Total imported functions across the descriptors."),
                "without_lookup": _described(COUNT, "Descriptors with no OriginalFirstThunk (their functions can "
                                  "only be named from IAT values)."),
            },
        },
        "delay_directory": {
            "type": "object",
            "required": ["present", "descriptors", "functions"],
            "properties": {
                "present": {"type": "boolean", "description": "Whether the image has a delay-load directory."},
                "descriptors": _described(COUNT, "Number of delay-load descriptors read."),
                "functions": _described(COUNT, "Total delay-loaded functions across the descriptors."),
            },
        },
        "modules": {
            "type": "array",
            "maxItems": MAX_MODULE_ROWS,
            "items": {
                "type": "object",
                "required": ["module", "kind", "descriptor_rva", "iat_rva", "functions"],
                "properties": {
                    "module": {"type": "string", "description": "DLL name of the descriptor."},
                    "kind": {"enum": ["import", "import_without_lookup", "delay"],
                             "description": "'import', 'import_without_lookup' (no OriginalFirstThunk) or 'delay'."},
                    "descriptor_rva": _described(HEX, "RVA of the descriptor structure."),
                    "iat_rva": _described(HEX, "RVA of the descriptor's IAT (FirstThunk)."),
                    "functions": {"type": ["integer", "null"], "description": "Functions in this descriptor; null "
                                  "for an import_without_lookup descriptor."},
                },
            },
        },
        "slots": _page(IMPORT_SLOT_ITEM),
        "problems": {"type": "array", "maxItems": MAX_NOTES, "items": {"type": "string"},
                     "description": "Damaged descriptors that were skipped, each a short English note."},
    },
}


def _list_imports(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core, header, image, base = _image(args, ctx)
    models = _core(ctx, "models")
    directories = _core(ctx, "directories")
    constants = _core(ctx, "constants")
    with _core_errors(ctx, core, "the import directories cannot be read"):
        imports = core.read_import_directory(image, header)
        delays, delay_problems = core.read_delay_directory(image, header, base)
    size = header.pointer_size
    modules: List[Dict[str, Any]] = []
    slots: List[Dict[str, Any]] = []
    for descriptor in imports.descriptors:
        modules.append({"module": descriptor.module, "kind": "import", "descriptor_rva": hex_address(descriptor.rva),
                        "iat_rva": hex_address(descriptor.first_thunk), "functions": len(descriptor.entries)})
        for entry in descriptor.entries:
            slots.append(dict(_import_item(models, entry), kind="import", slot_value=hex_address(entry.address)))
    for rva, module, first_thunk in imports.without_lookup:
        modules.append({"module": module, "kind": "import_without_lookup", "descriptor_rva": hex_address(rva),
                        "iat_rva": hex_address(first_thunk), "functions": None})
    for delay in delays:
        modules.append({"module": delay.module, "kind": "delay", "descriptor_rva": hex_address(delay.rva),
                        "iat_rva": hex_address(delay.iat_rva), "functions": len(delay.names)})
        for entry in delay.entries():
            value = directories.slot_value(image, entry.rva, size)
            slots.append(dict(_import_item(models, entry), kind="delay",
                              slot_value=hex_address(value) if value is not None else None))
    if imports.without_lookup:
        ctx.warn(
            f"{len(imports.without_lookup)} import descriptor(s) have no OriginalFirstThunk; their functions can only be "
            "named from the IAT values (use pe-rebuilder.resolve_imports with the process's module exports)"
        )
    if not imports.present and not delays:
        ctx.warn("the image has no import or delay-load directory")
    return {
        "layout": args["layout"],
        "load_base": hex_address(base),
        "import_directory": {
            "present": imports.present,
            "descriptors": len(imports.descriptors),
            "functions": len(imports.entries),
            "without_lookup": len(imports.without_lookup),
        },
        "delay_directory": {
            "present": bool(header.directory(constants.DIR_DELAY_IMPORT).rva),
            "descriptors": len(delays),
            "functions": sum(len(delay.names) for delay in delays),
        },
        "modules": _cap(ctx, modules, MAX_MODULE_ROWS, "import descriptors"),
        "slots": ctx.page(slots, args["offset"], args["limit"]),
        "problems": _cap(ctx, list(imports.problems) + list(delay_problems), MAX_NOTES, "directory problems"),
    }


# ---------------------------------------------------------------------------
# pe-rebuilder.parse_fixups
# ---------------------------------------------------------------------------

FIXUPS_SCHEMA = {
    "type": "object",
    "required": ["layout", "load_base", "relocations", "inferred_load_base", "load_base_matches", "tls", "load_config"],
    "properties": {
        "load_base": HEX,
        "inferred_load_base": HEX_OR_NULL,
        "load_base_matches": {"type": ["boolean", "null"]},
        "relocations": {
            "type": "object",
            "required": ["present", "blocks", "entries", "pointer_entries", "pointers_in_image", "fatal", "mismatched",
                         "stub_only", "sections", "uncovered_code", "problems"],
            "properties": {
                "present": {"type": "boolean", "description": "Whether the image has a base relocation directory."},
                "blocks": _described(COUNT, "Number of relocation blocks (pages)."),
                "entries": _described(COUNT, "Total relocation entries."),
                "pointer_entries": _described(COUNT, "Entries that relocate a pointer (HIGHLOW or DIR64)."),
                "pointers_in_image": _described(COUNT, "Relocated pointers that point into the image."),
                "fatal": {"type": "boolean", "description": "True when the directory cannot be walked as the loader would."},
                "mismatched": {"type": "boolean", "description": "True when most relocated pointers do not point into "
                               "the image (the directory does not describe it)."},
                "stub_only": {"type": "boolean", "description": "True when the relocations cover only redirection stubs."},
                "sections": _described(STRINGS, "Names of the sections the relocations fall in."),
                "uncovered_code": _described(STRINGS, "Names of code sections that no relocation covers."),
                "problems": {"type": "array", "maxItems": MAX_RELOCATION_PROBLEMS, "items": {"type": "string"},
                             "description": "Relocation problems met (at most a core-defined number), each a short "
                             "English note."},
            },
        },
        "tls": {
            "type": "object",
            "required": ["present", "array_rva", "callbacks", "problems"],
            "properties": {
                "present": {"type": "boolean", "description": "Whether the image has a TLS directory."},
                "array_rva": _described(HEX_OR_NULL, "RVA of the TLS callback array; null when there is none."),
                "callbacks": {
                    "type": "array",
                    "maxItems": MAX_TLS_CALLBACKS,
                    "items": {
                        "type": "object",
                        "required": ["slot_rva", "address", "rva", "section"],
                        "properties": {
                            "slot_rva": _described(HEX, "RVA of the callback pointer slot in the TLS array."),
                            "address": _described(HEX, "Pointer value stored in the slot (a virtual address)."),
                            "rva": _described(HEX_OR_NULL, "The address as an RVA in the image; null when it points "
                                   "outside the image."),
                            "section": {"type": ["string", "null"], "description": "Name of the section the callback "
                                        "falls in; null when it is outside any section."},
                        },
                    },
                },
                "problems": {"type": "array", "items": {"type": "string"},
                             "description": "Problems met reading the TLS directory, each a short English note."},
            },
        },
        "load_config": {
            "type": "object",
            "required": ["present", "size", "cookie_rva", "cookie_value", "cookie_default", "cookie_changed",
                         "guard_flags", "cfg_instrumented", "cfg_slots", "runtime_cfg_slots", "problems"],
            "properties": {
                "present": {"type": "boolean", "description": "Whether the image has a load config directory."},
                "size": _described(COUNT, "Size field of the load config structure, in bytes."),
                "cookie_rva": _described(HEX_OR_NULL, "RVA of the /GS security cookie; null when there is none."),
                "cookie_value": _described(HEX_OR_NULL, "Value stored at the cookie RVA; null when unavailable."),
                "cookie_default": _described(HEX_OR_NULL, "The default cookie value for this image; null when there "
                                  "is no load config."),
                "cookie_changed": {"type": "boolean", "description": "True when the cookie differs from its default "
                                   "(as in a running dump)."},
                "guard_flags": _described(HEX_OR_NULL, "GuardFlags bitmask as a hex string; null when none."),
                "cfg_instrumented": {"type": "boolean", "description": "True when Control Flow Guard is instrumented."},
                "cfg_slots": {
                    "type": "array",
                    "maxItems": MAX_CFG_SLOTS,
                    "items": {
                        "type": "object",
                        "required": ["label", "kind", "slot_rva", "value", "in_image"],
                        "properties": {
                            "label": {"type": "string", "description": "Name of the CFG pointer field (for example "
                                      "GuardCFCheckFunctionPointer)."},
                            "kind": {"type": "string", "description": "Kind of CFG pointer field (the core's label "
                                     "for the field's role)."},
                            "slot_rva": _described(HEX, "RVA of the pointer field."),
                            "value": _described(HEX, "Pointer value stored in the field."),
                            "in_image": {"type": "boolean", "description": "True when the value points into the "
                                         "image (not a run-time address)."},
                        },
                    },
                },
                "runtime_cfg_slots": _described(STRINGS, "Labels of CFG pointer fields that hold run-time "
                                     "(non-image) addresses."),
                "problems": {"type": "array", "items": {"type": "string"},
                             "description": "Problems met reading the load config, each a short English note."},
            },
        },
    },
}


def _parse_fixups(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core, header, image, base = _image(args, ctx)
    fixups = _core(ctx, "fixups")
    with _core_errors(ctx, core, "the run-time state of the image cannot be read"):
        relocations = core.analyze_relocations(image, header, base)
        ctx.check()
        inferred = None
        if relocations.present and not relocations.fatal:
            inferred = fixups.infer_load_base(image, header, preferred=base)
        tls = core.read_tls(image, header, base)
        config = core.read_load_config(image, header, base)
    if inferred is not None and inferred != base:
        ctx.warn(
            f"the relocated pointers say the image was loaded at {hex_address(inferred)}, not at the load base "
            f"{hex_address(base)}; pass image_base={hex_address(inferred)}"
        )
    if relocations.mismatched and inferred is None:
        ctx.warn("most relocated pointers do not point into the image: the relocation directory does not describe it")
    _flag_core_caps(ctx, relocations, tls)
    return {
        "layout": args["layout"],
        "load_base": hex_address(base),
        "relocations": {
            "present": relocations.present,
            "blocks": relocations.blocks,
            "entries": relocations.entries,
            "pointer_entries": relocations.pointer_entries,
            "pointers_in_image": relocations.in_image,
            "fatal": relocations.fatal,
            "mismatched": relocations.mismatched,
            "stub_only": relocations.stub_only,
            "sections": list(relocations.sections),
            "uncovered_code": list(relocations.uncovered_code),
            "problems": list(relocations.problems),
        },
        "inferred_load_base": hex_address(inferred) if inferred is not None else None,
        "load_base_matches": (inferred == base) if inferred is not None else None,
        "tls": {
            "present": tls.present,
            "array_rva": hex_address(tls.array_rva) if tls.array_rva else None,
            "callbacks": [
                {
                    "slot_rva": hex_address(callback.slot_rva),
                    "address": hex_address(callback.address),
                    "rva": hex_address(callback.rva) if callback.rva is not None else None,
                    "section": callback.section or None,
                }
                for callback in tls.callbacks
            ],
            "problems": list(tls.problems),
        },
        "load_config": {
            "present": config.present,
            "size": config.size,
            "cookie_rva": hex_address(config.cookie_rva) if config.cookie_rva else None,
            "cookie_value": hex_address(config.cookie_value) if config.cookie_value is not None else None,
            "cookie_default": hex_address(config.cookie_default) if config.present else None,
            "cookie_changed": config.cookie_changed,
            "guard_flags": hex_address(config.guard_flags) if config.guard_flags is not None else None,
            "cfg_instrumented": config.cfg_instrumented,
            "cfg_slots": [
                {"label": slot.label, "kind": slot.kind, "slot_rva": hex_address(slot.slot_rva),
                 "value": hex_address(slot.value), "in_image": slot.in_image}
                for slot in config.cfg_slots
            ],
            "runtime_cfg_slots": [slot.label for slot in config.runtime_cfg_slots],
            "problems": list(config.problems),
        },
    }


# ---------------------------------------------------------------------------
# pe-rebuilder.list_exports
# ---------------------------------------------------------------------------

EXPORTS_SCHEMA = {
    "type": "object",
    "required": ["module", "counts", "exports"],
    "properties": {
        "module": {
            "type": "object",
            "required": ["name", "dll_name", "base", "size"],
            "properties": {
                "name": {"type": ["string", "null"], "description": "Module name reported (the module_name argument, "
                         "else the export directory's name); null when unknown."},
                "dll_name": {"type": ["string", "null"], "description": "DLL name recorded in the export directory; "
                             "null when none."},
                "base": _described(HEX, "Load base the export addresses are computed for."),
                "size": _described(COUNT, "SizeOfImage of the module, in bytes."),
            },
        },
        "counts": {
            "type": "object",
            "required": ["functions", "named", "forwarders", "skipped"],
            "properties": {
                "functions": _described(COUNT, "Number of exported functions (not counting forwarders)."),
                "named": _described(COUNT, "Number of exports that carry a name hint."),
                "forwarders": _described(COUNT, "Number of forwarded exports."),
                "skipped": _described(COUNT, "Malformed export entries that were skipped."),
            },
        },
        "exports": _page(EXPORT_ITEM),
    },
}


def _list_exports(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    binary.require_format("pe")
    core = _core(ctx)
    models = _core(ctx, "models")
    header = _parse_header(ctx, core, binary.data, binary.name)
    base = _load_base(args, header)
    with _core_errors(ctx, core, f"the export directory of {binary.name} cannot be parsed"):
        module = core.parse_exports(
            binary.data, base=base, mapped=args["layout"] == LAYOUT_MEMORY,
            module_name=args.get("module_name", ""), header=header,
        )
    by_address: Dict[int, List[str]] = {}
    for label, address in module.symbols.items():
        by_address.setdefault(address, []).append(label)
    by_target: Dict[str, List[str]] = {}
    for label, target in module.forwarders.items():
        by_target.setdefault(target, []).append(label)

    crowded: List[str] = []

    def item(address: Optional[int], labels: Sequence[str], preferred: str, forwarder: Optional[str]) -> Dict[str, Any]:
        ordinals = [value for value in (_ordinal(models, label) for label in labels) if value is not None]
        others = sorted((label for label in labels if label != preferred and not label.startswith("#")), key=_rank)
        if len(others) > MAX_ALIASES:
            crowded.append(preferred)
        return {
            "address": hex_address(address) if address is not None else None,
            "name": preferred,
            "ordinal": min(ordinals) if ordinals else None,
            "other_names": others[:MAX_ALIASES],
            "hint": module.hints.get(preferred),
            "forwarder": forwarder,
        }

    items = [item(address, by_address.get(address, [name]), name, None) for address, name in sorted(module.exports.items())]
    forwarded = []
    for target, labels in by_target.items():
        forwarded.append(item(None, labels, min(labels, key=_rank), target))
    items += sorted(forwarded, key=lambda entry: _rank(entry["name"]))
    if crowded:
        ctx.mark_truncated(
            f"{len(crowded)} export(s) have more than {MAX_ALIASES} other names (first: {crowded[0][:80]}); only the "
            f"first {MAX_ALIASES} other names of each are listed"
        )
    if module.skipped:
        ctx.warn(f"{module.skipped} malformed export entries were skipped")
    if not items:
        ctx.warn(f"{binary.name} exports no functions")
    return {
        "module": {
            "name": module.name or None,
            "dll_name": module.dll_name or None,
            "base": hex_address(module.base),
            "size": module.size,
        },
        "counts": {
            "functions": len(module.exports),
            "named": len(module.hints),
            "forwarders": len(by_target),
            "skipped": module.skipped,
        },
        "exports": ctx.page(items, args["offset"], args["limit"]),
    }


# ---------------------------------------------------------------------------
# pe-rebuilder.resolve_imports
# ---------------------------------------------------------------------------

def _rows(item_schema: Dict[str, Any]) -> Dict[str, Any]:
    return {"type": "array", "maxItems": MAX_ROWS, "items": item_schema}


RESOLVE_SCHEMA = {
    "type": "object",
    "required": ["layout", "load_base", "exports", "summary", "imports", "modules", "sources", "runs", "rejected",
                 "unresolved", "disagreements", "import_directory", "delay", "iat_directory"],
    "properties": {
        "load_base": _described(HEX, "Address the image is treated as loaded at (the load base)."),
        "exports": {
            "type": "object",
            "required": ["modules", "functions"],
            "properties": {
                "modules": _described(COUNT, "Number of supplied modules whose exports were indexed."),
                "functions": _described(COUNT, "Total exported functions in the index."),
            },
        },
        "summary": {
            "type": "object",
            "required": ["imports", "modules", "runs", "traced", "rejected", "unresolved", "disagreements"],
            "properties": {
                "imports": _described(COUNT, "Number of IAT slots resolved to an import."),
                "modules": _described(COUNT, "Number of distinct imported modules."),
                "runs": _described(COUNT, "Number of contiguous IAT runs found by the scan."),
                "traced": _described(COUNT, "Imports found by tracing a redirection stub."),
                "rejected": _described(COUNT, "Candidate slots rejected (see 'rejected')."),
                "unresolved": _described(COUNT, "Non-zero IAT slots left unresolved (see 'unresolved')."),
                "disagreements": _described(COUNT, "Slots where the directory and the scan disagree (see 'disagreements')."),
            },
        },
        "imports": _page(IMPORT_RESOLVE_ITEM),
        "modules": {
            "type": "array",
            "maxItems": MAX_MODULE_ROWS,
            "items": {
                "type": "object",
                "required": ["module", "functions"],
                "properties": {
                    "module": {"type": "string", "description": "Imported DLL name."},
                    "functions": _described(COUNT, "Functions imported from this module."),
                },
            },
        },
        "sources": {
            "type": "array",
            "maxItems": 8,
            "items": {
                "type": "object",
                "required": ["source", "count"],
                "properties": {
                    "source": {"type": "string",
                               "description": "How the slots were identified, as a human-readable label: 'exact' (the "
                               "slot value is an export address), 'traced stub' (through a redirection stub to its "
                               "export), 'import directory', 'delay-load', or 'override' (supplied by the caller)."},
                    "count": _described(COUNT, "Number of imports found that way."),
                },
            },
        },
        "runs": _rows({
            "type": "object",
            "required": ["start_rva", "end_rva", "slots", "modules"],
            "properties": {
                "start_rva": _described(HEX, "RVA of the first slot of the run."),
                "end_rva": _described(HEX, "RVA just past the last slot of the run."),
                "slots": _described(COUNT, "Number of slots in the run."),
                "modules": _described(STRINGS, "Names of the modules providing the run's slots (at most the first 16)."),
            },
        }),
        "rejected": _rows({
            "type": "object",
            "required": ["slot_rva", "slot_value", "module", "name", "reason"],
            "properties": {
                "slot_rva": _described(HEX, "RVA of the rejected IAT slot."),
                "slot_value": _described(HEX, "Value the slot holds."),
                "module": {"type": ["string", "null"], "description": "Candidate module, when one was considered."},
                "name": {"type": ["string", "null"], "description": "Candidate function name, when one was considered."},
                "reason": {"type": "string", "description": "Why the slot was rejected (a short English explanation)."},
            },
        }),
        "unresolved": _rows({
            "type": "object",
            "required": ["slot_rva", "slot_value"],
            "properties": {
                "slot_rva": _described(HEX, "RVA of the unresolved IAT slot."),
                "slot_value": _described(HEX, "Non-zero value the slot holds, which matched no export."),
            },
        }),
        "disagreements": _rows({
            "type": "object",
            "required": ["slot_rva", "directory", "scan", "slot_value"],
            "properties": {
                "slot_rva": _described(HEX, "RVA of the slot the directory and the scan disagree on."),
                "directory": {"type": "string", "description": "Function the import directory names for the slot."},
                "scan": {"type": "string", "description": "Function the value scan resolves the slot to (a hook, "
                         "shim or API redirection)."},
                "slot_value": _described(HEX, "Value the slot holds."),
            },
        }),
        "import_directory": {
            "type": "object",
            "required": ["used", "ignored"],
            "properties": {
                "used": _described(STRINGS, "Modules whose import descriptor was used as evidence."),
                "ignored": _described(STRINGS, "Modules whose import descriptor was ignored (contradicted by the scan)."),
            },
        },
        "delay": _rows({
            "type": "object",
            "required": ["module", "iat_rva", "slots", "bound", "action", "detail"],
            "properties": {
                "module": {"type": "string", "description": "Delay-loaded DLL name."},
                "iat_rva": _described(HEX, "RVA of the descriptor's delay IAT."),
                "slots": _described(COUNT, "Number of slots in the descriptor."),
                "bound": _described(COUNT, "Number of slots already bound to an address."),
                "action": {"enum": ["delayed", "imported"], "description": "What was done: 'delayed' (left "
                           "delay-loaded) or 'imported' (turned into a normal import)."},
                "detail": {"type": "string", "description": "A short English explanation of the action."},
            },
        }),
        "iat_directory": {
            "type": ["object", "null"],
            "required": ["rva", "size"],
            "properties": {
                "rva": _described(HEX, "RVA of the IAT data directory."),
                "size": _described(COUNT, "Size of the IAT data directory in bytes."),
            },
        },
    },
}


def _resolve_imports(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core, header, image, base = _image(args, ctx)
    models = _core(ctx, "models")
    report = _core(ctx, "report")
    rebuild = _core(ctx, "rebuild")
    index, export_count = _export_index(args, ctx, core)
    with _core_errors(ctx, core, "the IAT of the image cannot be analysed"):
        header, notes = rebuild.repair_header(header, len(image))
        analysis = core.analyze_iat(
            image, header, index, base,
            options=core.AnalysisOptions(**_analysis_options(args)),
            is_cancelled=ctx.should_stop,
        )
    entries = list(analysis.entries)
    if not entries:
        ctx.warn(
            "no imports were found: no IAT slot holds an address of the supplied exports and the image has no usable "
            "import directory" if export_count else
            "no imports were found: no module exports were supplied and the image has no usable import directory; "
            "supply the exports of the process's modules"
        )
    items = []
    for entry in entries:
        row = _import_item(models, entry)
        row["slot_value"] = hex_address(entry.address) if entry.address else None
        items.append(row)
    iat = analysis.iat_directory
    crowded_runs = sum(1 for run in analysis.runs if len(run.modules) > MAX_RUN_MODULES)
    if crowded_runs:
        ctx.mark_truncated(
            f"{crowded_runs} IAT run(s) hold slots of more than {MAX_RUN_MODULES} modules; only the first "
            f"{MAX_RUN_MODULES} module names of each run are listed"
        )
    data = {
        "layout": args["layout"],
        "load_base": hex_address(base),
        "exports": {"modules": analysis.export_modules, "functions": analysis.export_count},
        "summary": {
            "imports": len(entries),
            "modules": len(report.module_counts(entries)),
            "runs": len(analysis.runs),
            "traced": len(analysis.traced),
            "rejected": len(analysis.rejected),
            "unresolved": len(analysis.unresolved),
            "disagreements": len(analysis.disagreements),
        },
        "imports": ctx.page(items, args["offset"], args["limit"]),
        "modules": _cap(ctx, [{"module": name, "functions": count} for name, count in report.module_counts(entries)],
                        MAX_MODULE_ROWS, "imported modules"),
        "sources": [{"source": label, "count": count} for label, count in report.source_counts(entries)],
        "runs": _cap(ctx, [
            {"start_rva": hex_address(run.start_rva), "end_rva": hex_address(run.end_rva), "slots": len(run.entries),
             "modules": list(run.modules[:MAX_RUN_MODULES])}
            for run in analysis.runs
        ], MAX_ROWS, "IAT runs"),
        "rejected": _cap(ctx, [
            {"slot_rva": hex_address(slot.rva), "slot_value": hex_address(slot.value), "module": slot.module or None,
             "name": slot.name or None, "reason": slot.reason}
            for slot in analysis.rejected
        ], MAX_ROWS, "rejected slots"),
        "unresolved": _cap(ctx, [
            {"slot_rva": hex_address(rva), "slot_value": hex_address(value)} for rva, value in analysis.unresolved
        ], MAX_ROWS, "unresolved slots"),
        "disagreements": _cap(ctx, [
            {"slot_rva": hex_address(item.rva), "directory": item.directory, "scan": item.scan,
             "slot_value": hex_address(item.value)}
            for item in analysis.disagreements
        ], MAX_ROWS, "disagreements"),
        "import_directory": {
            "used": _cap(ctx, list(analysis.directory_used), MAX_ROWS, "import descriptors used"),
            "ignored": _cap(ctx, list(analysis.directory_ignored), MAX_ROWS, "import descriptors ignored"),
        },
        "delay": _cap(ctx, [
            {"module": item.module, "iat_rva": hex_address(item.iat_rva), "slots": item.slots, "bound": item.bound,
             "action": item.action, "detail": item.detail}
            for item in analysis.delay
        ], MAX_ROWS, "delay-load descriptors"),
        "iat_directory": {"rva": hex_address(iat[0]), "size": iat[1] - iat[0]} if iat[1] > iat[0] else None,
    }
    return ToolResult(data, warnings=list(notes) + list(analysis.notes))


# ---------------------------------------------------------------------------
# pe-rebuilder.rebuild
# ---------------------------------------------------------------------------

REBUILD_SCHEMA = {
    "type": "object",
    "required": ["layout", "load_base", "output", "imports", "import_table", "import_problem", "rebuild_imports",
                 "relocations", "inferred_load_base", "tls", "load_config", "overlay_size", "directories_filled",
                 "lookup_values_restored"],
    "properties": {
        "load_base": _described(HEX, "Address the image is treated as loaded at (the load base)."),
        "output": {
            "type": "object",
            "required": ["size", "sha256", "format", "image_base", "entry_point_rva", "entry_point_source",
                         "size_of_image", "checksum", "sections"],
            "properties": {
                "size": _described(COUNT, "Size of the rebuilt file in bytes (the file itself is not returned)."),
                "sha256": _described(SHA256, "SHA-256 of the rebuilt file's bytes, lower-case hex."),
                "format": {"type": "string", "description": "Format the rebuilt bytes sniff as (normally 'pe')."},
                "image_base": _described(HEX, "ImageBase of the rebuilt file."),
                "entry_point_rva": _described(HEX, "AddressOfEntryPoint of the rebuilt file, as an RVA."),
                "entry_point_source": {"type": "string", "description": "Where the entry point came from, as an "
                                       "English phrase: 'given by the caller' or \"the header's AddressOfEntryPoint\"."},
                "size_of_image": _described(COUNT, "SizeOfImage of the rebuilt file, in bytes."),
                "checksum": _described(HEX, "CheckSum written into the rebuilt file."),
                "sections": {"type": "array", "maxItems": MAX_SECTIONS + 1, "items": SECTION_SCHEMA,
                             "description": "Sections of the rebuilt file."},
            },
        },
        "imports": _page(IMPORT_ITEM),
        "import_table": {
            "type": ["object", "null"],
            "required": ["section_rva", "size", "directory_rva", "directory_size", "iat_rva", "iat_size", "descriptors"],
            "properties": {
                "section_rva": _described(HEX, "RVA of the new import section."),
                "size": _described(COUNT, "Size of the new import section in bytes."),
                "directory_rva": _described(HEX, "RVA of the new import data directory."),
                "directory_size": _described(COUNT, "Size of the import data directory in bytes."),
                "iat_rva": _described(HEX, "RVA of the new IAT."),
                "iat_size": _described(COUNT, "Size of the new IAT in bytes."),
                "descriptors": _described(COUNT, "Number of import descriptors built."),
            },
        },
        "import_problem": {"type": ["string", "null"], "description": "Why a new import table could not be built; "
                           "null when it was built or not requested."},
        "rebuild_imports": {"type": "boolean", "description": "Whether a new import directory was built."},
        "relocations": {
            "type": "object",
            "required": ["present", "fatal", "mismatched", "stripped", "problems"],
            "properties": {
                "present": {"type": "boolean", "description": "Whether the rebuilt file keeps a relocation directory."},
                "fatal": {"type": "boolean", "description": "True when the relocations could not be walked."},
                "mismatched": {"type": "boolean", "description": "True when the relocations did not describe the image."},
                "stripped": {"type": "boolean", "description": "True when the relocations were removed from the rebuilt file."},
                "problems": {"type": "array", "maxItems": MAX_RELOCATION_PROBLEMS, "items": {"type": "string"},
                             "description": "Relocation problems met, each a short English note."},
            },
        },
        "inferred_load_base": _described(HEX_OR_NULL, "Load base inferred from the relocated pointers; null when "
                              "not inferred."),
        "tls": {
            "type": "object",
            "required": ["callbacks", "removed"],
            "properties": {
                "callbacks": _described(COUNT, "Number of TLS callbacks kept in the rebuilt file."),
                "removed": _described(COUNT, "Number of TLS callbacks removed."),
            },
        },
        "load_config": {
            "type": "object",
            "required": ["present", "cookie_reset", "cfg_restored"],
            "properties": {
                "present": {"type": "boolean", "description": "Whether the rebuilt file has a load config directory."},
                "cookie_reset": {"type": "boolean", "description": "True when the /GS security cookie was reset to "
                                 "its default."},
                "cfg_restored": _described(STRINGS, "Labels of CFG pointer fields pointed at equivalent stubs."),
            },
        },
        "overlay_size": _described(COUNT, "Bytes of overlay appended to the rebuilt file."),
        "directories_filled": {"type": "array", "maxItems": MAX_DIRECTORIES, "items": {"type": "string"},
                               "description": "Names of data directories filled from the original file on disk."},
        "lookup_values_restored": _described(COUNT, "IAT lookup values put back when the image's own import "
                                  "directory was kept."),
    },
}


def _rebuild(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core, header, image, base = _image(args, ctx)
    models = _core(ctx, "models")
    report = _core(ctx, "report")
    oep = None
    if args.get("entry_point") is not None:
        address = parse_address(args["entry_point"], "entry_point")
        if not base <= address < base + len(image):
            raise InputError(
                f"the entry point {hex_address(address)} is outside the image ({hex_address(base)} + {len(image):#x})"
            )
        oep = address - base
    disk_header = None
    overlay = None
    if args.get("original_path") is not None:
        original = ctx.load(args["original_path"])
        original.require_format("pe")
        disk_header = _parse_header(ctx, core, original.data, original.name)
        # As the plugin does before it takes an overlay from a file (bn_adapter._overlay_from_file): another
        # module's file would fill wiped data directories and append an overlay that do not belong to this image.
        if (disk_header.machine, disk_header.size_of_image) != (header.machine, header.size_of_image):
            raise InputError(
                f"original_path {original.name} is not the file of this module: its machine {disk_header.machine:#x} "
                f"and SizeOfImage {disk_header.size_of_image:#x} differ from the image's {header.machine:#x} and "
                f"{header.size_of_image:#x}"
            )
        if args["append_overlay"]:
            with _core_errors(ctx, core, f"the overlay of {original.name} cannot be read"):
                overlay = core.find_overlay(original.data, disk_header).data or None
    index, _count = _export_index(args, ctx, core) if args["rebuild_imports"] else (None, 0)
    options = core.RebuildOptions(
        rebuild_imports=args["rebuild_imports"],
        trim_trailing_zeros=args["trim_trailing_zeros"],
        clear_dynamic_base=args["clear_dynamic_base"],
        relocations=args["relocations"],
        tls_callbacks=args["tls_callbacks"],
        reset_security_cookie=args["reset_security_cookie"],
        restore_cfg_pointers=args["restore_cfg_pointers"],
        **_analysis_options(args),
    )
    with _core_errors(ctx, core, "the image cannot be rebuilt"):
        result = core.rebuild_pe(
            image, index, base, header=header, oep=oep, options=options, is_cancelled=ctx.should_stop,
            overlay=overlay, disk_header=disk_header,
            oep_source="given by the caller" if oep is not None else "",
        )
    ctx.check()
    _flag_core_caps(ctx, result.relocations)
    out = result.header
    table = result.import_table
    items = [_import_item(models, entry) for entry in result.imports]
    data = {
        "layout": args["layout"],
        "load_base": hex_address(base),
        "output": {
            "size": len(result.data),
            "sha256": hashlib.sha256(result.data).hexdigest(),
            "format": sniff_format(result.data).format,
            "image_base": hex_address(result.image_base),
            "entry_point_rva": hex_address(result.entry_point),
            "entry_point_source": result.entry_point_source,
            "size_of_image": out.size_of_image,
            "checksum": hex_address(out.checksum),
            "sections": _sections(report, out.sections),
        },
        "imports": ctx.page(items, args["offset"], args["limit"]),
        "import_table": None if table is None else {
            "section_rva": hex_address(table.section_rva),
            "size": len(table.data),
            "directory_rva": hex_address(table.directory_rva),
            "directory_size": table.directory_size,
            "iat_rva": hex_address(table.iat_rva),
            "iat_size": table.iat_size,
            "descriptors": len(table.descriptors),
        },
        "import_problem": result.import_problem or None,
        "rebuild_imports": result.rebuild_imports,
        "relocations": {
            "present": result.relocations.present,
            "fatal": result.relocations.fatal,
            "mismatched": result.relocations.mismatched,
            "stripped": result.relocations_stripped,
            "problems": list(result.relocations.problems),
        },
        "inferred_load_base": hex_address(result.inferred_base) if result.inferred_base is not None else None,
        "tls": {"callbacks": len(result.tls.callbacks), "removed": len(result.tls_removed)},
        "load_config": {
            "present": result.load_config.present,
            "cookie_reset": result.cookie_reset,
            "cfg_restored": list(result.cfg_restored),
        },
        "overlay_size": result.overlay_size,
        "directories_filled": list(result.directories_filled),
        "lookup_values_restored": result.lookup_values_restored,
    }
    return ToolResult(data, warnings=list(result.warnings))


# ---------------------------------------------------------------------------
# the tools
# ---------------------------------------------------------------------------

_PAGING = {
    "offset": dict(offset_schema("Index of the first item of the paged list to return."), maximum=MAX_OFFSET),
    "limit": limit_schema(100, 1000, "Most items of the paged list to return (default 100)."),
}

TOOLS = [
    define_tool(
        name="pe-rebuilder.parse_headers",
        title="Parse the headers of a PE file or module dump",
        description=(
            "Parse the DOS/NT headers and section table of a PE file or of a memory dump of a loaded module. "
            "Returns machine, image base, entry point and its section, alignments, sections with rwx flags, the "
            "present data directories, the stored and computed checksum and the overlay (file layout only), and the "
            "header repairs a rebuild would make (damaged alignments, overlapping or unsized sections)."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema({"path": dict(PATH_SCHEMA), "layout": LAYOUT_SCHEMA}, ["path"]),
        impl=_parse_headers,
        data_schema=HEADERS_SCHEMA,
    ),
    define_tool(
        name="pe-rebuilder.list_imports",
        title="List the import and delay-load directories",
        description=(
            "Read the import directory and the delay-load directory of a PE file or module dump the tolerant way the "
            "rebuilder does: damaged descriptors are skipped and reported. Returns one row per descriptor and a "
            "paged list of IAT slots with module, function (or ordinal), hint and the value the slot holds (a lookup "
            "value in a file, a resolved address in a dump)."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {"path": dict(PATH_SCHEMA), "layout": LAYOUT_SCHEMA, "image_base": IMAGE_BASE_SCHEMA, **_PAGING}, ["path"]
        ),
        impl=_list_imports,
        data_schema=IMPORTS_SCHEMA,
    ),
    define_tool(
        name="pe-rebuilder.parse_fixups",
        title="Check relocations, TLS callbacks and load config",
        description=(
            "Check the run-time state a PE image carries in its data directories: validate the base relocation "
            "directory as the loader walks it (fatal problems, relocated pointers that do not point into the image, "
            "code it does not cover) and infer the real load base from the relocated pointers; list the TLS "
            "callbacks; read the security cookie (changed from its default in a dump) and the Control Flow Guard "
            "pointers (run-time addresses in a dump)."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {"path": dict(PATH_SCHEMA), "layout": LAYOUT_SCHEMA, "image_base": IMAGE_BASE_SCHEMA}, ["path"]
        ),
        impl=_parse_fixups,
        data_schema=FIXUPS_SCHEMA,
    ),
    define_tool(
        name="pe-rebuilder.list_exports",
        title="List the exports of a DLL at a load address",
        description=(
            "List the exported functions of a DLL with their absolute addresses for a given load base, their "
            "ordinals, other names and hints; forwarded exports are listed with their forwarder string and no "
            "address. The items can be passed (address, name) as the exports of a module to "
            "pe-rebuilder.resolve_imports and pe-rebuilder.rebuild."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "layout": LAYOUT_SCHEMA,
                "image_base": address_schema(
                    "Address the DLL is loaded at in the process of interest; default: its ImageBase."
                ),
                "module_name": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_DLL_NAME,
                    "description": "Module name to report; default: the name in its export directory.",
                },
                **_PAGING,
            },
            ["path"],
        ),
        impl=_list_exports,
        data_schema=EXPORTS_SCHEMA,
    ),
    define_tool(
        name="pe-rebuilder.resolve_imports",
        title="Resolve the IAT slots of a module dump to imports",
        description=(
            "Decide which IAT slots of a module dump are imports, as the plugin's Scan IAT does: slots whose value is "
            "the address of an export of another module (from the supplied exports), redirection stubs traced to "
            "their export, the import and delay-load directories left in the image, and code references for "
            "isolated slots. Returns the paged imports with how each was found, and the rejected, unresolved and "
            "contradicted slots with reasons. Results are relative to the supplied exports."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=BN_SOURCES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA, description="Absolute path of the module dump (or PE file) to analyse; it "
                             "must lie inside BN_ORCH_ALLOWED_ROOTS."),
                "layout": LAYOUT_SCHEMA,
                "image_base": IMAGE_BASE_SCHEMA,
                "analysis": ANALYSIS_SCHEMA,
                **ANALYSIS_OPTIONS,
                **_PAGING,
            },
            ["path", "analysis"],
        ),
        impl=_resolve_imports,
        data_schema=RESOLVE_SCHEMA,
    ),
    define_tool(
        name="pe-rebuilder.rebuild",
        title="Rebuild a PE file from a module dump (dry run)",
        description=(
            "Rebuild a loadable PE file from a module dump in memory, as the plugin's Rebuild PE does: decide the "
            "imports, build a new import section, convert the memory layout to a file layout, repair relocations, "
            "TLS callbacks, the security cookie and CFG pointers, and verify the result parses back. Nothing is "
            "written: the rebuilt file is reported by size, SHA-256 and format with its headers, imports and every "
            "change made."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=BN_SOURCES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA, description="Absolute path of the module dump (or PE file) to rebuild; it "
                             "must lie inside BN_ORCH_ALLOWED_ROOTS."),
                "layout": LAYOUT_SCHEMA,
                "image_base": IMAGE_BASE_SCHEMA,
                "analysis": ANALYSIS_SCHEMA,
                "entry_point": address_schema(
                    "Virtual address of the original entry point (for example where the unpacked program starts); "
                    "default: the header's AddressOfEntryPoint."
                ),
                "original_path": dict(PATH_SCHEMA, description=(
                    "Optional absolute path of the module's original file on disk: data directories wiped in memory "
                    "are filled from its headers, and its overlay is appended (see append_overlay). It must be the "
                    "module's own file: a file whose machine or SizeOfImage differs from the image's is refused."
                )),
                "append_overlay": {
                    "type": "boolean",
                    "default": True,
                    "description": "Append the overlay of original_path to the rebuilt file (default true).",
                },
                "rebuild_imports": {
                    "type": "boolean",
                    "default": True,
                    "description": "Build a new import directory (default true); false keeps the image's own and puts "
                    "its lookup values back into the IAT.",
                },
                "relocations": {
                    "type": "string",
                    "enum": ["auto", "keep", "strip"],
                    "default": "auto",
                    "description": "Base relocations: 'auto' (default) strips them only when unusable.",
                },
                "tls_callbacks": {
                    "type": "string",
                    "enum": ["keep", "outside-entry-section", "clear"],
                    "default": "keep",
                    "description": "TLS callbacks to remove: none (default), those outside the entry point's "
                    "section, or all.",
                },
                "reset_security_cookie": {
                    "type": "boolean",
                    "default": True,
                    "description": "Reset the /GS security cookie to its default (default true).",
                },
                "restore_cfg_pointers": {
                    "type": "boolean",
                    "default": True,
                    "description": "Point CFG pointers holding run-time addresses at equivalent stubs (default true).",
                },
                "clear_dynamic_base": {
                    "type": "boolean",
                    "default": False,
                    "description": "Clear DYNAMIC_BASE so Windows loads the file at its ImageBase (default false).",
                },
                "trim_trailing_zeros": {
                    "type": "boolean",
                    "default": False,
                    "description": "Drop trailing zero bytes of each section's file data (default false).",
                },
                **ANALYSIS_OPTIONS,
                **_PAGING,
            },
            ["path", "analysis"],
        ),
        impl=_rebuild,
        data_schema=REBUILD_SCHEMA,
    ),
]
