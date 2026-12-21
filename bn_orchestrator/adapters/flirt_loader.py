"""Adapter for the flirt-loader plugin (FLIRT Loader): a raw_bytes tool and a bn_analysis tool.

* ``flirt-loader.parse_signatures`` (raw_bytes) reads an IDA FLIRT ``.sig`` or ``.pat`` file through the
  secure loader and describes it with ``core.loader.load_signatures``: header facts and the names it defines.
* ``flirt-loader.identify_functions`` (bn_analysis) matches the functions Binary Ninja found -- start
  addresses, current names, sizes and the bytes at each start, all supplied by the caller -- against a
  signature file, exactly as the plugin's ``bn_adapter.scan_functions`` and ``runner`` do inside Binary
  Ninja: ``SignatureSet.matcher.match_detailed`` per function (with a ``FunctionExtent`` and a reference
  resolver over the supplied cross-references and symbols), ``compat.check_compatibility`` against the
  supplied view facts, then ``planner.plan_renames``.  Function boundaries are Binary Ninja's analysis: the
  tool never guesses them from a file.
"""

from __future__ import annotations

import bisect
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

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

PLUGIN_ID = "flirt-loader"
PACKAGE = "flirt_loader"

#: flirt_loader.bn_adapter.MAX_FUNCTION_READ: the most bytes the plugin ever reads from one function start.
MAX_FUNCTION_READ = 64 * 1024
#: flirt_loader.bn_adapter.MAX_OTHER_STARTS: starts of following functions passed to the matcher per function.
MAX_OTHER_STARTS = 64
#: flirt_loader.bn_adapter.MAX_REFERENCE_TARGETS: targets followed per referencing instruction.
MAX_REFERENCE_TARGETS = 16
#: flirt_loader.runner.MAX_REFERENCE_PASSES: matching passes that re-check references against planned names.
MAX_REFERENCE_PASSES = 4
#: flirt_loader.core.names.MAX_NAME_LENGTH: longest symbol name the core accepts.
MAX_NAME_LENGTH = 16384
#: Longest instruction (x86: 15 bytes) a reference site without a declared length may cover.
MAX_INSTRUCTION_BYTES = 16
#: Most functions, references and symbols per call: what a model can relay, far below the core's own limits.
MAX_FUNCTIONS = 20_000
MAX_REFERENCES = 100_000
MAX_SYMBOLS = 100_000
MAX_ENTRY_POINTS = 1024
#: Most distinct non-default names kept per symbol address (the plugin's _names_at yields at most 3).
MAX_NAMES_PER_ADDRESS = 16
#: Most items returned in each secondary list of identify_functions (the renames are paginated instead).
MAX_LISTED = 500
#: Most candidate names listed per collision or near miss.
MAX_CANDIDATES = 64
#: Flag bits a FLIRT header field can name (u32 at most).
MAX_FLAGS = 32
#: Names listed between two cancellation checks while parse_signatures walks a file.
_CHECK_EVERY = 65536
#: File formats that are executables, never signature files.
EXECUTABLE_FORMATS = ("pe", "mz", "elf", "macho", "macho_fat")
#: Highest paging offset accepted: the offset is echoed in the page, and results carry no integer above 2**53-1.
MAX_OFFSET = (1 << 53) - 1
#: Highest address a planned name can have (Binary Ninja addresses are 64-bit).
MAX_ADDRESS = (1 << 64) - 1

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
STRINGS = {"type": "array", "items": {"type": "string"}}
FLAGS = {"type": "array", "maxItems": MAX_FLAGS, "items": {"type": "string"}}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {"items": {"type": "array"}, "total": {"type": "integer", "minimum": 0}},
}
NULLABLE_INT = {"type": ["integer", "null"], "minimum": 0}
NULLABLE_STR = {"type": ["string", "null"]}
INT = {"type": "integer", "minimum": 0}
NUMBER = {"type": "number"}
#: Candidate names listed per collision or near miss (the planner caps them at MAX_CANDIDATES).
CANDIDATE_NAMES = {"type": "array", "maxItems": MAX_CANDIDATES, "items": {"type": "string"}}

SIGNATURES_SCHEMA = {
    "type": "object",
    "required": [
        "name", "format", "version", "library", "processor", "processor_id", "file_types", "os_types",
        "app_types", "features", "startup", "compressed", "modules", "modules_announced", "needed_length",
        "trailing_bytes",
    ],
    "properties": {
        "name": {"type": "string"},
        "format": {"enum": ["sig", "pat"]},
        "version": NULLABLE_INT,
        "library": NULLABLE_STR,
        "processor": NULLABLE_STR,
        "processor_id": NULLABLE_INT,
        "file_types": FLAGS,
        "os_types": FLAGS,
        "app_types": FLAGS,
        "features": FLAGS,
        "startup": {"type": "boolean"},
        "compressed": {"type": ["boolean", "null"]},
        "modules": {"type": "integer", "minimum": 0},
        "modules_announced": NULLABLE_INT,
        "needed_length": {"type": "integer", "minimum": 0},
        "trailing_bytes": NULLABLE_INT,
    },
}

PARSE_DATA_SCHEMA = {
    "type": "object",
    "required": ["signatures", "names"],
    "properties": {
        "signatures": SIGNATURES_SCHEMA,
        "names": {
            **PAGE,
            "properties": {
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["name", "offset", "module_length", "crc_length", "local", "collision",
                                     "reference_count"],
                        "properties": {
                            "name": {"type": "string", "description": "A name the module (or pattern) defines."},
                            "offset": {"type": "integer",
                                       "description": "Byte offset of the name from the module start."},
                            "module_length": dict(INT, description="Length in bytes of the module pattern (.sig) or "
                                                  "pattern line (.pat)."),
                            "crc_length": dict(INT, description="Bytes after the first 32 covered by the module's "
                                               "CRC16."),
                            "local": {"type": "boolean", "description": "True for a local (non-public) name."},
                            "collision": {"type": "boolean",
                                          "description": "True when this name collides with another module's (.sig "
                                          "only; always false for .pat)."},
                            "reference_count": dict(INT, description="Names this module (or pattern) refers to."),
                        },
                    },
                },
            },
        },
    },
}


def _capped(item_schema: Mapping[str, Any]) -> Dict[str, Any]:
    return {"type": "array", "maxItems": MAX_LISTED, "items": dict(item_schema)}


IDENTIFY_DATA_SCHEMA = {
    "type": "object",
    "required": ["signatures", "compatibility", "settings", "summary", "renames", "collisions", "near_misses",
                 "kept", "dropped", "needs_more_bytes"],
    "properties": {
        "signatures": SIGNATURES_SCHEMA,
        "compatibility": {
            "type": "object",
            "required": ["checked", "mismatches", "warnings"],
            "properties": {"checked": {"type": "boolean"}, "mismatches": STRINGS, "warnings": STRINGS},
        },
        "settings": {
            "type": "object",
            "required": ["min_confidence", "rename_named", "apply_module_names", "verify_references"],
            "properties": {
                "min_confidence": {"type": "number", "minimum": 0, "maximum": 1,
                                   "description": "Least confidence a name needed to be planned."},
                "rename_named": {"type": "boolean",
                                 "description": "Whether functions with a non-default name were also renamed."},
                "apply_module_names": {"type": "boolean",
                                       "description": "Whether the other public names of a matched module were "
                                       "applied."},
                "verify_references": {"type": "boolean",
                                      "description": "Whether referenced names were checked against the supplied "
                                      "references and symbols."},
            },
        },
        "summary": {
            "type": "object",
            "required": ["functions", "scanned", "without_bytes", "matched", "renames", "collisions", "unchanged",
                         "kept", "below_threshold", "dropped", "needs_more_bytes", "reference_passes"],
            "properties": {
                "functions": dict(INT, description="Functions supplied in analysis.functions."),
                "scanned": dict(INT, description="Functions with bytes that were matched against the signatures."),
                "without_bytes": dict(INT, description="Functions without bytes_hex, which were not matched."),
                "matched": dict(INT, description="Functions with at least one signature match."),
                "renames": dict(INT, description="Names planned (the renames page total)."),
                "collisions": dict(INT, description="Addresses where several modules match (collisions)."),
                "unchanged": dict(INT, description="Functions already carrying the proposed name."),
                "kept": dict(INT, description="Functions whose existing non-default name was kept."),
                "below_threshold": dict(INT, description="Matches below min_confidence (near misses)."),
                "dropped": dict(INT, description="Module names pointing where no supplied function starts."),
                "needs_more_bytes": dict(INT, description="Functions supplied with fewer bytes than a module "
                                         "needs."),
                "reference_passes": dict(INT, description="Matching passes run (more than 1 when references were "
                                         "re-checked against planned names)."),
            },
        },
        "renames": {
            **PAGE,
            "properties": {
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["address", "old_name", "new_name", "confidence", "kind", "matched_at"],
                        "properties": {
                            "address": dict(HEX, description="Function start the name applies to."),
                            "old_name": {"type": "string", "description": "Current name (often a sub_... default)."},
                            "new_name": {"type": "string", "description": "Name planned for the function."},
                            "confidence": dict(NUMBER, description="Match confidence, 0 to 1."),
                            "kind": {"enum": ["signature_match", "module_name"],
                                     "description": "signature_match: this function matched a signature; "
                                     "module_name: named from another public of a matched module."},
                            "matched_at": dict(HEX, description="Function whose match produced the name."),
                        },
                    },
                },
            },
        },
        "collisions": _capped({"type": "object",
                               "required": ["address", "current_name", "candidates", "candidate_count",
                                            "confidence", "reason"],
                               "properties": {
                                   "address": dict(HEX, description="Function start with colliding matches."),
                                   "current_name": dict(NULLABLE_STR, description="Current name; null when the "
                                                        "function has only a default name."),
                                   "candidates": dict(CANDIDATE_NAMES, description="Names that match here."),
                                   "candidate_count": dict(INT, description="Total matching names (candidates may "
                                                           "be capped)."),
                                   "confidence": dict(NUMBER, description="Best confidence before the collision "
                                                      "penalty, 0 to 1."),
                                   "reason": {"enum": ["collision", "conflict"],
                                              "description": "collision: several modules match the bytes; "
                                              "conflict: matched modules name the function differently."},
                               }}),
        "near_misses": _capped({"type": "object",
                                "required": ["address", "current_name", "candidates", "candidate_count",
                                             "confidence"],
                                "properties": {
                                    "address": dict(HEX, description="Function start of the below-threshold match."),
                                    "current_name": dict(NULLABLE_STR, description="Current name; null when the "
                                                         "function has only a default name."),
                                    "candidates": dict(CANDIDATE_NAMES, description="The matched name(s)."),
                                    "candidate_count": dict(INT, description="Total matched names."),
                                    "confidence": dict(NUMBER, description="Confidence, below min_confidence, 0 to "
                                                       "1."),
                                }}),
        "kept": _capped({"type": "object",
                         "required": ["address", "current_name", "proposed_name", "confidence"],
                         "properties": {
                             "address": dict(HEX, description="Function start that kept its name."),
                             "current_name": {"type": "string", "description": "Existing non-default name kept."},
                             "proposed_name": {"type": "string", "description": "Name the signature proposed."},
                             "confidence": dict(NUMBER, description="Confidence of the proposed name, 0 to 1."),
                         }}),
        "dropped": _capped({"type": "object",
                            "required": ["address", "name", "matched_at"],
                            "properties": {
                                "address": dict(HEX, description="Address a module name pointed at where no "
                                                "supplied function starts."),
                                "name": {"type": "string", "description": "Module name that was not applied."},
                                "matched_at": dict(HEX, description="Function whose match produced the name."),
                            }}),
        "needs_more_bytes": _capped({"type": "object",
                                     "required": ["address", "supplied", "needed"],
                                     "properties": {
                                         "address": dict(HEX, description="Function start that needs more bytes."),
                                         "supplied": dict(INT, description="Bytes supplied in bytes_hex."),
                                         "needed": dict(INT, description="Bytes a module needs to be verified."),
                                     }}),
    },
}


# ---------------------------------------------------------------------------
# shared: loading a signature file
# ---------------------------------------------------------------------------

def _load_signature_set(ctx: CallContext, binary: Any) -> Any:
    """``core.loader.load_signatures`` on a loaded file, with the failure codes of the contract."""
    loader = ctx.import_core(PLUGIN_ID, PACKAGE, "loader")
    sig_parser = ctx.import_core(PLUGIN_ID, PACKAGE, "sig_parser")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    fileio = ctx.import_core(PLUGIN_ID, PACKAGE, "fileio")
    data = binary.data
    expected = "an IDA FLIRT signature file (.sig) or pattern file (.pat) is expected"
    if binary.format == "empty":
        raise UnsupportedBinaryError(f"{binary.name} is empty; {expected}")
    # runner.load_signature_file reads every signature file (.sig and .pat) through fileio.read_file_capped
    file_limit = fileio.MAX_SIGNATURE_FILE_BYTES
    if len(data) > file_limit:
        raise LimitExceededError(
            f"{binary.name} is {len(data)} bytes; the plugin reads signature files of at most {file_limit} bytes",
            details={"max_bytes": file_limit},
        )
    is_sig = sig_parser.is_sig(data)
    if not is_sig:
        if binary.format in EXECUTABLE_FORMATS:
            raise UnsupportedBinaryError(
                f"{binary.name} is an executable ({binary.format}), not a FLIRT signature file; {expected}. "
                "To name the functions of a binary, call flirt-loader.identify_functions with the signature file "
                "and the binary's functions from Binary Ninja"
            )
        if b"\x00" in data:
            raise UnsupportedBinaryError(
                f"{binary.name} is binary data without the IDASGN magic of a .sig file, and not a text .pat file; "
                f"{expected}"
            )
    else:
        limit = sig_parser.SigLimits().max_input
        if len(data) > limit:
            raise LimitExceededError(
                f"{binary.name} is {len(data)} bytes; the plugin parses signature files of at most {limit} bytes",
                details={"max_bytes": limit},
            )
    # every pattern line or tree node becomes Python objects: about 30 times the size of a .pat file once parsed
    ctx.require_document(binary, "signature files")
    try:
        return loader.load_signatures(data, source=binary.name)
    except errors.ParseError as exc:
        if is_sig:
            raise AnalysisError(f"{binary.name} has the IDASGN magic of a FLIRT .sig file but cannot be parsed: {exc}") from None
        raise UnsupportedBinaryError(f"{binary.name} is neither a FLIRT .sig file nor a .pat pattern file: {exc}") from None


def _describe(ctx: CallContext, signatures: Any) -> Dict[str, Any]:
    constants = ctx.import_core(PLUGIN_ID, PACKAGE, "constants")
    sig = signatures.sig
    header = sig.header if sig is not None else None

    def flags(value: int, table: Mapping[int, str]) -> List[str]:
        return constants.describe_flags(value, table)[:MAX_FLAGS]

    return {
        "name": signatures.source,
        "format": signatures.kind,
        "version": sig.version if sig is not None else None,
        "library": signatures.library_name or None,
        "processor": signatures.arch if header is not None else None,
        "processor_id": header.arch_id if header is not None else None,
        "file_types": flags(header.file_types, constants.FILE_TYPES) if header is not None else [],
        "os_types": flags(header.os_types, constants.OS_TYPES) if header is not None else [],
        "app_types": flags(header.app_types, constants.APP_TYPES) if header is not None else [],
        "features": flags(header.features, constants.FEATURES) if header is not None else [],
        "startup": signatures.startup,
        "compressed": header.compressed if header is not None else None,
        "modules": signatures.module_count,
        "modules_announced": signatures.header_module_count,
        "needed_length": signatures.needed_length,
        "trailing_bytes": sig.trailing_bytes if sig is not None else None,
    }


# ---------------------------------------------------------------------------
# flirt-loader.parse_signatures (raw_bytes)
# ---------------------------------------------------------------------------

def _names(ctx: CallContext, signatures: Any) -> Iterable[Dict[str, Any]]:
    """Every name the file defines, in file order (as the plugin's info report lists them)."""
    sig_model = ctx.import_core(PLUGIN_ID, PACKAGE, "sig_model")
    if signatures.sig is not None:
        for module, _depth in sig_model.iter_modules(signatures.sig.tree):
            for public in module.publics:
                if public.name:
                    yield {"name": public.name, "offset": public.offset, "module_length": module.length,
                           "crc_length": module.crc_len, "local": public.local, "collision": public.collision,
                           "reference_count": len(module.references)}
    else:
        for entry in signatures.patterns or ():
            for public in entry.publics:
                yield {"name": public.name, "offset": public.offset, "module_length": entry.total_len,
                       "crc_length": entry.crc_len, "local": public.local, "collision": False,
                       "reference_count": len(entry.ref_names)}


def _parse_signatures(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    signatures = _load_signature_set(ctx, ctx.binary)
    offset, limit = args["offset"], args["limit"]
    items: List[Dict[str, Any]] = []
    total = 0
    for item in _names(ctx, signatures):  # streamed: a large file may define millions of names
        if offset <= total < offset + limit:
            items.append(item)
        total += 1
        if total % _CHECK_EVERY == 0:
            ctx.check()
    end = offset + len(items)
    truncated = offset > 0 or end < total
    if truncated:
        ctx.mark_truncated()
    names = {"items": items, "total": total, "offset": offset, "limit": limit, "returned": len(items),
             "truncated": truncated, "next_offset": end if end < total else None}
    warnings = list(signatures.warnings)
    if signatures.startup:
        warnings.append("this is a startup signature file: the plugin matches it only against the program's entry "
                        "functions")
    return ToolResult({"signatures": _describe(ctx, signatures), "names": names}, warnings=warnings)


# ---------------------------------------------------------------------------
# flirt-loader.identify_functions (bn_analysis)
# ---------------------------------------------------------------------------

class _Function:
    __slots__ = ("address", "name", "size", "data")

    def __init__(self, address: int, name: str, size: Optional[int], data: Optional[bytes]) -> None:
        self.address = address
        self.name = name
        self.size = size
        self.data = data


class _Site:
    __slots__ = ("start", "end", "targets")

    def __init__(self, start: int, end: Optional[int]) -> None:
        self.start = start
        self.end = end  # None: the instruction length is unknown
        self.targets: List[int] = []


def _read_functions(analysis: Mapping[str, Any]) -> List[_Function]:
    functions: List[_Function] = []
    seen: Dict[int, int] = {}
    for index, item in enumerate(analysis["functions"]):
        where = f"analysis.functions[{index}]"
        address = parse_address(item["address"], f"{where}.address")
        if address in seen:
            raise InputError(f"{where} repeats the function at {hex_address(address)} "
                             f"(already analysis.functions[{seen[address]}])")
        seen[address] = index
        data = parse_hex_bytes(item["bytes_hex"], f"{where}.bytes_hex") if "bytes_hex" in item else None
        functions.append(_Function(address, item["name"], item.get("size"), data))
    if not any(function.data for function in functions):
        raise InputError("no function in analysis.functions carries bytes_hex: supply the bytes at each function start "
                         "(bn_bytes_at) for the functions to match")
    return functions


def _read_sites(analysis: Mapping[str, Any]) -> Tuple[List[int], List[_Site]]:
    """Reference sites sorted by address (one per (from, length)), with their targets."""
    sites: Dict[Tuple[int, Optional[int]], _Site] = {}
    for index, item in enumerate(analysis.get("references", ())):
        where = f"analysis.references[{index}]"
        start = parse_address(item["from"], f"{where}.from")
        target = parse_address(item["to"], f"{where}.to")
        length = item.get("length")
        key = (start, length)
        site = sites.get(key)
        if site is None:
            site = sites[key] = _Site(start, start + length if length else None)
        # the resolver follows at most MAX_REFERENCE_TARGETS distinct targets per site (the plugin's budget per
        # instruction), so later ones can never be read: dropping them keeps the result and bounds the work
        if len(site.targets) < MAX_REFERENCE_TARGETS and target not in site.targets:
            site.targets.append(target)
    ordered = sorted(sites.values(), key=lambda site: (site.start, site.end is None, site.end or 0))
    return [site.start for site in ordered], ordered


def _read_symbols(analysis: Mapping[str, Any], functions: Sequence[_Function],
                  is_default_name: Callable[[str], bool],
                  capped: Optional[Set[int]] = None) -> Dict[int, Tuple[List[str], bool]]:
    """Non-default names per address and whether they are authoritative (like bn_adapter._names_at).

    At most MAX_NAMES_PER_ADDRESS distinct names are kept per address; the addresses that had more are added
    to ``capped``.
    """
    table: Dict[int, Tuple[List[str], bool]] = {}
    for index, item in enumerate(analysis.get("symbols", ())):
        address = parse_address(item["address"], f"analysis.symbols[{index}].address")
        name = item["name"]
        names, authoritative = table.get(address, ([], True))
        authoritative = authoritative and bool(item.get("authoritative", True))
        if not is_default_name(name) and name not in names:
            if len(names) < MAX_NAMES_PER_ADDRESS:
                names.append(name)
            elif capped is not None:
                capped.add(address)
        table[address] = (names, authoritative)
    for function in functions:  # a function name counts where no symbol was supplied (code is authoritative)
        if function.address not in table and not is_default_name(function.name):
            table[function.address] = ([function.name], True)
    return table


class _Resolver:
    """``resolver(offset)`` for one function: names of what the code at ``start + offset`` refers to.

    Mirrors ``bn_adapter.make_ref_resolver`` over caller-supplied data: the reference sites covering the
    address (a site with a declared ``length`` covers exactly its bytes and its names may reject a module; a
    site without one covers at most MAX_INSTRUCTION_BYTES and its names can only confirm), then -- when they
    give no name -- the field itself decoded from the supplied function bytes (an absolute pointer and, on
    x86, a rel32 displacement), which can only confirm.
    """

    def __init__(self, job: "_Job", function: _Function, overlay: Mapping[int, str]) -> None:
        self.job = job
        self.function = function
        self.overlay = overlay
        self.used = False
        self.cache: Dict[int, Any] = {}  # per address, like bn_adapter.make_ref_resolver

    def names_at(self, address: int) -> Tuple[List[str], bool]:
        found, authoritative = self.job.symbols.get(address, ([], True))
        names = list(found)
        planned = self.overlay.get(address)
        if planned and planned not in names:
            if not names:
                authoritative = False
            names.append(planned)
        return names, authoritative

    def collect(self, targets: Iterable[Tuple[int, bool]]) -> Tuple[List[str], bool]:
        names: List[str] = []
        listed: Set[str] = set()
        authoritative = False
        seen: Set[int] = set()
        for target, trusted_site in targets:
            if target in seen:
                continue
            seen.add(target)
            if len(seen) > MAX_REFERENCE_TARGETS:
                break
            self.job.consulted.add(target)
            found, trusted = self.names_at(target)
            if found and trusted and trusted_site:
                authoritative = True
            for name in found:
                if name not in listed:
                    listed.add(name)
                    names.append(name)
        return names, authoritative

    def site_targets(self, address: int) -> List[Tuple[int, bool]]:
        job = self.job
        targets: List[Tuple[int, bool]] = []
        index = bisect.bisect_right(job.site_starts, address)
        nearest: Optional[_Site] = None
        while index > 0:
            index -= 1
            site = job.sites[index]
            if address - site.start >= MAX_INSTRUCTION_BYTES:  # no site covers more bytes than an instruction
                break
            if site.end is not None:
                if address < site.end:
                    targets += [(target, True) for target in site.targets]
            elif nearest is None and address - site.start < MAX_INSTRUCTION_BYTES:
                nearest = site
        if not targets and nearest is not None:
            targets = [(target, False) for target in nearest.targets]
        return targets

    def decoded_targets(self, address: int) -> List[Tuple[int, bool]]:
        job = self.job
        data = self.function.data or b""
        start = address - self.function.address
        targets: List[Tuple[int, bool]] = []
        size = job.address_size or 4
        field = data[start:start + size]
        if len(field) == size:
            targets.append((int.from_bytes(field, "big" if job.big_endian else "little"), False))
        if job.rel32:
            field = data[start:start + 4]
            if len(field) == 4:
                targets.append((address + 4 + int.from_bytes(field, "little", signed=True), False))
        return [(target, trusted) for target, trusted in targets if 0 <= target < 1 << 64 and target != address]

    def __call__(self, offset: int) -> Any:
        self.used = True
        address = self.function.address + offset
        cached = self.cache.get(address)
        if cached is not None:
            return cached
        names, authoritative = self.collect(self.site_targets(address))
        if not names:
            names, authoritative = self.collect(self.decoded_targets(address))
        result = self.cache[address] = self.job.matcher_module.RefTarget(tuple(names), authoritative)
        return result


class _Job:
    """Everything one identify_functions call matches with."""

    def __init__(self, ctx: CallContext, args: Mapping[str, Any], signatures: Any) -> None:
        self.ctx = ctx
        self.matcher_module = ctx.import_core(PLUGIN_ID, PACKAGE, "matcher")
        names = ctx.import_core(PLUGIN_ID, PACKAGE, "names")
        analysis = args["analysis"]
        self.signatures = signatures
        self.functions = _read_functions(analysis)
        self.site_starts, self.sites = _read_sites(analysis)
        self.capped_symbols: Set[int] = set()
        self.symbols = _read_symbols(analysis, self.functions, names.is_default_name, self.capped_symbols)
        view = analysis.get("view", {})
        self.address_size: Optional[int] = view.get("address_size")
        self.big_endian = view.get("endianness") == "big"
        self.rel32 = view.get("arch") in ("x86", "x86_64")  # bn_adapter._REL32_ARCHITECTURES
        self.verify = args["verify_references"]
        self.starts = sorted(function.address for function in self.functions)
        self.full = min(max(1, signatures.needed_length), MAX_FUNCTION_READ)
        self.consulted: Set[int] = set()

    def extent(self, function: _Function) -> Any:
        """bn_adapter.function_extent over the supplied function list."""
        start = function.address
        index = bisect.bisect_right(self.starts, start)
        others = tuple(
            address - start for address in self.starts[index:index + MAX_OTHER_STARTS]
            if address - start < MAX_FUNCTION_READ
        )
        if not function.size and not others:
            return None
        return self.matcher_module.FunctionExtent(function.size or None, others)

    def match(self, function: _Function, overlay: Mapping[int, str]) -> Tuple[List[Any], bool, bool]:
        """``(results, needs more bytes, the result depended on references)``."""
        resolver = _Resolver(self, function, overlay) if self.verify else None
        data = function.data or b""
        outcome = self.signatures.matcher.match_detailed(data, ref_resolver=resolver, extent=self.extent(function))
        return list(outcome.results), outcome.truncated and len(data) < self.full, bool(resolver and resolver.used)


def _cap(ctx: CallContext, items: List[Dict[str, Any]], what: str) -> List[Dict[str, Any]]:
    if len(items) > MAX_LISTED:
        ctx.mark_truncated(f"only the first {MAX_LISTED} of {len(items)} {what} are listed")
        return items[:MAX_LISTED]
    return items


def _candidates(names: Sequence[str]) -> List[str]:
    return list(names[:MAX_CANDIDATES])


def _identify_functions(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    compat = ctx.import_core(PLUGIN_ID, PACKAGE, "compat")
    planner = ctx.import_core(PLUGIN_ID, PACKAGE, "planner")
    names = ctx.import_core(PLUGIN_ID, PACKAGE, "names")
    analysis = args["analysis"]
    signatures = _load_signature_set(ctx, ctx.load(args["signature_path"]))
    job = _Job(ctx, args, signatures)
    warnings: List[str] = list(signatures.warnings)

    view = analysis.get("view")
    compatibility = {"checked": view is not None, "mismatches": [], "warnings": []}
    if view is not None:
        facts = compat.ViewFacts(view.get("arch"), view.get("address_size"), view.get("view_type"),
                                 view.get("platform"))
        found = compat.check_compatibility(signatures, facts)
        compatibility["mismatches"] = list(found.mismatches)
        compatibility["warnings"] = list(found.warnings)
        warnings += [f"the signatures may not fit this binary: {text}" for text in found.mismatches]
        warnings += list(found.warnings)
    else:
        warnings.append("analysis.view was not supplied, so the signature file's processor and bitness were not "
                        "checked against the binary")

    targets = job.functions
    if signatures.startup:
        if "entry_points" not in analysis:
            raise InputError(f"{signatures.source} is a startup signature file, which the plugin matches only against "
                             "the program's entry functions: supply analysis.entry_points (get_entry_points)")
        entries = {parse_address(value, f"analysis.entry_points[{index}]")
                   for index, value in enumerate(analysis["entry_points"])}
        targets = [function for function in job.functions if function.address in entries]
        warnings.append(f"{signatures.source} is a startup signature file: only the {len(targets)} supplied entry "
                        "function(s) were matched")

    states = {function.address: planner.FunctionState(function.address, function.name,
                                                      names.is_default_name(function.name))
              for function in job.functions}
    matches: Dict[int, List[Any]] = {}
    sensitive: Set[int] = set()
    needs_more: List[Dict[str, Any]] = []
    scanned = without_bytes = 0
    for function in sorted(targets, key=lambda item: item.address):
        ctx.check()
        if not function.data:
            without_bytes += 1
            continue
        scanned += 1
        results, short, used = job.match(function, {})
        if short:
            needs_more.append({"address": hex_address(function.address), "supplied": len(function.data),
                               "needed": job.full})
        if used:
            sensitive.add(function.address)
        if results:
            matches[function.address] = results

    def make_plan() -> Any:
        return planner.plan_renames(
            states, matches, min_confidence=args["min_confidence"], rename_named=args["rename_named"],
            apply_module_names=args["apply_module_names"], create_functions=False,
        )

    plan = make_plan()
    passes = 1
    if job.verify:  # runner: re-check references against the names this run plans to give
        overlay: Dict[int, str] = {}
        by_address = {function.address: function for function in targets}
        while passes < MAX_REFERENCE_PASSES:
            planned = {rename.address: rename.new_name for rename in plan.renames}
            changed = {address for address in set(planned) | set(overlay) if planned.get(address) != overlay.get(address)}
            if not changed & job.consulted:
                break
            overlay = planned
            for address in sorted(sensitive):
                ctx.check()
                results, _short, _used = job.match(by_address[address], overlay)
                if results:
                    matches[address] = results
                else:
                    matches.pop(address, None)
            plan = make_plan()
            passes += 1

    renames = [
        {"address": hex_address(item.address), "old_name": item.old_name, "new_name": item.new_name,
         "confidence": item.confidence, "kind": "module_name" if item.via_module else "signature_match",
         "matched_at": hex_address(item.source_address)}
        for item in plan.renames
    ]
    collisions = [
        {"address": hex_address(item.address), "current_name": item.current_name or None,
         "candidates": _candidates(item.candidates), "candidate_count": len(item.candidates),
         "confidence": item.confidence, "reason": item.reason}
        for item in plan.collisions
    ]
    near_misses = [
        {"address": hex_address(item.address), "current_name": item.current_name or None,
         "candidates": _candidates(item.candidates), "candidate_count": len(item.candidates),
         "confidence": item.confidence}
        for item in plan.near_misses
    ]
    kept = [
        {"address": hex_address(item.address), "current_name": item.current_name, "proposed_name": item.proposed_name,
         "confidence": item.confidence}
        for item in plan.kept
    ]
    # a module name offset past a function near the top of the address space lies beyond 2**64-1: no function
    # can start there (the plugin's state lookup fails for it too), so it is neither listed nor planned
    beyond = [item for item in plan.dropped if item.address > MAX_ADDRESS]
    dropped = [
        {"address": hex_address(item.address), "name": item.name, "matched_at": hex_address(item.source_address)}
        for item in plan.dropped if item.address <= MAX_ADDRESS
    ]
    if beyond:
        warnings.append(f"{len(beyond)} module name(s) would lie beyond the 64-bit address space and were ignored")
    if needs_more:
        warnings.append(f"{len(needs_more)} function(s) were supplied with fewer bytes than some module needs: resend "
                        f"them with {job.full} bytes (see needs_more_bytes), or their names may be missed")
    if without_bytes:
        warnings.append(f"{without_bytes} function(s) without bytes_hex were not matched (they still count as function "
                        "starts and current names)")
    if dropped:
        warnings.append(f"{len(dropped)} module name(s) point at addresses where no supplied function starts; they "
                        "are listed under dropped and were not planned")
    if job.capped_symbols:
        warnings.append(f"{len(job.capped_symbols)} address(es) in analysis.symbols carry more than "
                        f"{MAX_NAMES_PER_ADDRESS} distinct names; only the first {MAX_NAMES_PER_ADDRESS} of each "
                        "were used")
    if scanned and not plan.matched:
        warnings.append("no supplied function matched the signatures: check that the file is for this processor, "
                        "compiler and library version and that the bytes start at the function starts")
    data = {
        "signatures": _describe(ctx, signatures),
        "compatibility": compatibility,
        "settings": {"min_confidence": args["min_confidence"], "rename_named": args["rename_named"],
                     "apply_module_names": args["apply_module_names"], "verify_references": job.verify},
        "summary": {
            "functions": len(job.functions), "scanned": scanned, "without_bytes": without_bytes,
            "matched": plan.matched, "renames": len(plan.renames), "collisions": len(plan.collisions),
            "unchanged": plan.unchanged, "kept": plan.skipped_named, "below_threshold": plan.below_threshold,
            "dropped": len(dropped), "needs_more_bytes": len(needs_more), "reference_passes": passes,
        },
        "renames": ctx.page(renames, args["offset"], args["limit"]),
        "collisions": _cap(ctx, collisions, "collisions"),
        "near_misses": _cap(ctx, near_misses, "matches below the confidence threshold"),
        "kept": _cap(ctx, kept, "kept names"),
        "dropped": _cap(ctx, dropped, "dropped module names"),
        "needs_more_bytes": _cap(ctx, needs_more, "functions that need more bytes"),
    }
    return ToolResult(data, warnings=warnings)


# ---------------------------------------------------------------------------
# tool specifications
# ---------------------------------------------------------------------------

NAME_SCHEMA = {"type": "string", "minLength": 1, "maxLength": MAX_NAME_LENGTH}

ANALYSIS_SCHEMA = object_schema(
    {
        "functions": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_FUNCTIONS,
            "description": (
                "The binary's functions from bn_functions (leave out import and external stubs), one "
                "{address, name, size?, bytes_hex?} per function. bytes_hex holds the bytes at the function start "
                "read with bn_bytes_at (256 per call; concatenate) -- as many as the signature file needs "
                "(flirt-loader.parse_signatures reports needed_length; 512 is usually enough). Functions without "
                "bytes_hex are not matched but still count as function starts and current names."
            ),
            "items": object_schema(
                {
                    "address": address_schema("Function start address."),
                    "name": dict(NAME_SCHEMA, description="Current function name (sub_... for unnamed functions)."),
                    "size": {"type": "integer", "minimum": 1, "maximum": 1 << 32,
                             "description": "Bytes the analysis assigned to the function, if known (tells colliding "
                                            "modules apart by length)."},
                    "bytes_hex": hex_bytes_schema("Bytes at the function start (bn_bytes_at), hex.",
                                                  MAX_FUNCTION_READ),
                },
                ["address", "name"],
            ),
        },
        "references": {
            "type": "array",
            "maxItems": MAX_REFERENCES,
            "description": (
                "Optional cross-references made by the matched functions, from bn_refs_from (per function: each "
                "target's sites): {from: site (instruction) address, to: target address, length?: instruction "
                "length}. They verify the referenced names of FLIRT modules. With length the site may also reject "
                "a module whose referenced name differs; without it, it can only confirm one."
            ),
            "items": object_schema(
                {
                    "from": address_schema("Address of the referencing instruction."),
                    "to": address_schema("Address it refers to (function, import or data)."),
                    "length": {"type": "integer", "minimum": 1, "maximum": MAX_INSTRUCTION_BYTES,
                               "description": "Length in bytes of the referencing instruction, if known."},
                    "function": address_schema("Optional start of the function containing the site (not needed)."),
                },
                ["from", "to"],
            ),
        },
        "symbols": {
            "type": "array",
            "maxItems": MAX_SYMBOLS,
            "description": (
                "Optional names of reference targets: imports (list_imports), data symbols (list_data_items) and "
                "any other named address, as {address, name, authoritative?}. Set authoritative to false for names "
                "Binary Ninja generated itself (they confirm but never contradict). The names in functions are used "
                "too."
            ),
            "items": object_schema(
                {
                    "address": address_schema("Symbol address."),
                    "name": dict(NAME_SCHEMA, description="Symbol name (raw or short)."),
                    "authoritative": {"type": "boolean", "description": "False for analysis-generated names (default "
                                                                        "true)."},
                },
                ["address", "name"],
            ),
        },
        "entry_points": {
            "type": "array",
            "maxItems": MAX_ENTRY_POINTS,
            "description": "Entry function addresses from get_entry_points; required for startup signature files, "
                           "which are matched only against them.",
            "items": address_schema("Entry function address."),
        },
        "view": object_schema(
            {
                "arch": {"type": "string", "maxLength": 64,
                         "description": "Binary Ninja architecture name (x86, x86_64, aarch64, ...)."},
                "address_size": {"type": "integer", "enum": [2, 4, 8], "description": "Address size in bytes."},
                "view_type": {"type": "string", "maxLength": 64, "description": "View type: PE, ELF, Mach-O, Raw."},
                "platform": {"type": "string", "maxLength": 128,
                             "description": "Platform name, for example windows-x86_64."},
                "endianness": {"type": "string", "enum": ["little", "big"],
                               "description": "Byte order (default little)."},
            },
            description=(
                "Optional facts about the binary from bn_binary_info: checked against the signature file's header "
                "(processor, bitness, file format, operating system) and used to decode referenced pointers."
            ),
        ),
    },
    ["functions"],
    description="Function data of one binary obtained from Binary Ninja.",
)

TOOLS = [
    define_tool(
        name="flirt-loader.parse_signatures",
        title="Parse a FLIRT signature file",
        description=(
            "Parse an IDA FLIRT signature file (.sig, versions 5-10, compressed or not) or pattern file (.pat) and "
            "describe it: format version, library, processor, file/OS/application type flags, whether it is a "
            "startup file, module counts, the bytes from a function start needed to verify every module, and the "
            "names it defines with their module offsets (paged)."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA, description=(
                    "Absolute path of the .sig or .pat file on the machine that runs the server; it must lie inside "
                    "BN_ORCH_ALLOWED_ROOTS.")),
                "offset": dict(offset_schema("Index of the first name to return."), maximum=MAX_OFFSET),
                "limit": limit_schema(100, 1000, "Most names to return."),
            },
            ["path"],
        ),
        impl=_parse_signatures,
        data_schema=PARSE_DATA_SCHEMA,
    ),
    define_tool(
        name="flirt-loader.identify_functions",
        title="Identify library functions with FLIRT signatures",
        description=(
            "Match the functions of a binary, supplied from Binary Ninja (start, name, size and the bytes at each "
            "start), against an IDA FLIRT .sig or .pat file and plan names the way the FLIRT Loader plugin applies "
            "them: renames (paged) with their confidence, collisions, matches below the confidence threshold, "
            "existing names kept, module names without a function, functions that need more bytes, and a check "
            "of the file's header against the binary. Nothing is renamed: apply the names with the Binary Ninja "
            "MCP server."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "bn_bytes_at", "bn_refs_from", "list_imports", "list_data_items",
                    "get_entry_points", "bn_binary_info"],
        input_schema=object_schema(
            {
                "analysis": ANALYSIS_SCHEMA,
                "signature_path": dict(PATH_SCHEMA, description=(
                    "Absolute path of the .sig or .pat file to match with; it must lie inside BN_ORCH_ALLOWED_ROOTS.")),
                "min_confidence": {"type": "number", "minimum": 0, "maximum": 1, "default": 0.5,
                                   "description": "Least confidence (0-1) of a name to plan it (default 0.5, the "
                                                  "plugin's)."},
                "rename_named": {"type": "boolean", "default": False,
                                 "description": "Also rename functions that already have a non-default name "
                                                "(default false)."},
                "apply_module_names": {"type": "boolean", "default": True,
                                       "description": "Name the functions at the other public names of a matched "
                                                      "module (default true)."},
                "verify_references": {"type": "boolean", "default": True,
                                      "description": "Check the referenced names of modules against analysis."
                                                     "references and analysis.symbols (default true)."},
                "offset": dict(offset_schema("Index of the first rename to return."), maximum=MAX_OFFSET),
                "limit": limit_schema(100, 1000, "Most renames to return."),
            },
            ["analysis", "signature_path"],
        ),
        impl=_identify_functions,
        data_schema=IDENTIFY_DATA_SCHEMA,
    ),
]
