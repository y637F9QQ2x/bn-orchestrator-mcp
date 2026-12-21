"""Adapter for the map-import plugin (Symbol Map Import): one raw_bytes tool and one bn_analysis tool.

The plugin reads a linker map or a text symbol list (Microsoft LINK /MAP,
GNU ld, LLVM lld, Arm armlink, IAR, TI, splat, decomp-toolkit and plain nm or
System.map lists), fits the addresses it lists onto the open view, and plans
the symbols, functions and data variables to create.  Its pure core has two
entry points worth exposing without Binary Ninja:

* ``core.detect.detect`` (with ``core.text``) says which dialect a file is, or
  that it is a format the importer declines (Delphi, CodeWarrior, x64dbg,
  Open Watcom).  That is the ``raw_bytes`` tool ``map-import.detect``: a cheap
  format pre-check on the file bytes.
* ``core.importer.analyze`` parses the map and plans its import, but it needs a
  ``core.rebase.ViewLayout`` (segments, sections, image base, address size and
  Thumb capability) to measure and choose the address mapping; there is no
  parse-only entry.  So the planning tool is ``bn_analysis``
  (``map-import.plan``): the caller supplies the view layout, the adapter reads
  the map file bytes and returns the chosen mapping and one primary symbol per
  address with its kind, data size, Thumb flag, binding and aliases.

Nothing here applies anything to a view: the per-address outcome decisions
(create/rename/keep), the Binary Ninja demanglers and all mutation live in the
plugin's bn_adapter and need a live session.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..errors import InputError, LimitExceededError, UnsupportedBinaryError
from .base import (
    BN_ANALYSIS,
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

PLUGIN_ID = "map-import"
PACKAGE = "map_import"

#: Bytes of the head the encoding sniffer looks at (map_import.core.text.SNIFF_BYTES).
SNIFF_BYTES = 64 * 1024
#: Alias names kept per planned symbol and per example (map_import.core.plan.MAX_ALIASES).
MAX_ALIASES = 16
#: Examples the core collects per category (map_import.core.plan.MAX_EXAMPLES).
MAX_EXAMPLES = 50
#: Warnings the core keeps (map_import.core.text.Limits.max_warnings default).
MAX_WARNINGS = 100
#: Detection evidence lines shown (bounded well above what the core produces).
MAX_EVIDENCE = 64
#: Address mappings the core proposes: none, preferred-base, section-match, rva, manual.
MAX_CANDIDATES = 8
#: Longest name the core keeps (map_import.core.text.Limits.max_name_chars default); for input bounds.
MAX_NAME = 4096
#: Caller-supplied layout arrays, bounded for what a model can relay (a view has few segments/sections).
MAX_REGIONS = 65536
MAX_SECTIONS_IN = 65536

#: Map/symbol-list dialects the importer reads (map_import.core.detect.DIALECTS, in order).
DIALECT_IDS = ("msvc", "gnu-ld", "lld", "armlink", "iar", "ti", "splat", "dtk", "list")
#: Recognized formats the importer declines on purpose (map_import.core.detect._declined).
DECLINED_IDS = ("delphi", "codewarrior", "x64dbg", "watcom")
#: Address-mapping strategies (map_import.core.rebase.candidates proposals).
STRATEGIES = ("none", "preferred-base", "section-match", "rva", "manual")
#: Planned-symbol kinds (map_import.core.model.KINDS); a plan item is resolved to function, data or label.
KINDS = ("function", "data", "label", "unknown")
#: Symbol bindings (map_import.core.model.BINDINGS).
BINDINGS = ("global", "weak", "local")
#: View-section semantics the layout accepts (map_import.core.rebase.SEMANTICS).
SEMANTICS = ("code", "rodata", "rwdata", "external", "default")

# ---------------------------------------------------------------------------
# output schema fragments
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
DELTA = {"type": "string", "pattern": "^-?0x[0-9a-f]+$"}
NULLABLE_STR = {"type": ["string", "null"]}
NULLABLE_INT = {"type": ["integer", "null"], "minimum": 0}
UNIT = {"type": "number", "minimum": 0, "maximum": 1}
STRING_LIST = {"type": "array", "maxItems": MAX_ALIASES, "items": {"type": "string"}}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
    "properties": {
        "total": {"type": "integer", "minimum": 0, "description": "Total items before paging."},
        "offset": {"type": "integer", "minimum": 0, "description": "Index of the first item on this page."},
        "limit": {"type": "integer", "minimum": 0, "description": "Requested page size."},
        "returned": {"type": "integer", "minimum": 0, "description": "Items on this page."},
        "truncated": {"type": "boolean", "description": "True when items before or after this page exist."},
        "next_offset": {"type": ["integer", "null"], "minimum": 0,
                        "description": "Offset of the next page, or null when this is the last one."},
    },
}

MAPPING = {
    "type": "object",
    "required": ["strategy", "delta", "inside", "code_ok", "sampled", "functions", "detail", "score"],
    "properties": {
        "strategy": {"enum": list(STRATEGIES),
                     "description": "How the addresses are placed: none (as listed), preferred-base (the map's "
                     "preferred load address moved to the view's image base), section-match (the most common delta "
                     "between equally named sections), rva (listed as offsets from the image base) or manual (an "
                     "offset given by the caller)."},
        "delta": dict(DELTA, description="Signed hex value added to every listed address under this mapping "
                      "(0x0 for the none strategy)."),
        "inside": dict(UNIT, description="Share of the sampled symbols that land inside the view (0..1)."),
        "code_ok": dict(UNIT, description="Share of the sampled functions that land in executable segments (0..1)."),
        "sampled": {"type": "integer", "minimum": 0,
                    "description": "Symbols sampled to measure the fit (at most 20000, evenly spread)."},
        "functions": {"type": "integer", "minimum": 0, "description": "Functions among the sampled symbols."},
        "detail": {"type": "string", "description": "Human-readable explanation of the mapping."},
        "score": {"type": "number", "minimum": 0,
                  "description": "Fit score (inside + 0.25 * code_ok); higher is a better fit."},
    },
}

DETECTION = {
    "type": "object",
    "required": ["dialect", "title", "score", "evidence"],
    "properties": {
        "dialect": {"enum": list(DIALECT_IDS), "description": "The detected (or forced) dialect id."},
        "title": {"type": "string", "description": "Human-readable name of the dialect."},
        "score": {"type": "number", "minimum": 0,
                  "description": "Detection confidence (points for a marker dialect, a ratio for a grammar "
                  "dialect; 0.0 when the format was forced)."},
        "evidence": dict(STRING_LIST, maxItems=MAX_EVIDENCE,
                         description="The marker lines or the grammar fit that led to the dialect."),
    },
}

STATS = {
    "type": "object",
    "required": ["lines", "skipped", "long_lines", "constants", "locals", "truncated_names"],
    "properties": {
        "lines": {"type": "integer", "minimum": 0, "description": "Lines read from the file."},
        "skipped": {"type": "integer", "minimum": 0, "description": "Lines skipped (not a usable symbol)."},
        "long_lines": {"type": "integer", "minimum": 0,
                       "description": "Lines skipped because they were longer than the line-length cap."},
        "constants": {"type": "integer", "minimum": 0, "description": "Link-time constants skipped."},
        "locals": {"type": "integer", "minimum": 0, "description": "Local (static) symbols among those listed."},
        "truncated_names": {"type": "integer", "minimum": 0, "description": "Names shortened to the name cap."},
    },
}

PARSED = {
    "type": "object",
    "required": ["dialect", "title", "symbol_count", "section_count", "preferred_base", "arm_target", "stats",
                 "warnings"],
    "properties": {
        "dialect": {"enum": list(DIALECT_IDS), "description": "The dialect the file was read as."},
        "title": {"type": "string", "description": "Human-readable name of the dialect."},
        "symbol_count": {"type": "integer", "minimum": 0, "description": "Symbols the map lists (before mapping)."},
        "section_count": {"type": "integer", "minimum": 0, "description": "Sections or regions the map lists."},
        "preferred_base": dict(NULLABLE_HEX, description="The preferred load address the map states, or null when "
                               "it states none."),
        "arm_target": {"type": "boolean", "description": "True when the map is for an Arm target."},
        "stats": dict(STATS, description="Line and symbol statistics of the parse."),
        "warnings": dict(STRING_LIST, maxItems=MAX_WARNINGS,
                         description="Warnings raised while parsing the map (encoding, over-long lines, ...)."),
    },
}

PLAN_ITEM = {
    "type": "object",
    "required": ["address", "name", "short", "kind", "var_size", "data_type", "thumb", "binding", "aliases", "line"],
    "properties": {
        "address": dict(HEX, description="The symbol's address in the view under the chosen mapping."),
        "name": {"type": "string", "description": "The primary name planned for this address."},
        "short": {"type": "string", "description": "The name without its argument list, for a demangled C++ name."},
        "kind": {"enum": list(KINDS),
                 "description": "What the address is treated as: function, data or label (unknown is resolved to "
                 "one of these from the section, view semantics or segment flags; a function outside executable "
                 "memory becomes a label)."},
        "var_size": dict(NULLABLE_INT, description="Size in bytes of the data variable to define; null when the "
                         "kind is not data or no size is known."),
        "data_type": dict(NULLABLE_STR, description="The data type the map states (u8/s8/.../f64/char/string/... "
                          "or a custom capitalized type name); null when none."),
        "thumb": {"type": "boolean", "description": "True for an Arm Thumb function (its address is the even one)."},
        "binding": {"enum": list(BINDINGS), "description": "The symbol binding: global, weak or local."},
        "aliases": dict(STRING_LIST, description="Other names the map lists at the same address (cut at "
                        f"{MAX_ALIASES}; aliases_total is the complete count)."),
        "line": {"type": "integer", "minimum": 0,
                 "description": "1-based line in the file the primary symbol came from (0 when unknown)."},
    },
}

OUTSIDE_EXAMPLE = {
    "type": "object",
    "required": ["name", "address"],
    "properties": {
        "name": {"type": "string", "description": "Name of a symbol that maps outside the view."},
        "address": dict(NULLABLE_HEX, description="Its mapped address, or null when the view's width cannot hold "
                        "it."),
    },
}
ALIAS_EXAMPLE = {
    "type": "object",
    "required": ["address", "name", "aliases"],
    "properties": {
        "address": dict(HEX, description="An address that carries more than one name."),
        "name": {"type": "string", "description": "The primary name chosen for the address."},
        "aliases": dict(STRING_LIST, description="The other names at the address (cut at the alias cap)."),
    },
}
OVERLAY_EXAMPLE = {
    "type": "object",
    "required": ["address", "names"],
    "properties": {
        "address": dict(HEX, description="An address claimed by symbols of different overlays (not applied)."),
        "names": dict(STRING_LIST, description="The first names at the conflicting address."),
    },
}

PLAN_OBJ = {
    "type": "object",
    "required": ["items", "outside", "unresolved", "aliases_total", "overlay_conflicts", "downgraded",
                 "dropped_locals", "outside_examples", "alias_examples", "overlay_examples"],
    "properties": {
        "items": dict(PAGE, properties={**PAGE["properties"],
                                        "items": {"type": "array", "items": PLAN_ITEM}},
                      description="One primary symbol per address inside the view, sorted by address (paged)."),
        "outside": {"type": "integer", "minimum": 0, "description": "Symbols that map outside every view segment."},
        "unresolved": {"type": "integer", "minimum": 0,
                       "description": "Symbols whose segment:offset location could not be resolved to an address."},
        "aliases_total": {"type": "integer", "minimum": 0,
                          "description": "Total alias names at addresses that carry more than one name."},
        "overlay_conflicts": {"type": "integer", "minimum": 0,
                              "description": "Addresses claimed by symbols of different overlays (not applied)."},
        "downgraded": {"type": "integer", "minimum": 0,
                       "description": "Functions that map outside executable memory and were named as labels."},
        "dropped_locals": {"type": "integer", "minimum": 0,
                           "description": "Local symbols left out (only when include_local is false)."},
        "outside_examples": {"type": "array", "maxItems": MAX_EXAMPLES, "items": OUTSIDE_EXAMPLE,
                             "description": "The first symbols that map outside the view."},
        "alias_examples": {"type": "array", "maxItems": MAX_EXAMPLES, "items": ALIAS_EXAMPLE,
                           "description": "The first addresses that carry more than one name."},
        "overlay_examples": {"type": "array", "maxItems": MAX_EXAMPLES, "items": OVERLAY_EXAMPLE,
                             "description": "The first overlay-conflict addresses."},
    },
}

PLAN_DATA = {
    "type": "object",
    "required": ["detection", "parsed", "candidates", "mapping", "certain", "plan", "sha256", "warnings"],
    "properties": {
        "detection": dict(DETECTION, description="Which dialect the file was read as."),
        "parsed": dict(PARSED, description="What the parse of the map produced."),
        "candidates": {"type": "array", "maxItems": MAX_CANDIDATES, "items": MAPPING,
                       "description": "Every address mapping tried, each measured on the sample (none first)."},
        "mapping": dict(MAPPING, description="The mapping chosen and applied to produce the plan."),
        "certain": {"type": "boolean",
                    "description": "True when the chosen mapping is trusted (a live import would apply it); false "
                    "means no mapping fits well enough and a live import would change nothing."},
        "plan": dict(PLAN_OBJ, description="The symbols, functions and data variables planned for the view."),
        "sha256": {"type": "string", "description": "SHA-256 of the map file."},
        "warnings": dict(STRING_LIST, maxItems=MAX_WARNINGS,
                         description="Warnings about the import (encoding, long lines, an untrusted mapping)."),
    },
}

DETECT_DATA = {
    "type": "object",
    "required": ["recognized", "dialect", "title", "score", "evidence", "declined", "message", "pointer"],
    "properties": {
        "recognized": {"type": "boolean",
                       "description": "True when the file is a supported dialect; false when it is a recognized "
                       "format this importer declines."},
        "dialect": {"enum": [*DIALECT_IDS, None],
                    "description": "The detected dialect id, or null for a declined format."},
        "title": dict(NULLABLE_STR, description="Human-readable name of the dialect, or null for a declined "
                      "format."),
        "score": {"type": "number", "minimum": 0,
                  "description": "Detection confidence; 0.0 for a declined format."},
        "evidence": dict(STRING_LIST, maxItems=MAX_EVIDENCE,
                         description="The marker lines or grammar fit behind the result (empty for a declined "
                         "format)."),
        "declined": {"enum": [*DECLINED_IDS, None],
                     "description": "The declined format id (delphi, codewarrior, x64dbg or watcom), or null when "
                     "a supported dialect was recognized."},
        "message": dict(NULLABLE_STR, description="For a declined format, why it is declined; null otherwise."),
        "pointer": dict(NULLABLE_STR, description="For a declined format, the other tool that reads it; null "
                        "otherwise."),
    },
}

# ---------------------------------------------------------------------------
# input schema (bn_analysis layout)
# ---------------------------------------------------------------------------


def _nullable_address(description: str) -> Dict[str, Any]:
    schema = dict(address_schema(description))
    schema["type"] = ["integer", "string", "null"]
    return schema


LAYOUT_SCHEMA = object_schema(
    {
        "start": address_schema("Lowest address the view maps (bv.start)."),
        "end": address_schema("One past the highest address the view maps (bv.end)."),
        "image_base": _nullable_address("The view's image base (bv.image_base); null when unknown."),
        "address_size": {"enum": [1, 2, 4, 8],
                         "description": "Pointer size of the view in bytes (bv.address_size): 1, 2, 4 or 8."},
        "thumb_capable": {"type": "boolean",
                          "description": "True when the view's platform can hold Thumb code (an Arm armv7 or "
                          "thumb2 platform); from bv.arch and bv.platform."},
        "regions": {
            "type": "array",
            "maxItems": MAX_REGIONS,
            "description": "The view's segments (bv.segments), each {start, end, r, w, x}. A view with no segments "
            "maps everything as one readable, writable, executable region.",
            "items": object_schema(
                {
                    "start": address_schema("Segment start address."),
                    "end": address_schema("One past the segment end address."),
                    "r": {"type": "boolean", "description": "Readable (segment.readable; default true)."},
                    "w": {"type": "boolean", "description": "Writable (segment.writable; default false)."},
                    "x": {"type": "boolean", "description": "Executable (segment.executable; default false)."},
                },
                ["start", "end"],
            ),
        },
        "sections": {
            "type": "array",
            "maxItems": MAX_SECTIONS_IN,
            "description": "The view's named sections (bv.sections), each {name, start, end, semantics}; optional.",
            "items": object_schema(
                {
                    "name": {"type": "string", "maxLength": MAX_NAME, "description": "Section name (e.g. .text)."},
                    "start": address_schema("Section start address."),
                    "end": address_schema("One past the section end address."),
                    "semantics": {"enum": list(SEMANTICS),
                                  "description": "Section semantics from Binary Ninja: code, rodata, rwdata, "
                                  "external or default (default)."},
                },
                ["name", "start", "end"],
            ),
        },
    },
    ["start", "end", "address_size", "thumb_capable", "regions"],
    description="The open view's address layout, built from Binary Ninja (segments, sections, image base, address "
    "size and Thumb capability). It holds no map file content.",
)

ANALYSIS_SCHEMA = object_schema(
    {"layout": LAYOUT_SCHEMA},
    ["layout"],
    description="Binary Ninja data about the open view that the map's addresses are fitted onto.",
)

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _signed_hex(value: int) -> str:
    """A signed hex string for an address delta (``0x1000`` or ``-0x1000``)."""
    return f"-0x{-value:x}" if value < 0 else f"0x{value:x}"


def _hex_or_none(value: Optional[int]) -> Optional[str]:
    return hex_address(value) if value is not None else None


def _detection(detection: Any) -> Dict[str, Any]:
    return {
        "dialect": detection.dialect,
        "title": str(detection.title),
        "score": float(detection.score),
        "evidence": [str(item) for item in detection.evidence][:MAX_EVIDENCE],
    }


def _parsed(parsed: Any) -> Dict[str, Any]:
    stats = parsed.stats
    return {
        "dialect": parsed.dialect,
        "title": str(parsed.title),
        "symbol_count": len(parsed.symbols),
        "section_count": len(parsed.sections),
        "preferred_base": _hex_or_none(parsed.preferred_base),
        "arm_target": bool(parsed.arm_target),
        "stats": {
            "lines": int(stats.lines),
            "skipped": int(stats.skipped),
            "long_lines": int(stats.long_lines),
            "constants": int(stats.constants),
            "locals": int(stats.locals),
            "truncated_names": int(stats.truncated_names),
        },
        "warnings": [str(item) for item in parsed.warnings][:MAX_WARNINGS],
    }


def _mapping(mapping: Any) -> Dict[str, Any]:
    return {
        "strategy": mapping.strategy,
        "delta": _signed_hex(int(mapping.delta)),
        "inside": float(mapping.inside),
        "code_ok": float(mapping.code_ok),
        "sampled": int(mapping.sampled),
        "functions": int(mapping.functions),
        "detail": str(mapping.detail),
        "score": float(mapping.score),
    }


def _plan_item(item: Any) -> Dict[str, Any]:
    return {
        "address": hex_address(item.address),
        "name": str(item.name),
        "short": str(item.short),
        "kind": item.kind,
        "var_size": int(item.var_size) if item.var_size is not None else None,
        "data_type": str(item.data_type) if item.data_type else None,
        "thumb": bool(item.thumb),
        "binding": item.binding,
        "aliases": [str(alias) for alias in item.aliases][:MAX_ALIASES],
        "line": int(item.line),
    }


def _plan_object(plan: Any, page: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "items": page,
        "outside": int(plan.outside),
        "unresolved": int(plan.unresolved),
        "aliases_total": int(plan.aliases_total),
        "overlay_conflicts": int(plan.overlay_conflicts),
        "downgraded": int(plan.downgraded),
        "dropped_locals": int(plan.dropped_locals),
        "outside_examples": [{"name": str(name), "address": _hex_or_none(address)}
                             for name, address in plan.outside_examples],
        "alias_examples": [{"address": hex_address(address), "name": str(name),
                            "aliases": [str(alias) for alias in aliases]}
                           for address, name, aliases in plan.alias_examples],
        "overlay_examples": [{"address": hex_address(address), "names": [str(name) for name in names]}
                             for address, names in plan.overlay_examples],
    }


def _build_layout(spec: Dict[str, Any], rebase: Any) -> Any:
    """A :class:`core.rebase.ViewLayout` from the supplied ``layout`` object."""
    regions = []
    for index, region in enumerate(spec.get("regions", [])):
        start = parse_address(region["start"], f"analysis.layout.regions[{index}].start")
        end = parse_address(region["end"], f"analysis.layout.regions[{index}].end")
        regions.append(rebase.Region(start, end, bool(region.get("r", True)), bool(region.get("w", False)),
                                     bool(region.get("x", False))))
    sections = []
    for index, section in enumerate(spec.get("sections", [])):
        start = parse_address(section["start"], f"analysis.layout.sections[{index}].start")
        end = parse_address(section["end"], f"analysis.layout.sections[{index}].end")
        sections.append(rebase.ViewSection(str(section["name"]), start, end, section.get("semantics", "default")))
    start = parse_address(spec["start"], "analysis.layout.start")
    end = parse_address(spec["end"], "analysis.layout.end")
    image_base = (parse_address(spec["image_base"], "analysis.layout.image_base")
                  if spec.get("image_base") is not None else None)
    return rebase.ViewLayout.build(start, end, image_base, spec["address_size"], bool(spec["thumb_capable"]),
                                   regions, sections)


def _mapping_request(value: str) -> Any:
    """The core mapping request for the ``mapping`` argument: ``"auto"``, ``"as-listed"`` or a signed int offset."""
    if value in ("auto", "as-listed"):
        return value
    text = value.strip()
    sign = 1
    if text[:1] in "+-":
        sign = -1 if text[0] == "-" else 1
        text = text[1:]
    return sign * parse_address(text, "mapping offset")


# ---------------------------------------------------------------------------
# the raw_bytes tool: detect
# ---------------------------------------------------------------------------


def _detect(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there is no symbol map to detect")
    text = ctx.import_core(PLUGIN_ID, PACKAGE, "text")
    detect_module = ctx.import_core(PLUGIN_ID, PACKAGE, "detect")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    data = binary.data
    try:
        encoding = text.sniff_encoding(data[:SNIFF_BYTES])
        head = text.head_lines(data, encoding)
        detection = detect_module.detect(head)
    except errors.UnsupportedFormat as exc:
        return {
            "recognized": False,
            "dialect": None,
            "title": None,
            "score": 0.0,
            "evidence": [],
            "declined": exc.dialect,
            "message": str(exc.message),
            "pointer": str(exc.pointer),
        }
    except errors.LimitError as exc:
        raise LimitExceededError(f"{binary.name}: {exc}") from None
    except errors.ParseError as exc:
        raise UnsupportedBinaryError(f"{binary.name} is not a map or symbol list this importer recognizes: "
                                     f"{exc}") from None
    result = _detection(detection)
    result.update(recognized=True, declined=None, message=None, pointer=None)
    return result


# ---------------------------------------------------------------------------
# the bn_analysis tool: plan
# ---------------------------------------------------------------------------


def _plan(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there is no symbol map to import")
    importer = ctx.import_core(PLUGIN_ID, PACKAGE, "importer")
    rebase = ctx.import_core(PLUGIN_ID, PACKAGE, "rebase")
    plan_module = ctx.import_core(PLUGIN_ID, PACKAGE, "plan")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    layout = _build_layout(args["analysis"]["layout"], rebase)
    request = _mapping_request(args["mapping"])
    forced = args["forced_format"]
    options = plan_module.PlanOptions(include_local=args["include_local"])
    try:
        analysis = importer.analyze(binary.data, layout, file_name=binary.name, forced_format=forced,
                                    mapping_request=request, options=options, should_cancel=ctx.should_stop)
    except errors.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except errors.LimitError as exc:
        raise LimitExceededError(f"{binary.name}: {exc}") from None
    except errors.UnsupportedFormat as exc:
        raise UnsupportedBinaryError(f"{binary.name} is a {exc.dialect} file this importer declines: "
                                     f"{exc.pointer}") from None
    except errors.ParseError as exc:
        if forced != "auto":
            raise InputError(f"{binary.name} could not be read as {forced}: {exc}") from None
        raise UnsupportedBinaryError(f"{binary.name} is not a map or symbol list this importer recognizes: "
                                     f"{exc}") from None
    for warning in analysis.warnings:
        ctx.warn(str(warning))
    for warning in analysis.parsed.warnings:
        ctx.warn(str(warning))
    if not analysis.certain:
        ctx.warn(f"no address mapping fits well enough (the best places {analysis.mapping.inside * 100:.1f}% of the "
                 "sampled symbols in the view); a live import would change nothing unless 'as-listed' or an explicit "
                 "offset is chosen")
    page = ctx.page(analysis.plan.items, args["offset"], args["limit"])
    page["items"] = [_plan_item(item) for item in page["items"]]
    return {
        "detection": _detection(analysis.detection),
        "parsed": _parsed(analysis.parsed),
        "candidates": [_mapping(candidate) for candidate in analysis.candidates],
        "mapping": _mapping(analysis.mapping),
        "certain": bool(analysis.certain),
        "plan": _plan_object(analysis.plan, page),
        "sha256": analysis.sha256,
        "warnings": [str(warning) for warning in analysis.warnings],
    }


TOOLS = [
    define_tool(
        name="map-import.detect",
        title="Identify a linker map or symbol list dialect",
        description=(
            "Identify which map or symbol-list dialect a file is from its first lines: msvc, gnu-ld, lld, armlink, "
            "iar, ti, splat, dtk or list. recognized is true with the dialect, its title, a confidence score and "
            "the evidence; recognized is false with a declined id (delphi, codewarrior, x64dbg or watcom), a "
            "message and a pointer to the tool that reads it, for a recognized format this importer does not read. "
            "A file that is not a map or symbol list at all is reported as unsupported."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {"path": dict(PATH_SCHEMA, description=PATH_SCHEMA["description"] + " The map or symbol-list file.")},
            ["path"],
        ),
        impl=_detect,
        data_schema=DETECT_DATA,
    ),
    define_tool(
        name="map-import.plan",
        title="Plan a symbol map import onto a view layout",
        description=(
            "Parse a linker map or symbol list and plan how its symbols map onto the open view. The caller supplies "
            "the view layout (segments, sections, image base, address size and Thumb capability) in analysis.layout "
            "and the map file in path. Returns the detected dialect, the address mappings tried and the one chosen "
            "(with its delta and how well it fits), and one primary symbol per address inside the view with its "
            "kind, data-variable size, Thumb flag, binding and aliases (paged). certain is false when no mapping "
            "fits well enough, so a live import would change nothing unless 'as-listed' or an offset is chosen. "
            "This plans only; applying names, functions and data variables needs a live Binary Ninja session."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["list_segments", "list_sections", "bn_binary_info"],
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA, description=PATH_SCHEMA["description"] + " The linker map or symbol-list "
                             "file to import; its bytes are read, not the view's."),
                "analysis": ANALYSIS_SCHEMA,
                "mapping": {
                    "type": "string",
                    "pattern": "^(auto|as-listed|[+-]?(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20}))$",
                    "default": "auto",
                    "description": "How to place the addresses: 'auto' (best fit), 'as-listed' (no move), or a "
                    "signed hex or decimal offset added to every listed address (e.g. 0x1000 or -0x1000). "
                    "Default auto.",
                },
                "forced_format": {
                    "enum": ["auto", *DIALECT_IDS],
                    "default": "auto",
                    "description": "Force a dialect instead of detecting it: msvc, gnu-ld, lld, armlink, iar, ti, "
                    "splat, dtk, list, or auto (default).",
                },
                "include_local": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include local (static) symbols in the plan (default true). The live apply "
                    "options (create functions, define variables, replace automatic names, tag kept names) do not "
                    "affect this plan and are not exposed.",
                },
                "offset": offset_schema("Index of the first planned symbol to return."),
                "limit": limit_schema(200, 2000, "Most planned symbols to return (default 200)."),
            },
            ["path", "analysis"],
        ),
        impl=_plan,
        data_schema=PLAN_DATA,
    ),
]
