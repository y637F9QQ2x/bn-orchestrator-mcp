"""Adapter for the func-patterns plugin (Function Start Patterns): two raw_bytes tools and one none tool.

The plugin finds undiscovered function starts in raw firmware and stripped code
by matching Ghidra's function bit patterns (pre/post pattern pairs, ditted bits,
align, setcontext, and the funcstart, possiblefuncstart and codeboundary actions)
against the code bytes.  Its byte matching and pattern/bundle parsing are pure
standard-library code in ``func_patterns/core/``; the funcstart decision
(validcode, after, section and coverage rules) needs a live Binary Ninja
disassembler and analysis and is not exposed here (see the manifest note).

``func-patterns.scan`` is raw_bytes: it reads the file through the secure loader,
loads the plugin's bundled Ghidra patterns (``func_patterns/data/ghidra_patterns.json.gz``,
located through the core module's loader), selects the files for the chosen
architecture and compiler, and runs ``core.scan.scan`` over the whole file mapped
flat at ``base``.  It returns every byte-pattern match with the pattern's declared
rules, before any live-disassembler filtering, so the raw hits are a candidate set
for a later live decide step.  ``func-patterns.parse_pattern_file`` is raw_bytes
over a user ``<patternlist>`` XML file.  ``func-patterns.list_architectures`` is a
pure none tool over the core's architecture table.  Nothing here mutates a view or
derives IL, cross-references or decode results from bytes.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..errors import AnalysisError, InputError, LimitExceededError, PluginUnavailableError
from .base import (
    MAX_ADDRESS,
    PATH_SCHEMA,
    RAW_BYTES,
    NONE,
    CallContext,
    address_schema,
    define_tool,
    hex_address,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
)

PLUGIN_ID = "func-patterns"
PACKAGE = "func_patterns"

#: func_patterns.core.patterns.ACTION_KINDS: every action a pattern can carry, strongest first.
ACTION_KINDS = ("funcstart", "possiblefuncstart", "codeboundary")
#: func_patterns.core.patterns.AFTER_PREFIXES names: the resolved values of a pattern's after= rule.
AFTER_VALUES = ("function", "instruction", "data", "ptr", "defined")
#: func_patterns.core.archmap.ArchEntry.compiler_rule: how the compiler is chosen for the architecture.
COMPILER_RULES = ("x86", "windows", "default")
#: func_patterns.core.scan.MAX_HITS: the core reports at most this many matches, then stops (truncated).
MAX_HITS = 1_000_000
#: func_patterns.core.bundle.MAX_INFLATED: the bundled pattern data inflates to at most this many bytes.
MAX_INFLATED = 8 * 1024 * 1024
#: The relative path of the bundled Ghidra pattern data inside the plugin package.
BUNDLE_PATH = "data/ghidra_patterns.json.gz"

# ---------------------------------------------------------------------------
# shared schema fragments
# ---------------------------------------------------------------------------

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_STR = {"type": ["string", "null"]}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
}
CONTEXT = {
    "type": "object",
    "required": ["name", "value"],
    "properties": {
        "name": {"type": "string", "description": "The context register the pattern sets before its code is "
                 "decoded (for example TMode for ARM/Thumb, ISA_MODE for MIPS)."},
        "value": {"type": "integer", "description": "The value the pattern sets the register to (0 for ARM, 1 for "
                  "Thumb, and the like)."},
    },
}
COUNT = {
    "type": "object",
    "required": ["reason", "count"],
    "properties": {
        "reason": {"type": "string", "description": "What happened (a short English phrase)."},
        "count": {"type": "integer", "minimum": 0, "description": "How many times it happened."},
    },
}
RULES = {
    "type": "array",
    "description": "The context rules of the architecture: which Binary Ninja architecture decodes code the "
    "pattern marks with a context register, or null when no architecture of the view can.",
    "items": {
        "type": "object",
        "required": ["name", "value", "arch"],
        "properties": {
            "name": {"type": "string", "description": "Context register name (TMode, ISA_MODE)."},
            "value": {"type": "integer", "description": "The value this rule applies to."},
            "arch": dict(NULLABLE_STR, description="Binary Ninja architecture that decodes code with this "
                         "context, or null when no architecture of the view does."),
        },
    },
}

#: One pattern's declared rules, shared by the scan hit and the parse_pattern_file pattern.
_ACTION_PROPERTIES = {
    "action_kind": {"enum": list(ACTION_KINDS),
                    "description": "The pattern's strongest action: funcstart (a function starts here), "
                    "possiblefuncstart (a candidate for review) or codeboundary (the code before ends here)."},
    "after": {"enum": list(AFTER_VALUES) + [None],
              "description": "The after= rule: what must precede the start (function, instruction, data, ptr or "
              "defined), or null when the pattern sets none. The check itself needs a live view and is not "
              "applied here."},
    "validcode_min": {"type": "integer", "description": "The validcode rule: 0 (no check), -1 (must decode as a "
                      "valid subroutine) or N (N valid fall-through instructions). Checked only in a live view."},
    "validcode_max": {"type": "integer", "description": "The validcodemax cap on instructions the validcode check "
                      "decodes: -1 when the pattern sets none."},
    "requires_function": {"type": "boolean", "description": "True for validcode=\"function\": the action applies "
                          "only at an existing function (a live-view check)."},
    "contiguous": {"type": "boolean", "description": "Whether the pre and post parts of a pattern pair must be "
                   "contiguous (the default is true)."},
    "label": dict(NULLABLE_STR, description="The name the pattern would give the function, or null when it sets "
                  "none."),
    "noreturn": {"type": "boolean", "description": "True when the pattern marks the function as not returning."},
    "thunk": {"type": "boolean", "description": "True when the pattern marks the function as a thunk."},
    "section": dict(NULLABLE_STR, description="The section-name expression the start must lie in, or null; "
                    "matched only in a live view."),
}

HIT = {
    "type": "object",
    "required": ["pid", "start", "match_start", "action_kind", "after", "validcode_min", "validcode_max",
                 "requires_function", "contiguous", "label", "noreturn", "thunk", "section", "fixed_bits",
                 "align_mark", "align_mask", "contexts", "source", "line"],
    "properties": dict(
        _ACTION_PROPERTIES,
        pid={"type": "integer", "minimum": 0, "description": "The pattern's number in this run (also the pid used "
             "in the selection and pattern listings)."},
        start=dict(HEX, description="Address the function would start at (base + the first byte of the match + the "
                   "pattern's mark), a 0x hex string. A file offset plus base when the file is a flat image."),
        match_start=dict(HEX, description="Address of the first matched byte (base + file offset), a 0x hex "
                         "string."),
        fixed_bits={"type": "integer", "minimum": 0, "description": "How many bits of the pattern are fixed (not "
                    "ditted); a rough strength measure."},
        align_mark={"type": "integer", "minimum": 0, "description": "The byte offset the align rule is measured "
                    "from (0 when there is none)."},
        align_mask={"type": "integer", "minimum": 0, "description": "The low-bit mask the aligned address must "
                    "clear (0 when there is no align rule)."},
        contexts={"type": "array", "items": CONTEXT, "description": "The context registers the pattern sets "
                  "(empty for the view's own architecture)."},
        source={"type": "string", "description": "The bundled pattern file the pattern (or its post sequence) came "
                "from."},
        line={"type": "integer", "minimum": 0, "description": "The line in that file the pattern was written on."},
    ),
}

ARCHITECTURE = {
    "type": "object",
    "required": ["arch", "language", "compiler_rule", "alignment", "rules"],
    "properties": {
        "arch": {"type": "string", "description": "Binary Ninja architecture id (x86_64, armv7, aarch64, "
                 "cavium-mips64, ppc64_le, rv32gc, ...)."},
        "language": {"type": "string", "description": "The Ghidra language id its patterns are filed under "
                     "(processor:endian:size:variant)."},
        "compiler_rule": {"enum": list(COMPILER_RULES),
                          "description": "How the compiler id is chosen: x86 (windows for a Windows or EFI "
                          "platform, else gcc), windows (windows on Windows, else default) or default."},
        "alignment": {"type": "integer", "minimum": 1, "description": "Instruction alignment of the "
                      "architecture's code: a start off this alignment is not a function start."},
        "rules": RULES,
    },
}

RESOLVED = {
    "type": ["object", "null"],
    "required": ["arch", "found", "language", "compiler", "language_from_setting", "has_arm_mode", "rules"],
    "properties": {
        "arch": {"type": "string", "description": "The architecture id that was resolved (echoed back)."},
        "found": {"type": "boolean", "description": "True when a target was resolved; false when the architecture "
                  "is not mapped and no language_override was given (the other fields are then null)."},
        "language": dict(NULLABLE_STR, description="The Ghidra language id selected; null when not found."),
        "compiler": dict(NULLABLE_STR, description="The Ghidra compiler id selected; null when not found."),
        "language_from_setting": {"type": ["boolean", "null"],
                                  "description": "True when the language came from language_override rather than "
                                  "the architecture mapping; null when not found."},
        "has_arm_mode": {"type": ["boolean", "null"],
                         "description": "True when ARM-mode (TMode=0) code is decoded for this target; null when "
                         "not found."},
        "rules": {"anyOf": [{"type": "null"}, RULES],
                  "description": "The target's context rules, or null when not found."},
    },
}

LIST_DATA = {
    "type": "object",
    "required": ["architectures", "resolved"],
    "properties": {
        "architectures": {"type": "array", "maxItems": 256, "items": ARCHITECTURE,
                          "description": "Every Binary Ninja architecture the plugin maps to a Ghidra language and "
                          "compiler, with its context rules and instruction alignment."},
        "resolved": dict(RESOLVED, description="The target resolved for the arch argument, or null when no arch "
                         "was given."),
    },
}

FILE = {
    "type": "object",
    "required": ["name", "size", "format", "base"],
    "properties": {
        "name": {"type": "string", "description": "Base name of the scanned file."},
        "size": {"type": "integer", "minimum": 0, "description": "Size of the file in bytes."},
        "format": {"type": "string", "description": "Container format the loader detected (pe, elf, macho, "
                   "macho_fat, mz, raw, empty); the file is scanned flat regardless, so addresses are base plus "
                   "file offsets."},
        "base": dict(HEX, description="The address the first byte was mapped at for this scan (the base argument)."),
    },
}

ARCHITECTURE_INFO = {
    "type": "object",
    "required": ["arch", "language", "compiler", "language_from_setting", "has_arm_mode"],
    "properties": {
        "arch": {"type": "string", "description": "The architecture id that was scanned for."},
        "language": {"type": "string", "description": "The Ghidra language id whose patterns were selected."},
        "compiler": {"type": "string", "description": "The Ghidra compiler id whose patterns were selected."},
        "language_from_setting": {"type": "boolean", "description": "True when the language came from "
                                  "language_override rather than the architecture mapping."},
        "has_arm_mode": {"type": "boolean", "description": "True when ARM-mode (TMode=0) code is decoded for this "
                         "target."},
    },
}

SELECTION = {
    "type": "object",
    "required": ["files", "compilers", "matched", "patterns_loaded", "patterns_usable", "patterns_indexed"],
    "properties": {
        "files": {"type": "array", "maxItems": 512, "items": {"type": "string"},
                  "description": "The bundled pattern files that applied to this language and compiler."},
        "compilers": {"type": "array", "maxItems": 512, "items": {"type": "string"},
                      "description": "The compiler ids the constraint files offered for this language."},
        "matched": {"type": "boolean", "description": "True when the constraint files matched this language."},
        "patterns_loaded": {"type": "integer", "minimum": 0, "description": "Patterns loaded from the selected "
                            "files."},
        "patterns_usable": {"type": "integer", "minimum": 0, "description": "Loaded patterns whose context this "
                            "architecture can decode (the rest are counted in skipped)."},
        "patterns_indexed": {"type": "integer", "minimum": 0, "description": "Usable patterns that were indexed "
                             "and searched (patterns without a usable anchor are counted in skipped)."},
    },
}

SCAN_DATA = {
    "type": "object",
    "required": ["file", "architecture", "bundle", "selection", "hits", "total_hits", "bytes_scanned", "truncated",
                 "scan_counts", "skipped"],
    "properties": {
        "file": FILE,
        "architecture": ARCHITECTURE_INFO,
        "bundle": {
            "type": "object",
            "required": ["source", "commit"],
            "properties": {
                "source": {"type": "string", "description": "Where the bundled Ghidra patterns came from."},
                "commit": {"type": "string", "description": "The Ghidra commit the patterns were taken at."},
            },
        },
        "selection": SELECTION,
        "hits": dict(PAGE, properties={"items": {"type": "array", "items": HIT}},
                     description="The matches, paged: one per (pattern, start). The start address is where the "
                     "function would begin; the rule fields describe the live-view checks the plugin would then "
                     "apply."),
        "total_hits": {"type": "integer", "minimum": 0, "description": "Total matches found before paging."},
        "bytes_scanned": {"type": "integer", "minimum": 0, "description": "Bytes compared against patterns "
                          "(padding runs are skipped)."},
        "truncated": {"type": "boolean", "description": "True when the scan stopped at a work, hit or search cap "
                      "before it was complete."},
        "scan_counts": {"type": "array", "items": COUNT,
                        "description": "What the scan counted (padding bytes skipped, align rule not met, caps "
                        "reached, ...)."},
        "skipped": {"type": "array", "items": COUNT,
                    "description": "Patterns that were not searched, by reason (context the view cannot decode, no "
                    "usable anchor, index full, below the fixed-bits minimum)."},
    },
}

PATTERN = {
    "type": "object",
    "required": ["pid", "length", "mark", "fixed_bits", "post_fixed_bits", "align_mark", "align_mask",
                 "action_kind", "after", "validcode_min", "validcode_max", "requires_function", "contiguous",
                 "label", "noreturn", "thunk", "section", "contexts", "source", "line", "from_pair"],
    "properties": dict(
        _ACTION_PROPERTIES,
        pid={"type": "integer", "minimum": 0, "description": "The pattern's number in this file."},
        length={"type": "integer", "minimum": 0, "description": "Number of bytes in the pattern."},
        mark={"type": "integer", "minimum": 0, "description": "Byte offset within the pattern where the function "
              "starts."},
        fixed_bits={"type": "integer", "minimum": 0, "description": "Fixed (non-ditted) bits in the whole "
                    "pattern."},
        post_fixed_bits={"type": "integer", "minimum": 0, "description": "Fixed bits from the mark onward (the "
                         "post part of a pair)."},
        align_mark={"type": "integer", "minimum": 0, "description": "Byte offset the align rule is measured from "
                    "(0 when there is none)."},
        align_mask={"type": "integer", "minimum": 0, "description": "Low-bit mask the aligned address must clear "
                    "(0 when there is no align rule)."},
        contexts={"type": "array", "items": CONTEXT, "description": "The context registers the pattern sets."},
        source={"type": "string", "description": "The file the pattern (or its post sequence) was written in."},
        line={"type": "integer", "minimum": 0, "description": "The line in that file the pattern's data is on."},
        from_pair={"type": "boolean", "description": "True when the pattern came from a <patternpairs> expansion "
                   "rather than a plain <pattern>."},
    ),
}

PARSE_DATA = {
    "type": "object",
    "required": ["file", "patterns", "total_patterns", "stats"],
    "properties": {
        "file": {
            "type": "object",
            "required": ["name", "size", "format"],
            "properties": {
                "name": {"type": "string", "description": "Base name of the parsed pattern file."},
                "size": {"type": "integer", "minimum": 0, "description": "Size of the file in bytes."},
                "format": {"type": "string", "description": "Container format the loader detected (raw for a "
                           "text XML file)."},
            },
        },
        "patterns": dict(PAGE, properties={"items": {"type": "array", "items": PATTERN}},
                         description="The parsed patterns, paged: masked bytes reduced to their rules and "
                         "actions."),
        "total_patterns": {"type": "integer", "minimum": 0, "description": "Total patterns the file yielded "
                           "before paging."},
        "stats": {"type": "array", "items": COUNT,
                  "description": "What the loader counted (entries skipped, patterns below a bit threshold, "
                  "pre/post combinations too long, ...)."},
    },
}

# ---------------------------------------------------------------------------
# input schemas
# ---------------------------------------------------------------------------

ARCH_SCHEMA = {
    "type": "string",
    "pattern": "^[a-z0-9_-]{1,32}$",
    "description": "Binary Ninja architecture id of the code (x86, x86_64, armv7, thumb2, aarch64, the mips, ppc "
    "and rv* variants Binary Ninja ships). It selects which Ghidra patterns apply.",
}
PLATFORM_SCHEMA = {
    "type": "string",
    "minLength": 1,
    "maxLength": 128,
    "description": "Binary Ninja platform name (for example windows-x86_64 or linux-armv7). Only its compiler "
    "hint is used: a Windows or EFI platform selects the Windows patterns for x86 and AArch64.",
}
LANGUAGE_OVERRIDE_SCHEMA = {
    "type": "string",
    "pattern": "^[A-Za-z0-9:_. *-]{1,128}$",
    "description": "A Ghidra language id (processor:endian:size:variant) to use instead of the architecture "
    "mapping, for an architecture the plugin does not map. Required when arch is not one of the mapped ids.",
}
COMPILER_OVERRIDE_SCHEMA = {
    "type": "string",
    "pattern": "^[A-Za-z0-9:_. -]{1,64}$",
    "description": "A Ghidra compiler id (gcc, windows, default, ...) to use instead of the one chosen from the "
    "platform.",
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


class _Core:
    """The core modules a call uses, imported lazily through the contract (never at module import time)."""

    def __init__(self, ctx: CallContext) -> None:
        self.bundle = ctx.import_core(PLUGIN_ID, PACKAGE, "bundle")
        self.archmap = ctx.import_core(PLUGIN_ID, PACKAGE, "archmap")
        self.xmlsafe = ctx.import_core(PLUGIN_ID, PACKAGE, "xmlsafe")
        self.patterns = ctx.import_core(PLUGIN_ID, PACKAGE, "patterns")
        self.scan = ctx.import_core(PLUGIN_ID, PACKAGE, "scan")
        self.reader = ctx.import_core(PLUGIN_ID, PACKAGE, "reader")
        self.errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")


def _as_counts(pairs: Any) -> List[Dict[str, Any]]:
    """A core ``(reason, count)`` sequence as a sorted list of ``{reason, count}`` objects."""
    return [{"reason": str(reason), "count": int(count)} for reason, count in sorted(dict(pairs).items())]


def _contexts(contexts: Any) -> List[Dict[str, Any]]:
    return [{"name": str(name), "value": int(value)} for name, value in contexts]


def _action_fields(action: Any) -> Dict[str, Any]:
    """The rule fields of a pattern's strongest action, as documented by ``_ACTION_PROPERTIES``."""
    return {
        "action_kind": action.kind,
        "after": action.after,
        "validcode_min": int(action.validcode_min),
        "validcode_max": int(action.validcode_max),
        "requires_function": bool(action.requires_function),
        "contiguous": bool(action.contiguous),
        "label": action.label,
        "noreturn": bool(action.noreturn),
        "thunk": bool(action.thunk),
        "section": action.section,
    }


def _load_bundle(ctx: CallContext, core: _Core) -> Any:
    """The plugin's bundled Ghidra patterns, read through the bundle module's own loader (no file path leaves)."""
    module = core.bundle
    source = getattr(module, "__file__", None)
    loader = getattr(module, "__loader__", None)
    reader = getattr(loader, "get_data", None)
    if not isinstance(source, str) or not callable(reader):
        raise PluginUnavailableError(PLUGIN_ID, "its bundled pattern data cannot be located in the checkout")
    normalized = source.replace("\\", "/")
    marker = "/core/"
    cut = normalized.rfind(marker)
    if cut < 0:
        raise PluginUnavailableError(PLUGIN_ID, "its core package layout is unexpected; the pattern data was not "
                                     "found")
    data_path = normalized[:cut] + "/" + BUNDLE_PATH
    try:
        raw = reader(data_path)
    except OSError as exc:
        raise PluginUnavailableError(PLUGIN_ID, f"its bundled pattern data cannot be read ({exc})") from None
    try:
        return module.load_bundle(bytes(raw))
    except core.errors.ParseError as exc:
        raise PluginUnavailableError(PLUGIN_ID, f"its bundled pattern data is damaged ({exc})") from None


def _load_selected_patterns(ctx: CallContext, core: _Core, bundle: Any, target: Any) -> Tuple[List[Any], Any]:
    """Load every bundled pattern that applies to ``target`` (parse errors skip only their file)."""
    selection = core.bundle.pattern_texts(bundle, target.language, target.compiler)
    for warning in selection.warnings:
        ctx.warn(str(warning))
    budget = core.patterns.LoadBudget()
    loaded: List[Any] = []
    for path, text in selection.texts:
        ctx.check()
        try:
            node = core.xmlsafe.parse_xml(text, path, ctx.should_stop)
            result = core.patterns.load_pattern_list(node, path, budget, ctx.should_stop)
        except core.errors.AnalysisCancelled:
            ctx.check()
            raise
        except core.errors.ParseError as exc:
            ctx.warn(f"{path}: skipped ({exc})")
            continue
        loaded.extend(result.patterns)
        for warning in result.warnings:
            ctx.warn(str(warning))
    return loaded, selection


# ---------------------------------------------------------------------------
# func-patterns.scan
# ---------------------------------------------------------------------------


def _scan(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    binary = ctx.binary
    base = parse_address(args.get("base", 0), "base")
    if base + binary.size > MAX_ADDRESS + 1:
        raise InputError(f"base {hex_address(base)} plus the file size {binary.size} overruns the 64-bit address "
                         "space; pick a lower base")
    target = core.archmap.target_for(args["arch"], args.get("platform"), args.get("language_override", ""),
                                     args.get("compiler_override", ""))
    if target is None:
        raise InputError(f"Binary Ninja's {args['arch']} architecture is not mapped to a Ghidra language; pass "
                         "language_override (use func-patterns.list_architectures to see the mapped ones)")
    if binary.format in ("pe", "elf", "macho", "macho_fat"):
        ctx.warn(f"{binary.name} is a {binary.format} file; it is scanned as one flat image at the base, so "
                 "addresses are base plus file offsets, not mapped virtual addresses. Pass the code region bytes "
                 "and their base for mapped addresses.")
    bundle = _load_bundle(ctx, core)
    loaded, selection = _load_selected_patterns(ctx, core, bundle, target)
    skipped: Dict[str, int] = {}
    usable: List[Any] = []
    answers: Dict[Tuple[Tuple[str, int], ...], Tuple[Optional[str], Optional[str]]] = {}
    for pattern in loaded:
        if pattern.contexts not in answers:
            answers[pattern.contexts] = target.arch_for(pattern.contexts)
        arch, reason = answers[pattern.contexts]
        if arch is None:
            key = f"skipped: {reason}"
            skipped[key] = skipped.get(key, 0) + 1
        else:
            usable.append(pattern)
    index = core.scan.build_index(usable)
    for reason, count in index.skipped:
        skipped[reason] = skipped.get(reason, 0) + count
    reader = core.reader.ByteReader(binary.data, base)
    try:
        result = core.scan.scan([reader], index, should_cancel=ctx.should_stop)
    except core.errors.AnalysisCancelled:
        ctx.check()
        raise
    for warning in result.warnings:
        ctx.warn(str(warning))
    if result.truncated:
        ctx.mark_truncated("the scan stopped at a work, hit or search cap before it was complete")
    if not selection.texts:
        ctx.warn(f"no bundled pattern file applies to {target.language} with compiler {target.compiler}; there was "
                 "nothing to match")
    by_pid = {pattern.pid: pattern for pattern in usable}
    rows: List[Dict[str, Any]] = []
    for hit in result.hits:
        pattern = by_pid.get(hit.pid)
        if pattern is None or pattern.action is None:  # defensive: every searched pattern has an action
            continue
        rows.append(dict(
            _action_fields(pattern.action),
            pid=hit.pid,
            start=hex_address(hit.start),
            match_start=hex_address(hit.match_start),
            fixed_bits=int(pattern.fixed_bits),
            align_mark=int(pattern.align_mark),
            align_mask=int(pattern.align_mask),
            contexts=_contexts(pattern.contexts),
            source=str(pattern.source),
            line=int(pattern.line),
        ))
    page = ctx.page(rows, args["offset"], args["limit"])
    return {
        "file": {"name": binary.name, "size": binary.size, "format": binary.format, "base": hex_address(base)},
        "architecture": {
            "arch": target.arch,
            "language": target.language,
            "compiler": target.compiler,
            "language_from_setting": bool(target.language_from_setting),
            "has_arm_mode": bool(target.has_arm_mode),
        },
        "bundle": {"source": str(bundle.source), "commit": str(bundle.commit)},
        "selection": {
            "files": [path for path, _text in selection.texts],
            "compilers": [str(name) for name in selection.compilers],
            "matched": bool(selection.matched),
            "patterns_loaded": len(loaded),
            "patterns_usable": len(usable),
            "patterns_indexed": len(index.patterns),
        },
        "hits": page,
        "total_hits": len(result.hits),
        "bytes_scanned": int(result.bytes_scanned),
        "truncated": bool(result.truncated),
        "scan_counts": _as_counts(result.counts),
        "skipped": _as_counts(skipped),
    }


# ---------------------------------------------------------------------------
# func-patterns.parse_pattern_file
# ---------------------------------------------------------------------------


def _parse_pattern_file(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    binary = ctx.binary
    try:
        node = core.xmlsafe.parse_xml(binary.data, binary.name, ctx.should_stop)
        result = core.patterns.load_pattern_list(node, binary.name, core.patterns.LoadBudget(), ctx.should_stop)
    except core.errors.AnalysisCancelled:
        ctx.check()
        raise
    except core.errors.LimitError as exc:
        raise LimitExceededError(f"{binary.name} exceeds a pattern-file limit: {exc}") from None
    except core.errors.ParseError as exc:
        raise AnalysisError(f"{binary.name} is not a usable Ghidra/Patfind <patternlist> file: {exc}") from None
    for warning in result.warnings:
        ctx.warn(str(warning))
    rows = []
    for pattern in result.patterns:
        action = pattern.action
        if action is None:  # defensive: load_pattern_list only yields patterns with an action
            continue
        rows.append(dict(
            _action_fields(action),
            pid=pattern.pid,
            length=pattern.length,
            mark=int(pattern.mark),
            fixed_bits=int(pattern.fixed_bits),
            post_fixed_bits=int(pattern.post_fixed_bits),
            align_mark=int(pattern.align_mark),
            align_mask=int(pattern.align_mask),
            contexts=_contexts(pattern.contexts),
            source=str(pattern.source),
            line=int(pattern.line),
            from_pair=bool(pattern.from_pair),
        ))
    page = ctx.page(rows, args["offset"], args["limit"])
    return {
        "file": {"name": binary.name, "size": binary.size, "format": binary.format},
        "patterns": page,
        "total_patterns": len(rows),
        "stats": _as_counts(result.stats),
    }


# ---------------------------------------------------------------------------
# func-patterns.list_architectures
# ---------------------------------------------------------------------------


def _rules(rules: Any) -> List[Dict[str, Any]]:
    return [{"name": str(rule.name), "value": int(rule.value), "arch": rule.arch} for rule in rules]


def _list_architectures(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _Core(ctx)
    archmap = core.archmap
    architectures = [
        {
            "arch": str(entry.arch),
            "language": str(entry.language),
            "compiler_rule": str(entry.compiler_rule),
            "alignment": int(entry.alignment),
            "rules": _rules(entry.rules),
        }
        for entry in archmap.ARCHITECTURES
    ]
    resolved: Optional[Dict[str, Any]] = None
    arch = args.get("arch")
    if arch is not None:
        target = archmap.target_for(arch, args.get("platform"), args.get("language_override", ""),
                                    args.get("compiler_override", ""))
        if target is None:
            ctx.warn(f"{arch} is not mapped to a Ghidra language and no language_override was given; it cannot be "
                     "resolved")
            resolved = {"arch": str(arch), "found": False, "language": None, "compiler": None,
                        "language_from_setting": None, "has_arm_mode": None, "rules": None}
        else:
            resolved = {
                "arch": str(target.arch),
                "found": True,
                "language": str(target.language),
                "compiler": str(target.compiler),
                "language_from_setting": bool(target.language_from_setting),
                "has_arm_mode": bool(target.has_arm_mode),
                "rules": _rules(target.rules),
            }
    return {"architectures": architectures, "resolved": resolved}


# ---------------------------------------------------------------------------
# tool definitions
# ---------------------------------------------------------------------------

_OVERRIDES = {
    "platform": dict(PLATFORM_SCHEMA),
    "language_override": dict(LANGUAGE_OVERRIDE_SCHEMA),
    "compiler_override": dict(COMPILER_OVERRIDE_SCHEMA),
}

TOOLS = [
    define_tool(
        name="func-patterns.scan",
        title="Scan code bytes for Ghidra function-start patterns",
        description=(
            "Scan a file's bytes for function-start byte patterns of a chosen architecture, using the plugin's "
            "bundled Ghidra patterns, and return every raw match before any live-disassembler filtering. The file "
            "is mapped flat at base (default 0), so for raw firmware the hit addresses are virtual addresses and "
            "for an ELF or PE they are base plus file offsets. Each hit gives the function-start address, the "
            "match address and the pattern's declared rules (action_kind, after, validcode, label, noreturn, "
            "section, align, contexts); the validcode, after, section and coverage checks need a live Binary Ninja "
            "session and are not applied here, so treat the hits as a candidate set. Hits are paginated."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "arch": dict(ARCH_SCHEMA),
                "base": address_schema("Virtual address the first byte is mapped at (default 0). Added to every "
                                       "reported address."),
                **_OVERRIDES,
                "offset": offset_schema("Index of the first hit to return."),
                "limit": limit_schema(200, 2000, "Most hits to return (default 200)."),
            },
            ["path", "arch"],
        ),
        impl=_scan,
        data_schema=SCAN_DATA,
    ),
    define_tool(
        name="func-patterns.parse_pattern_file",
        title="Parse a Ghidra function-start pattern file",
        description=(
            "Parse a Ghidra/Patfind <patternlist> XML file into structured patterns: for each one the masked "
            "length, the function-start offset (mark), the fixed-bit counts, the align and setcontext rules, and "
            "the funcstart, possiblefuncstart or codeboundary action with its after, validcode, label, noreturn, "
            "thunk and section attributes, plus whether it came from a <patternpairs> expansion. Malformed entries "
            "are skipped and counted in stats. Patterns are paginated."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "offset": offset_schema("Index of the first pattern to return."),
                "limit": limit_schema(200, 2000, "Most patterns to return (default 200)."),
            },
            ["path"],
        ),
        impl=_parse_pattern_file,
        data_schema=PARSE_DATA,
    ),
    define_tool(
        name="func-patterns.list_architectures",
        title="List Ghidra pattern architectures and context rules",
        description=(
            "List the Binary Ninja architectures the plugin maps to Ghidra language and compiler ids, with each "
            "one's context rules (TMode for ARM/Thumb, ISA_MODE for MIPS) and instruction alignment, so a caller "
            "can pick the arch for func-patterns.scan. Pass arch (with an optional platform and language or "
            "compiler override) to also resolve one target: the language, compiler and context rules that scan "
            "would use, or found=false when the architecture is not mapped and no language_override was given."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "arch": dict(ARCH_SCHEMA, description="Resolve this architecture id as well as listing them all; "
                             "omit to only list."),
                **_OVERRIDES,
            },
            [],
        ),
        impl=_list_architectures,
        data_schema=LIST_DATA,
    ),
]
