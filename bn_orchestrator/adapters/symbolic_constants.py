"""Adapter for the symbolic-constants plugin (Symbolic Constants): two none tools and one raw_bytes tool.

The plugin shows an integer operand as the name a known constant gives it
(``0x80000002`` -> ``HKEY_LOCAL_MACHINE``).  Its pure core offers three things
that need no live Binary Ninja session, and this adapter exposes exactly those:

* ``symbolic-constants.lookup_value`` (``none``): the names one value can stand
  for, from the plugin's bundled offline set of Windows (win32metadata) and
  Linux (musl) ``#define`` and enumeration constants.  The adapter reads the
  packaged ``data/constants.json.gz`` through the imported core module's own
  loader (never a caller path), decodes it with ``core.corpus.load_bundled``,
  caches the resulting ``Corpus`` once per process, and ranks the matches with
  ``core.rank.candidates``.
* ``symbolic-constants.parse_number`` (``none``): one integer literal as
  written in C or a disassembly listing, parsed with
  ``core.values.parse_int_text`` and shown as its signed and unsigned views at
  each width.
* ``symbolic-constants.parse_header_defines`` (``raw_bytes``): the integer
  ``#define`` constants of a C header the caller supplies, from
  ``core.defines.parse_defines``.

Everything that needs a live view (naming an operand, the equates table,
creating or importing enumerations, context ranking from the surrounding call,
reading the view's own enumerations and type libraries) is left out: the core
exposes none of it, and the adapter never derives analysis from bytes.
"""

from __future__ import annotations

import threading
from typing import Any, Dict, List, Optional, Tuple

from ..errors import InputError, LimitExceededError, PluginUnavailableError
from .base import (
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    SAFE_INTEGER,
    CallContext,
    ToolResult,
    define_tool,
    limit_schema,
    object_schema,
    offset_schema,
)

PLUGIN_ID = "symbolic-constants"
PACKAGE = "symbolic_constants"

#: Integer widths the core works in (corpus.values.VALID_WIDTHS).
WIDTHS = (1, 2, 4, 8)
#: Operating systems a corpus family can carry (core.corpus.OSES); the bundled set uses windows and linux.
OSES = ("windows", "linux", "mac", "any")
#: Sources a corpus family can carry (core.corpus.SOURCES); lookup_value searches only the bundled source.
SOURCES = ("bundled", "view", "typelib", "header", "user")
#: Architecture tags of per-architecture Linux values (core.corpus.ARCH_TAGS); Windows constants carry none.
ARCH_TAGS = ("x86_64", "i386", "aarch64", "arm", "mips", "mips64", "powerpc", "powerpc64", "riscv64", "s390x",
             "loongarch64", "x64", "x86", "arm64")
#: Data models parse_header_defines evaluates a header under (core.defines.DATA_MODELS).
DATA_MODELS = ("ILP32", "LP64", "LLP64")
#: The complete fixed taxonomy of reasons a #define (or a line or comment) is skipped: the reason strings of
#: core.defines.SKIP_REASONS, in that order. Both unresolved_examples[].reason and the keys of the 'skipped'
#: map are drawn from this set; it is listed here in full so the schema accepts every reason the core can emit
#: and never falls behind the core's taxonomy by chance. A quiet reason (no value, reserved name,
#: function-like macro, not selected) counts in 'skipped' but gives no unresolved example.
SKIP_REASONS = (
    "line too long",
    "holds bytes that could not be decoded",
    "unterminated comment",
    "malformed #define",
    "no value",
    "reserved name",
    "function-like macro",
    "not selected by the prefixes",
    "uses # or ##",
    "variadic macro",
    "expression too long",
    "expansion too deep",
    "expansion too large",
    "unknown identifier",
    "not an integer",
    "floating point",
    "malformed number",
    "division by zero",
    "shift out of range",
    "out of range",
    "unsupported cast",
    "sizeof",
    "syntax error",
    "work limit reached",
    "name too long",
    "character constant depends on the character set",
    "depends on what the view does not decide (data model or plain char signedness)",
    "may be defined first in a line that could not be read",
)
#: Rank tiers a candidate can carry (core.rank.TIER_HINT 0 .. TIER_OTHER_OS 6); lookup_value, with only the
#: bundled corpus and no call context, uses 4 (the family's own operating system) and 6 (another one).
MAX_TIER = 6
#: core.defines.MAX_FILE: the largest header the core parses; larger raises its LimitError.
MAX_HEADER_BYTES = 16 * 1024 * 1024
#: Names ranked per lookup before filtering and paging; one value can have many (1 has well over a hundred),
#: far below the corpus size, so the sort stays cheap and a larger result is marked truncated.
MAX_SCAN = 20_000
#: Longest number text parse_number accepts (core.values.MAX_TEXT).
MAX_NUMBER_TEXT = 128

# ---------------------------------------------------------------------------
# the bundled corpus (read once per process through the core module's own loader)
# ---------------------------------------------------------------------------

_CORPUS_LOCK = threading.Lock()
#: The parsed bundled Corpus, keyed by the core ``corpus`` module it was built from (a reconfigured plugin
#: manager hands out a fresh module, so a stale corpus is never reused).
_CORPUS_CACHE: Dict[Any, Any] = {}


def _bundled_bytes(corpus_module: Any) -> bytes:
    """The bytes of ``symbolic_constants/data/constants.json.gz``, read through the core module's own loader.

    The core does no file I/O, so the adapter supplies the bytes: the data
    file sits next to the ``core`` package (``<pkg>/core/corpus.py`` ->
    ``<pkg>/data/constants.json.gz``), and the already-imported module's
    loader reads it (no caller path, no ``open`` in the adapter).
    """
    path = getattr(corpus_module, "__file__", None)
    loader = getattr(corpus_module, "__loader__", None)
    if not isinstance(path, str) or loader is None or not hasattr(loader, "get_data"):
        raise PluginUnavailableError(PLUGIN_ID, "the bundled constant corpus cannot be located in the checkout")
    cut = max(path.rfind("/"), path.rfind("\\"))
    sep = path[cut] if cut >= 0 else "/"
    core_dir = path[:cut]
    cut2 = max(core_dir.rfind("/"), core_dir.rfind("\\"))
    package_dir = core_dir[:cut2]
    data_path = sep.join([package_dir, "data", "constants.json.gz"])
    try:
        return loader.get_data(data_path)
    except OSError as exc:
        raise PluginUnavailableError(PLUGIN_ID, f"the bundled constant corpus could not be read: {exc}") from None


def _corpus(ctx: CallContext) -> Tuple[Any, Any]:
    """The ``corpus`` core module and the parsed bundled :class:`Corpus` (built once per process)."""
    corpus_module = ctx.import_core(PLUGIN_ID, PACKAGE, "corpus")
    cached = _CORPUS_CACHE.get(corpus_module)
    if cached is not None:
        return corpus_module, cached
    with ctx.hold(_CORPUS_LOCK):
        cached = _CORPUS_CACHE.get(corpus_module)
        if cached is None:
            raw = _bundled_bytes(corpus_module)
            try:
                cached = corpus_module.load_bundled(raw)
            except ValueError as exc:  # ParseError/LimitError: the shipped data is corrupt (a packaging defect)
                raise PluginUnavailableError(PLUGIN_ID, f"the bundled constant corpus is invalid: {exc}") from None
            _CORPUS_CACHE[corpus_module] = cached
    return corpus_module, cached


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------


def _signed_hex(value: int) -> str:
    """An integer as hexadecimal with its sign (``0x1f``, ``-0x1``); for values that overflow a JSON number."""
    return f"-{-value:#x}" if value < 0 else f"{value:#x}"


def _parse_value(values_module: Any, raw: Any) -> int:
    """A value argument (int or C/listing number text) as an int in the core's 64-bit range."""
    if isinstance(raw, bool):
        raise InputError("value must be an integer or a number string, not a boolean")
    if isinstance(raw, int):
        value = raw
    else:
        try:
            value = values_module.parse_int_text(raw)
        except ValueError as exc:  # core ParseError (a ValueError subclass): the caller's text is not a number
            raise InputError(f"value is not a number the core accepts: {exc}") from None
    if not values_module.in_range(value):
        raise InputError("value does not fit in 64 bits, signed or unsigned")
    return value


def _page_schema(item_schema: Dict[str, Any], description: str) -> Dict[str, Any]:
    """The schema of a ``ctx.page(...)`` result whose items match ``item_schema``."""
    return {
        "type": "object",
        "description": description,
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {
            "items": {"type": "array", "items": item_schema, "description": "The items on this page."},
            "total": {"type": "integer", "minimum": 0, "description": "Total items across all pages, after filtering."},
            "offset": {"type": "integer", "minimum": 0, "description": "Index of the first item returned."},
            "limit": {"type": "integer", "minimum": 1, "description": "The page size requested."},
            "returned": {"type": "integer", "minimum": 0, "description": "Items returned on this page."},
            "truncated": {"type": "boolean", "description": "True when items before or after this page exist."},
            "next_offset": {"type": ["integer", "null"], "minimum": 0,
                            "description": "Offset of the next page, or null when this is the last page."},
        },
    }


# ---------------------------------------------------------------------------
# lookup_value (none)
# ---------------------------------------------------------------------------

_FAMILY_SCHEMA = {
    "type": "object",
    "required": ["id", "name", "title", "os", "flags", "source"],
    "description": "The family the constant belongs to (a group of related names).",
    "properties": {
        "id": {"type": "string", "description": "Unique family id within the corpus, e.g. 'bundled:windows:HKEY'."},
        "name": {"type": "string", "description": "Short family name, e.g. 'HKEY', 'STATUS', 'O'."},
        "title": {"type": "string", "description": "Human-readable family title, e.g. 'Predefined registry keys'."},
        "os": {"enum": list(OSES),
               "description": "Operating system of the family: windows, linux, mac, or any. The bundled corpus "
               "holds only windows and linux families."},
        "flags": {"type": "boolean", "description": "True for a bit-flag family (its members are OR-combinable)."},
        "source": {"enum": list(SOURCES),
                   "description": "Where the family came from. lookup_value searches only the bundled source, so "
                   "this is always 'bundled' here; the other values (view, typelib, header, user) exist in the "
                   "core for sources that need a live Binary Ninja session, which this tool does not use."},
    },
}

_CANDIDATE_SCHEMA = {
    "type": "object",
    "required": ["name", "value", "family", "tier", "parts"],
    "description": "One name the queried value can stand for.",
    "properties": {
        "name": {"type": "string", "description": "The constant name (e.g. HKEY_LOCAL_MACHINE), or, for a flag "
                 "candidate, the OR of its member names joined with '|'."},
        "value": {"type": "string",
                  "description": "The candidate's value as an unsigned hex string at the lookup width (how it "
                  "appears in an operand of that width), e.g. '0x80000002'."},
        "family": _FAMILY_SCHEMA,
        "tier": {"type": "integer", "minimum": 0, "maximum": MAX_TIER,
                 "description": "Rank tier (lower ranks higher): 0 a family the surrounding call expects, 1 a "
                 "recently used family, 2 a view enumeration, 3 a type-library enumeration, 4 the bundled set of "
                 "the chosen operating system, 5 an imported header, 6 a bundled family of another operating "
                 "system. Without a live view and call context, lookup_value produces only 4 and 6."},
        "parts": {"type": "array", "items": {"type": "string"},
                  "description": "For a flag candidate, the member names its value decomposes into; empty for a "
                  "plain constant (the usual case: flag decomposition is off until a live view confirms the "
                  "rendering)."},
    },
}

_LOOKUP_DATA_SCHEMA = {
    "type": "object",
    "required": ["value", "width", "os", "arch", "candidates"],
    "properties": {
        "value": {"type": "string", "description": "The queried value as an unsigned hex string at the lookup "
                  "width, echoed back."},
        "width": {"enum": list(WIDTHS), "description": "The operand width in bytes used for matching."},
        "os": {"type": ["string", "null"],
               "description": "The operating system filter used (windows or linux), or null when none was given "
               "(all operating systems were searched)."},
        "arch": {"type": ["string", "null"],
                 "description": "The architecture tag used to admit per-architecture values, or null when none "
                 "was given (only architecture-independent values were included)."},
        "candidates": _page_schema(_CANDIDATE_SCHEMA, "The matching names in rank order (paged)."),
    },
}


def _lookup_value(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    corpus_module, corpus = _corpus(ctx)
    values_module = ctx.import_core(PLUGIN_ID, PACKAGE, "values")
    rank = ctx.import_core(PLUGIN_ID, PACKAGE, "rank")
    value = _parse_value(values_module, args["value"])
    width = args.get("width")
    if width is None:
        width = values_module.narrowest_width(value)
    os_arg = args.get("os")
    arch = args.get("arch")
    include_other = args["include_other_os"]
    if os_arg is None:  # no home operating system: include every one, or the result would be empty
        include_other = True
    found = rank.candidates(corpus, value, width, os_arg, arch, (), (), include_other, MAX_SCAN)
    if len(found) >= MAX_SCAN:
        ctx.mark_truncated(f"more than {MAX_SCAN} names matched; narrow the search with os, arch or name_contains")
    needle = args.get("name_contains")
    if needle is not None:
        found = rank.filter_candidates(found, needle)
    items = [
        {
            "name": rank.display_name(candidate),
            "value": values_module.format_value(candidate.value, width),
            "family": {
                "id": candidate.family.id,
                "name": candidate.family.name,
                "title": candidate.family.title,
                "os": candidate.family.os,
                "flags": bool(candidate.family.flags),
                "source": candidate.family.source,
            },
            "tier": candidate.tier,
            "parts": list(candidate.parts),
        }
        for candidate in found
    ]
    data = {
        "value": values_module.format_value(value, width),
        "width": width,
        "os": os_arg,
        "arch": arch,
        "candidates": ctx.page(items, args["offset"], args["limit"]),
    }
    return ToolResult(data)


# ---------------------------------------------------------------------------
# parse_number (none)
# ---------------------------------------------------------------------------

_WIDTH_VIEW_SCHEMA = {
    "type": "object",
    "required": ["signed", "unsigned", "fits"],
    "description": "The value seen at one width.",
    "properties": {
        "signed": {"type": "string", "description": "The two's-complement signed value at this width, as a decimal "
                   "string (e.g. '-1')."},
        "unsigned": {"type": "string", "description": "The value at this width as an unsigned hex string (e.g. "
                     "'0xff')."},
        "fits": {"type": "boolean", "description": "True when the value is representable in this width without "
                 "truncation, signed or unsigned."},
    },
}

_NUMBER_DATA_SCHEMA = {
    "type": "object",
    "required": ["text", "value", "hex", "requested_width", "widths"],
    "properties": {
        "text": {"type": "string", "description": "The input text, echoed back."},
        "value": {"type": "string", "description": "The exact parsed value as a decimal string (signed; may be "
                  "negative or exceed a JSON number)."},
        "hex": {"type": "string", "description": "The exact parsed value as hexadecimal with its sign (e.g. "
                "'-0x1', '0x80000002')."},
        "requested_width": {"type": ["integer", "null"], "enum": [1, 2, 4, 8, None],
                            "description": "The width argument, echoed back, or null when none was given. All four "
                            "widths are reported either way."},
        "widths": {
            "type": "object",
            "required": ["1", "2", "4", "8"],
            "additionalProperties": False,
            "description": "The signed and unsigned views of the value at each width in bytes.",
            "properties": {
                "1": _WIDTH_VIEW_SCHEMA,
                "2": _WIDTH_VIEW_SCHEMA,
                "4": _WIDTH_VIEW_SCHEMA,
                "8": _WIDTH_VIEW_SCHEMA,
            },
        },
    },
}


def _parse_number(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    values_module = ctx.import_core(PLUGIN_ID, PACKAGE, "values")
    text = args["text"]
    try:
        value = values_module.parse_int_text(text)
    except ValueError as exc:  # core ParseError: the text is not a number
        raise InputError(f"not a number: {exc}") from None
    widths = {
        str(width): {
            "signed": str(values_module.to_signed(value, width)),
            "unsigned": f"{values_module.to_unsigned(value, width):#x}",
            "fits": bool(values_module.fits(value, width)),
        }
        for width in WIDTHS
    }
    data = {
        "text": text,
        "value": str(value),
        "hex": values_module.format_value(value),
        "requested_width": args.get("width"),
        "widths": widths,
    }
    return ToolResult(data)


# ---------------------------------------------------------------------------
# parse_header_defines (raw_bytes)
# ---------------------------------------------------------------------------

_CONSTANT_SCHEMA = {
    "type": "object",
    "required": ["name", "value", "hex"],
    "description": "One integer #define constant.",
    "properties": {
        "name": {"type": "string", "description": "The macro name."},
        "value": {"type": "string", "description": "Its evaluated value as a decimal string (signed; may be "
                  "negative or exceed a JSON number)."},
        "hex": {"type": "string", "description": "Its evaluated value as hexadecimal with its sign."},
    },
}

_UNRESOLVED_SCHEMA = {
    "type": "object",
    "required": ["name", "reason"],
    "description": "A #define that was not imported and the reason.",
    "properties": {
        "name": {"type": "string", "description": "The macro name."},
        "reason": {"enum": list(SKIP_REASONS),
                   "description": "Why it was skipped (e.g. 'unknown identifier', 'not an integer', 'out of "
                   "range'), from the fixed taxonomy core.defines.SKIP_REASONS; the reasons seen on this header "
                   "are the keys of the 'skipped' map."},
    },
}

_DEFINES_DATA_SCHEMA = {
    "type": "object",
    "required": ["file", "data_model", "empty", "directives", "lines", "conflicts", "conflict_examples",
                 "unresolved_examples", "skipped", "families", "constants"],
    "properties": {
        "file": {
            "type": "object",
            "required": ["name", "size"],
            "description": "The analysed header file.",
            "properties": {
                "name": {"type": "string", "description": "Base name of the file."},
                "size": {"type": "integer", "minimum": 0, "description": "Size of the file in bytes."},
            },
        },
        "data_model": {"enum": list(DATA_MODELS),
                       "description": "The data model the header was evaluated under, echoed back."},
        "empty": {"type": "boolean", "description": "True when no integer #define constant was imported (the "
                  "'constants' total and the 'skipped' map say whether that is all there is)."},
        "directives": {"type": "integer", "minimum": 0,
                       "description": "Number of #define directives that name a macro (a name defined twice "
                       "counts twice)."},
        "lines": {"type": "integer", "minimum": 0, "description": "Number of physical lines read."},
        "conflicts": {"type": "integer", "minimum": 0,
                      "description": "Number of imported names that a later #define gives another value."},
        "conflict_examples": {"type": "array", "maxItems": 20, "items": {"type": "string"},
                              "description": "Up to 20 of the conflicting names."},
        "unresolved_examples": {"type": "array", "maxItems": 20, "items": _UNRESOLVED_SCHEMA,
                                "description": "Up to 20 examples of #defines that were not imported, with the "
                                "reason."},
        "skipped": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0},
                    "description": "How many definitions, lines or comments were skipped, per reason (reason text "
                    "-> count). Reasons are from a fixed set in the core; a reason such as 'function-like macro' "
                    "or 'reserved name' is expected, not an error."},
        "families": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0},
                     "description": "The imported constants grouped into families (family name -> number of "
                     "constants), by the part before the first underscore unless 'family' was given."},
        "constants": _page_schema(_CONSTANT_SCHEMA, "The imported integer constants, in definition order (paged)."),
    },
}


def _parse_header_defines(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    binary = ctx.binary  # loaded from args["path"] by the contract
    defines = ctx.import_core(PLUGIN_ID, PACKAGE, "defines")
    if binary.size > MAX_HEADER_BYTES:
        raise LimitExceededError(
            f"{binary.name} is {binary.size} bytes, more than the {MAX_HEADER_BYTES} bytes the core parses for a "
            "header",
            details={"size": binary.size, "max_bytes": MAX_HEADER_BYTES},
        )
    data_model = args["data_model"]
    options: Dict[str, Any] = {
        "prefixes": tuple(args.get("prefixes", ())),
        "keep_reserved": args["keep_reserved"],
        "stem": args["stem"],
    }
    if "family" in args:
        options["family"] = args["family"]
    try:
        result = defines.parse_defines(binary.data, data_model, should_cancel=ctx.should_stop, **options)
    except defines.AnalysisCancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        raise
    except defines.LimitError as exc:  # a hard cap of the core the input schema cannot bound
        raise LimitExceededError(f"{binary.name} exceeds a core limit: {exc}") from None
    constants = [{"name": name, "value": str(value), "hex": _signed_hex(value)} for name, value in result.constants]
    data = {
        "file": {"name": binary.name, "size": binary.size},
        "data_model": data_model,
        "empty": bool(result.empty),
        "directives": result.definitions,
        "lines": result.lines,
        "conflicts": result.conflicts,
        "conflict_examples": list(result.conflict_examples),
        "unresolved_examples": [{"name": name, "reason": reason} for name, reason in result.unresolved_examples],
        "skipped": {reason: count for reason, count in result.skipped.items()},
        "families": {family_id: len(members) for family_id, members in result.families.items()},
        "constants": ctx.page(constants, args["offset"], args["limit"]),
    }
    return ToolResult(data)


# ---------------------------------------------------------------------------
# tool definitions
# ---------------------------------------------------------------------------

_VALUE_SCHEMA = {
    "type": ["integer", "string"],
    "minimum": -SAFE_INTEGER,
    "maximum": SAFE_INTEGER,
    "pattern": r"^[-+]?[0-9A-Za-z]+$",
    "maxLength": MAX_NUMBER_TEXT,
    "description": "The integer value to name: a JSON integer (within +-(2**53-1)), or, for any 64-bit value, a "
    "number string as written in C or a listing (decimal, 0x hex, 0b binary, 0o or C octal, an h suffix, with an "
    "optional sign and C suffixes), e.g. \"0x80000002\" or \"-1\".",
}

TOOLS = [
    define_tool(
        name="symbolic-constants.lookup_value",
        title="List the named constants an integer value can stand for",
        description=(
            "List the names one integer value can stand for, from the plugin's bundled offline set of Windows "
            "(win32metadata) and Linux (musl) #define and enumeration constants. Matching is at the given width; "
            "an 8-byte value that is a sign- or zero-extended 32-bit number also matches 32-bit constants with "
            "that low half (so 0xffffffffc0000022 finds STATUS_ACCESS_DENIED). Results are ranked (see each "
            "candidate's tier) and paged; each gives the constant's family, value and any flag decomposition. "
            "Omit os to search every operating system; give windows or linux to rank that one first. Give arch to "
            "include values that hold only on that architecture (Linux per-architecture constants)."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "value": dict(_VALUE_SCHEMA),
                "width": {"enum": list(WIDTHS),
                          "description": "Operand width in bytes for matching; default: the narrowest of 4 and 8 "
                          "that the value fits in."},
                "os": {"enum": ["windows", "linux"],
                       "description": "Restrict to and rank first this operating system's families; omit to search "
                       "all (the bundled set holds windows and linux)."},
                "arch": {"enum": list(ARCH_TAGS),
                         "description": "Architecture tag used to admit per-architecture values (Linux values "
                         "differ by architecture; Windows values carry no tag). Omit for architecture-independent "
                         "values only."},
                "include_other_os": {"type": "boolean", "default": False,
                                     "description": "When os is given, also include families of other operating "
                                     "systems (ranked last). Ignored when os is omitted (all are searched)."},
                "name_contains": {"type": "string", "minLength": 1, "maxLength": 128,
                                  "description": "Keep only candidates whose name (or family name) contains this "
                                  "text, case-insensitively; matches at the start rank first."},
                "offset": offset_schema("Index of the first candidate to return."),
                "limit": limit_schema(100, 1000, "Most candidates to return (default 100)."),
            },
            ["value"],
        ),
        impl=_lookup_value,
        data_schema=_LOOKUP_DATA_SCHEMA,
    ),
    define_tool(
        name="symbolic-constants.parse_number",
        title="Parse an integer literal and show its signed and unsigned views",
        description=(
            "Parse one integer literal as written in C or a disassembly listing (an optional sign, then decimal, "
            "0x hex, 0b binary, 0o or C-style octal, or an h suffix, optionally with C suffixes such as u, l, ll, "
            "i64) and show, for each width of 1, 2, 4 and 8 bytes, its two's-complement signed value, its unsigned "
            "value in hex, and whether it fits in that width. The exact value is given as a decimal string and as "
            "signed hex (values may be negative or exceed a JSON number, so they are strings)."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "text": {"type": "string", "minLength": 1, "maxLength": MAX_NUMBER_TEXT,
                         "description": "The number text to parse, e.g. '0x80000002', '-1', '0755', '0b1010', "
                         "'80000002h', '123ull'."},
                "width": {"enum": list(WIDTHS),
                          "description": "Optional width in bytes, echoed back as requested_width; all four widths "
                          "are reported regardless."},
            },
            ["text"],
        ),
        impl=_parse_number,
        data_schema=_NUMBER_DATA_SCHEMA,
    ),
    define_tool(
        name="symbolic-constants.parse_header_defines",
        title="Extract the integer #define constants of a C header",
        description=(
            "Extract the integer #define constants of a C header file: it expands object- and function-like "
            "macros, evaluates C integer constant expressions and casts, and reports each name with its value, "
            "grouped into families (by the part before the first underscore unless 'family' is given). It also "
            "reports how many definitions were skipped and why (the 'skipped' map), the names defined again with "
            "another value (conflicts), and examples of unimported defines. Values are strings (a #define can be "
            "negative or exceed a JSON number). The constant list is paged. The header is evaluated under one data "
            "model (default LP64); pick the one that matches your target."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "data_model": {"enum": list(DATA_MODELS), "default": "LP64",
                               "description": "The target's data model: ILP32 (32-bit), LP64 (64-bit Unix) or "
                               "LLP64 (64-bit Windows). It sets the width of 'long' and pointers in casts. Default "
                               "LP64."},
                "prefixes": {"type": "array", "maxItems": 64, "items": {"type": "string", "minLength": 1,
                             "maxLength": 128},
                             "description": "Keep only names starting with one of these prefixes; omit for all."},
                "family": {"type": "string", "minLength": 1, "maxLength": 128,
                           "description": "Put every imported constant into one family of this name instead of "
                           "grouping by the part before the first underscore."},
                "stem": {"type": "string", "minLength": 1, "maxLength": 128, "default": "IMPORT",
                         "description": "Names the fallback family HEADER_<stem> for constants with no groupable "
                         "prefix (default IMPORT)."},
                "keep_reserved": {"type": "boolean", "default": False,
                                  "description": "Also import names reserved for the implementation (__x, _X); "
                                  "default false."},
                "offset": offset_schema("Index of the first constant to return."),
                "limit": limit_schema(200, 2000, "Most constants to return (default 200)."),
            },
            ["path"],
        ),
        impl=_parse_header_defines,
        data_schema=_DEFINES_DATA_SCHEMA,
    ),
]
