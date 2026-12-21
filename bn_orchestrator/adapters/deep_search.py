"""Adapter for the deep-search plugin (Deep Search): byte-pattern and listing-text search.

Four tools wrap the plugin's pure-stdlib core exactly as its Binary Ninja adapter drives it
(``deep_search.bn_adapter.run_byte_search`` / ``run_il_search``):

* ``deep-search.find_bytes`` (raw_bytes) -- the plugin's "Raw file" scope: the bytes of a file are
  scanned with ``core.scanner.scan`` for a pattern compiled by ``core.query.SearchQuery.compile``.
* ``deep-search.find_mapped_bytes`` (bn_analysis) -- the plugin's mapped-view scope: bytes that Binary
  Ninja shows at virtual addresses (supplied by the caller) are scanned the same way, with the supplied
  regions as the only readable ranges.
* ``deep-search.find_text`` (bn_analysis) -- the plugin's IL text search: disassembly, IL or Pseudo C
  lines supplied by the caller are matched with ``core.text_search.line_matcher``.
* ``deep-search.parse_pattern`` (none) -- compile a pattern and explain it, without searching.

Unlike the plugin, where a person can wait or restart Binary Ninja, the server refuses two inputs whose
work Python cannot interrupt (see "guards" below): regular expressions with an ambiguous repeat inside a
repeat, and XOR text strings whose alternatives certainly exceed the core's size limit.  Python's regex
engine also holds the GIL for a whole call, so every regex search is bounded per call (see "bounding every
call of the regex engine"): byte searches use smaller blocks, find_text searches the start of very long
lines, and an expression too costly for any useful buffer is refused.  Pages of matches are cut to fit the
response size limit (``truncated`` and ``next_offset`` say where to continue).
"""

from __future__ import annotations

import bisect
import json
import re
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from ..errors import InputError
from .base import (
    BN_ANALYSIS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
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

PLUGIN_ID = "deep-search"
PACKAGE = "deep_search"

# Mirrors of core constants (checked against the core by the tests).
KINDS = ("hex", "yara_hex", "regex", "string", "value")  # core.pattern.KINDS
STRING_VARIANTS = ("plain", "xor", "base64", "base64wide")  # core.pattern.STRING_VARIANTS
VALUE_WIDTHS = (1, 2, 4, 8)  # core.pattern.VALUE_WIDTHS
ENDIANS = ("little", "big", "both")  # core.pattern.ENDIANS
MATCH_MODES = ("substring", "word", "regex")  # core.text_search.MATCH_MODES
IL_LEVELS = ("disassembly", "llil", "mlil", "hlil", "pseudo_c", "llil_ssa", "mlil_ssa", "hlil_ssa")  # core.query
MAX_PATTERN_CHARS = 16384  # core.pattern.MAX_PATTERN_CHARS
MAX_ENCODING_TEXT = 256  # core.pattern.MAX_ENCODING_TEXT
MAX_QUERY_CHARS = 4096  # core.text_search.MAX_QUERY_CHARS
MAX_LINE_CHARS = 65536  # core.text_search.MAX_LINE_CHARS
MAX_FUNCTION_FILTER = 256  # core.query.MAX_FUNCTION_FILTER
MAX_GROUPS = 16  # core.matcher.MAX_GROUPS: capture groups kept per match

#: Most matches one search collects (core.scanner.DEFAULT_MAX_RESULTS); each match keeps up to 4 KiB.
MAX_RESULTS = 10_000
DEFAULT_RESULTS = 1000
#: find_mapped_bytes: regions per call and bytes per region (what a model can relay).
MAX_REGIONS = 256
MAX_REGION_BYTES = 4 * 1024 * 1024
#: find_text: lines and functions per call.
MAX_LINES = 100_000
MAX_FUNCTIONS = 50_000
#: Characters of a pattern description or a matching line put in the output.
MAX_SHOWN_CHARS = 2000
#: Preview length of matched bytes.
PREVIEW_BYTES = 64
#: Share of the response size limit a page of matches may fill.
PAGE_SHARE = 0.75
#: core.pattern.MAX_VARIANT_BYTES: total size of the alternatives a text string may expand to.
MAX_VARIANT_BYTES = 1 << 21

# Pattern options and the pattern kinds they apply to (as core.query.SearchQuery normalizes them).
_OPTION_KINDS: Dict[str, Tuple[str, ...]] = {
    "encoding": ("string",),
    "variant": ("string",),
    "xor_keys": ("string",),
    "null_terminated": ("string",),
    "ignore_case": ("string", "regex"),
    "width": ("value",),
    "endian": ("value",),
}

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
COUNT = {"type": "integer", "minimum": 0}
#: The output form of a byte preview (base.bytes_preview): the first PREVIEW_BYTES bytes as hex, the full
#: byte length and whether more bytes follow.
PREVIEW = {
    "type": "object",
    "required": ["hex", "size", "truncated"],
    "properties": {
        "hex": {"type": "string", "pattern": "^[0-9a-f]*$", "maxLength": 2 * PREVIEW_BYTES,
                "description": f"The first {PREVIEW_BYTES} bytes, lower-case hex, two digits per byte (even length)."},
        "size": {"type": "integer", "minimum": 0,
                 "description": "Full byte length (may exceed the preview)."},
        "truncated": {"type": "boolean",
                      "description": f"True when the value is longer than {PREVIEW_BYTES} bytes, so hex is a prefix."},
    },
}
#: An LLM-readable list of the loader container formats a file may have (bn_orchestrator.loader.FORMATS).
FILE_FORMATS = ["pe", "mz", "elf", "macho", "macho_fat", "raw", "empty"]


def _page_schema(item: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "type": "object",
        "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
        "properties": {"items": {"type": "array", "items": item}, "total": COUNT},
    }


PATTERN_INFO_SCHEMA = {
    "type": "object",
    "required": ["kind", "label", "canonical", "min_length", "max_length", "engine", "overlapping",
                 "variant_count", "capture_groups"],
    "properties": {
        "kind": {"enum": list(KINDS)},
        "label": {"type": "string"},
        "canonical": {"type": "string"},
        "min_length": {"type": "integer", "minimum": 1},
        "max_length": {"type": ["integer", "null"], "minimum": 1},
        "engine": {"enum": ["regex", "join", "exact"]},
        "overlapping": {"type": "boolean"},
        "variant_count": COUNT,
        "capture_groups": {"type": "array", "maxItems": MAX_GROUPS, "items": {"type": ["string", "null"]}},
    },
}

GROUP_SCHEMA = {
    "type": "object",
    "required": ["group", "name", "offset", "length", "bytes"],
    "properties": {
        "group": {"type": "integer", "minimum": 1, "description": "1-based capture-group number."},
        "name": {"type": ["string", "null"], "description": "Group name, or null for an unnamed group."},
        "offset": {"type": ["integer", "null"],
                   "description": "Byte offset of the group from the match start; null when the group did not "
                                  "participate. Negative when it lies before the match start (a lookbehind)."},
        "length": {"type": ["integer", "null"], "description": "Byte length of the captured group, or null."},
        "bytes": {**PREVIEW, "type": ["object", "null"],
                  "description": "Byte preview of the captured group, or null when it lies outside the kept match "
                                 "bytes (a lookbehind, or beyond the preview)."},
    },
}

_MATCH_FIELDS = {
    "length": {"type": "integer", "minimum": 1},
    "bytes": PREVIEW,
    "ascii": {"type": "string"},
    "complete": {"type": "boolean"},
    "variant": {"type": ["string", "null"]},
    "groups": {"type": "array", "maxItems": MAX_GROUPS, "items": GROUP_SCHEMA},
}
_MATCH_REQUIRED = ["length", "bytes", "ascii", "complete", "variant", "groups"]

FILE_MATCH_SCHEMA = {
    "type": "object",
    "required": ["file_offset"] + _MATCH_REQUIRED,
    "properties": dict(_MATCH_FIELDS, file_offset=COUNT),
}

MAPPED_MATCH_SCHEMA = {
    "type": "object",
    "required": ["address"] + _MATCH_REQUIRED,
    "properties": dict(_MATCH_FIELDS, address=HEX),
}

SCAN_SCHEMA = {
    "type": "object",
    "required": ["bytes_total", "bytes_scanned", "exact", "overlap", "max_results", "stopped_at_max_results"],
    "properties": {
        "bytes_total": COUNT,
        "bytes_scanned": COUNT,
        "exact": {"type": "boolean"},
        "overlap": COUNT,
        "max_results": {"type": "integer", "minimum": 1, "maximum": MAX_RESULTS},
        "stopped_at_max_results": {"type": "boolean"},
    },
}

FIND_BYTES_DATA = {
    "type": "object",
    "required": ["file", "pattern", "range", "scan", "matches"],
    "properties": {
        "file": {
            "type": "object",
            "required": ["name", "size", "format"],
            "properties": {
                "name": {"type": "string", "description": "File name of the searched file."},
                "size": dict(COUNT, description="File size in bytes."),
                "format": {"enum": FILE_FORMATS,
                           "description": "Container format the loader detected for the file."},
            },
        },
        "pattern": PATTERN_INFO_SCHEMA,
        "range": {"type": "object", "required": ["file_offset", "end_offset"],
                  "properties": {"file_offset": COUNT, "end_offset": COUNT}},
        "scan": SCAN_SCHEMA,
        "matches": _page_schema(FILE_MATCH_SCHEMA),
    },
}

FIND_MAPPED_DATA = {
    "type": "object",
    "required": ["regions", "pattern", "scan", "matches"],
    "properties": {
        "regions": {
            "type": "object",
            "required": ["supplied", "empty", "bytes", "ranges"],
            "properties": {
                "supplied": COUNT,
                "empty": COUNT,
                "bytes": COUNT,
                "ranges": {
                    "type": "array",
                    "maxItems": MAX_REGIONS,
                    "items": {"type": "object", "required": ["start", "end"],
                              "properties": {"start": HEX, "end": HEX}},
                },
            },
        },
        "pattern": PATTERN_INFO_SCHEMA,
        "scan": SCAN_SCHEMA,
        "matches": _page_schema(MAPPED_MATCH_SCHEMA),
    },
}

TEXT_HIT_SCHEMA = {
    "type": "object",
    "required": ["address", "text", "function"],
    "properties": {
        "address": HEX,
        "text": {"type": "string"},
        "function": {
            "type": ["object", "null"],
            "required": ["address", "name"],
            "properties": {"address": HEX, "name": {"type": ["string", "null"]}},
        },
    },
}

FIND_TEXT_DATA = {
    "type": "object",
    "required": ["query", "searched", "matches", "complete"],
    "properties": {
        "query": {
            "type": "object",
            "required": ["text", "label", "level", "match_mode", "case_sensitive", "function", "function_filter"],
            "properties": {
                "text": {"type": "string", "description": "The query text (or regular expression) as compiled."},
                "label": {"type": "string", "description": "Short human-readable label of the query."},
                "level": {"enum": list(IL_LEVELS), "description": "The IL listing level the lines were taken at."},
                "match_mode": {"enum": list(MATCH_MODES),
                               "description": "How the query matched: substring, whole word or regex."},
                "case_sensitive": {"type": "boolean", "description": "Whether matching was case-sensitive."},
                "function": NULLABLE_HEX,
                "function_filter": {"type": ["string", "null"],
                                    "description": "Function-name filter that was applied, or null for none."},
            },
        },
        "searched": {
            "type": "object",
            "required": ["lines_supplied", "lines_searched", "functions", "lines_without_function"],
            "properties": {"lines_supplied": COUNT, "lines_searched": COUNT, "functions": COUNT,
                           "lines_without_function": COUNT},
        },
        "matches": _page_schema(TEXT_HIT_SCHEMA),
        "complete": {"type": "boolean"},
    },
}

PARSE_PATTERN_DATA = {
    "type": "object",
    "required": ["pattern", "regex_source"],
    "properties": {"pattern": PATTERN_INFO_SCHEMA, "regex_source": {"type": "string"}},
}


# ---------------------------------------------------------------------------
# shared argument schemas
# ---------------------------------------------------------------------------

def _pattern_properties() -> Dict[str, Dict[str, Any]]:
    """The pattern arguments shared by the byte-search tools (options without defaults: see _compile)."""
    return {
        "pattern": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_PATTERN_CHARS,
            "description": (
                "The pattern text, read as `kind` says. hex: `4D 5A ?? 00`, nibble `4?`, bits `b0100????`, "
                "`\\x4D\\x5A`, `0x4D, 0x5A`, masked `48&F8`, trailing code mask `xx?x`. yara_hex: a YARA hex "
                "string with jumps [2-4], alternations ( 4D | 5A 90 ), ~ negation and comments. regex: a Python "
                "bytes regex (characters U+0000-U+00FF, `.` matches any byte). string: literal text. value: an "
                "integer such as 0x401000, 4198400 or -1."
            ),
        },
        "kind": {
            "type": "string",
            "enum": list(KINDS),
            "default": "hex",
            "description": "Pattern kind: hex (default), yara_hex, regex, string or value.",
        },
        "encoding": {
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_ENCODING_TEXT,
            "description": (
                "string only: text encodings, joined with + (default ascii). Named: ascii, utf8, utf16le, "
                "utf16be, utf32le, utf32be, latin1, cp1252; any stateless Python codec (cp932, cp037...) works."
            ),
        },
        "ignore_case": {
            "type": "boolean",
            "description": "string and regex only: ignore case (full Unicode case folding for strings). Default false.",
        },
        "overlapping": {
            "type": "boolean",
            "default": False,
            "description": "Report a match at every start position, even inside an earlier match (default false).",
        },
        "variant": {
            "type": "string",
            "enum": list(STRING_VARIANTS),
            "description": (
                "string only: plain (default), xor (every single-byte XOR key in xor_keys), base64, or "
                "base64wide (base64 text also as UTF-16LE)."
            ),
        },
        "xor_keys": {
            "type": "string",
            "minLength": 1,
            "maxLength": 40,
            "description": "string with variant xor only: one key or a range, such as 0x20 or 1-255 (default 1-255).",
        },
        "null_terminated": {
            "type": "boolean",
            "description": "string only: the text must be followed by a NUL character (default false).",
        },
        "width": {
            "type": "integer",
            "enum": list(VALUE_WIDTHS),
            "description": "value only: size of the stored integer in bytes, 1, 2, 4 or 8 (default 4).",
        },
        "endian": {
            "type": "string",
            "enum": list(ENDIANS),
            "description": "value only: byte order, little (default), big or both.",
        },
    }


def _search_properties(item: str, items: str) -> Dict[str, Dict[str, Any]]:
    return {
        "max_results": {
            "type": "integer",
            "minimum": 1,
            "maximum": MAX_RESULTS,
            "default": DEFAULT_RESULTS,
            "description": f"Most {items} the search collects before it stops (default {DEFAULT_RESULTS}, "
                           f"at most {MAX_RESULTS}); a search that stops there is marked truncated.",
        },
        "offset": offset_schema(f"Index of the first {item} to return (paging; default 0)."),
        "limit": limit_schema(100, 1000, f"Most {items} to return in this page (default 100, at most 1000)."),
    }


# ---------------------------------------------------------------------------
# core access and shared helpers
# ---------------------------------------------------------------------------

class _Cores:
    """The core modules one call uses (imported lazily, at call time)."""

    def __init__(self, ctx: CallContext, *modules: str) -> None:
        self.errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
        for module in modules:
            setattr(self, module, ctx.import_core(PLUGIN_ID, PACKAGE, module))


def _input_error(what: str, exc: Any) -> InputError:
    """An ``invalid_input`` error from a core ``ParseError`` (``what`` names the argument)."""
    message = getattr(exc, "message", None) or str(exc)
    position = getattr(exc, "position", None)
    details: Dict[str, Any] = {}
    if isinstance(position, int) and not isinstance(position, bool):
        details["position"] = position
        message = f"{message} (at character {position})"
    return InputError(f"{what} is invalid: {message}", details=details or None)


# ---------------------------------------------------------------------------
# guards against work the core cannot interrupt
# ---------------------------------------------------------------------------
#
# The core compiles a pattern and runs Python's regex engine without polling the call's deadline, so a
# few inputs would keep a worker thread busy long after the call timed out.  Two cheap checks refuse
# them before the core starts:
#
# * a regular expression with an ambiguous repeat inside a repeat (``(a+)+``, ``(a|aa)*``, ``(\w+\s?)*``)
#   backtracks exponentially on a run of bytes it almost matches; nothing can stop Python's regex
#   engine once it runs.  A repeat whose body is one variable single-character item next to a
#   mandatory character it cannot match (``([a-z]+\.)+``, ``("[^"]*")+``) is unambiguous and allowed,
#   as are atomic groups and possessive repeats;
# * a text string with the XOR variant whose alternatives certainly exceed the core's size limit
#   (MAX_VARIANT_BYTES): the core builds every alternative before it rejects them, which takes tens of
#   seconds for long texts.

_RE_PARSER: Any = getattr(re, "_parser", None) or getattr(re, "sre_parse", None)
_CATEGORY_ESCAPES = {
    "CATEGORY_DIGIT": r"\d", "CATEGORY_NOT_DIGIT": r"\D",
    "CATEGORY_SPACE": r"\s", "CATEGORY_NOT_SPACE": r"\S",
    "CATEGORY_WORD": r"\w", "CATEGORY_NOT_WORD": r"\W",
}
#: A set of characters: the code points below 256 it holds, and tokens describing the larger ones it may
#: hold (str patterns only): ``"*"`` (any), ``("d",)``/``("w",)``/``("s",)`` (Unicode digits, word
#: characters, whitespace), ``("!d",)``/``("!w",)``/``("!s",)`` (their complements), ``("c", code)`` (one
#: code point) and ``("r", low, high)`` (a range).
_CharSet = Tuple[FrozenSet[int], FrozenSet[Any]]
_ALL_SMALL = frozenset(range(256))
_ANY_LARGE = frozenset({"*"})
_NO_LARGE: FrozenSet[Any] = frozenset()
_SMALL_LETTERS = frozenset(value for value in range(256) if chr(value).isalpha())
_CATEGORY_TOKENS = {"d": r"\d", "w": r"\w", "s": r"\s"}
#: Pairs of categories without a common character.
_DISJOINT_CATEGORIES = (frozenset({"w", "s"}), frozenset({"d", "s"}))
#: Code points scanned for case variants (every cased letter lies below it).
_CASE_SCAN_LIMIT = 0x20000
#: Case classes of the code points that have case variants (built on first use, then replaced as a whole,
#: so concurrent calls never see a partial table).
_case_classes: Optional[Dict[int, FrozenSet[int]]] = None


def _op(name: str) -> Any:
    return getattr(_RE_PARSER, name, None)


def _build_case_classes() -> Dict[int, FrozenSet[int]]:
    """Join each character with the first character of its lower, upper and case-folded forms when ``re``
    matches one with the other while ignoring case (this also catches the Kelvin sign, the long s and the
    dotted and dotless i)."""
    parent: Dict[int, int] = {}

    def root(value: int) -> int:
        while parent.get(value, value) != value:
            value = parent[value]
        return value

    for value in range(_CASE_SCAN_LIMIT):
        char = chr(value)
        for other in (char.lower(), char.upper(), char.casefold()):
            if other and other[0] != char and re.fullmatch(re.escape(char), other[0], re.IGNORECASE):
                low, high = sorted((root(value), root(ord(other[0]))))
                if low != high:
                    parent[high] = low
    groups: Dict[int, set] = {}
    for value in parent:
        groups.setdefault(root(value), {root(value)}).add(value)
    table: Dict[int, FrozenSet[int]] = {}
    for members in groups.values():
        frozen = frozenset(members)
        for value in members:
            table[value] = frozen
    return table


def _case_class(code: int) -> FrozenSet[int]:
    """The code points ``re`` treats as ``code`` when case is ignored (``code`` included)."""
    global _case_classes
    table = _case_classes
    if table is None:
        table = _case_classes = _build_case_classes()
    return table.get(code, frozenset((code,)))


def _case_variants(values: FrozenSet[int], is_bytes: bool) -> _CharSet:
    """``values`` (code points below 256) with their case variants (bytes: ASCII letters only).

    Unicode case folding links some Latin-1 letters to larger ones (k and the Kelvin sign, s and the long s).
    """
    result = set(values)
    large = set()
    for value in values:
        char = chr(value)
        if is_bytes:
            if char.isascii() and char.isalpha():
                result.update((ord(char.lower()), ord(char.upper())))
            continue
        for other in _case_class(value):
            if other < 256:
                result.add(other)
            else:
                large.add(("c", other))
    return frozenset(result), frozenset(large)


def _category(name: str, is_bytes: bool) -> Optional[_CharSet]:
    escape = _CATEGORY_ESCAPES.get(name)
    if escape is None:
        return None
    if is_bytes:
        regex = re.compile(escape.encode("ascii"))
        return frozenset(value for value in range(256) if regex.match(bytes((value,)))), _NO_LARGE
    regex_text = re.compile(escape)
    small = frozenset(value for value in range(256) if regex_text.match(chr(value)))
    token = escape[1] if escape[1].islower() else "!" + escape[1].lower()
    return small, frozenset({(token,)})


def _large_literal(code: int, icase: bool) -> _CharSet:
    """A code point above 255 (with its case variants)."""
    codes = _case_class(code) if icase else frozenset((code,))
    return (frozenset(other for other in codes if other < 256),
            frozenset(("c", other) for other in codes if other >= 256))


def _char_set(op: Any, av: Any, icase: bool, is_bytes: bool) -> Optional[_CharSet]:
    """The characters a single-character item matches, or ``None`` when it is not one."""
    any_large = _NO_LARGE if is_bytes else _ANY_LARGE
    if op is _op("ANY"):
        return _ALL_SMALL, any_large
    if op is _op("LITERAL") or op is _op("NOT_LITERAL"):
        found = _large_literal(av, icase) if av >= 256 else (frozenset((av,)), _NO_LARGE)
        if op is _op("NOT_LITERAL"):
            excluded = _case_variants(found[0], is_bytes)[0] if icase else found[0]
            return _ALL_SMALL - excluded, any_large
        small, large = found
    elif op is _op("IN"):
        values: set = set()
        tokens: set = set()
        negate = False
        for item_op, item_av in av:
            if item_op is _op("NEGATE"):
                negate = True
            elif item_op is _op("LITERAL"):
                found = _large_literal(item_av, icase) if item_av >= 256 else (frozenset((item_av,)), _NO_LARGE)
                values.update(found[0])
                tokens.update(found[1])
            elif item_op is _op("RANGE"):
                low, high = item_av
                values.update(range(low, min(high, 255) + 1))
                if high > 255:
                    tokens.add(("r", max(low, 256), high))
                    if icase:  # a large range can hold case variants of small and large letters
                        values.update(_SMALL_LETTERS)
                        tokens.add(("w",))
            elif item_op is _op("CATEGORY"):
                found = _category(getattr(item_av, "name", str(item_av)), is_bytes)
                if found is None:
                    return None
                values.update(found[0])
                tokens.update(found[1])
            else:
                return None
        if negate:
            excluded = _case_variants(frozenset(values), is_bytes)[0] if icase else frozenset(values)
            return _ALL_SMALL - excluded, any_large
        small, large = frozenset(values), frozenset(tokens)
    else:
        return None
    if icase:
        small, folded = _case_variants(small, is_bytes)
        large = large | folded
    return small, large


def _tokens_overlap(first: Any, second: Any) -> bool:
    if first == "*" or second == "*":
        return True
    if second[0] == "c" and first[0] != "c":
        first, second = second, first
    if first[0] == "c":
        code = first[1]
        if second[0] == "c":
            return code == second[1]
        if second[0] == "r":
            return second[1] <= code <= second[2]
        negated = second[0].startswith("!")
        inside = re.match(_CATEGORY_TOKENS[second[0].lstrip("!")], chr(code)) is not None
        return inside != negated
    if first[0] == "r" and second[0] == "r":
        return first[1] <= second[2] and second[1] <= first[2]
    if first[0] == "r" or second[0] == "r":
        return True  # a range and a category: assume they share a character
    one, two = first[0], second[0]
    if one.startswith("!") and two.startswith("!"):
        return True
    if one.startswith("!") or two.startswith("!"):
        negated, positive = (one[1:], two) if one.startswith("!") else (two[1:], one)
        return not (positive == negated or (positive == "d" and negated == "w"))  # disjoint when positive <= negated
    return frozenset({one, two}) not in _DISJOINT_CATEGORIES


def _disjoint(first: _CharSet, second: _CharSet) -> bool:
    if first[0] & second[0]:
        return False
    return not any(_tokens_overlap(one, two) for one in first[1] for two in second[1])


def _local_icase(av: Any, icase: bool) -> bool:
    """Whether a ``SUBPATTERN``'s body ignores case (its inline flags may change it)."""
    if av[1] & re.IGNORECASE:
        return True
    if av[2] & re.IGNORECASE:
        return False
    return icase


def _flatten(items: Sequence[Any], icase: bool) -> List[Tuple[Any, Any, bool]]:
    """``(op, av, icase)`` of a sequence with plain groups opened."""
    result: List[Tuple[Any, Any, bool]] = []
    for op, av in items:
        if op is _op("SUBPATTERN"):
            result.extend(_flatten(av[3], _local_icase(av, icase)))
        else:
            result.append((op, av, icase))
    return result


def _single_char_repeat(op: Any, av: Any, icase: bool, is_bytes: bool) -> Optional[Tuple[_CharSet, bool]]:
    """``(characters, variable)`` of a repeat of one single-character item, or of a branch whose options
    are each empty or one single-character item; ``None`` for anything else."""
    if op is _op("MAX_REPEAT") or op is _op("MIN_REPEAT"):
        low, high, body = av
        inner = _flatten(body, icase)
        if len(inner) != 1:
            return None
        found = _char_set(inner[0][0], inner[0][1], inner[0][2], is_bytes)
        return None if found is None else (found, low != high)
    if op is _op("BRANCH"):
        small: FrozenSet[int] = frozenset()
        large: FrozenSet[Any] = _NO_LARGE
        empty = False
        for option in av[1]:
            inner = _flatten(option, icase)
            if not inner:
                empty = True
                continue
            if len(inner) != 1:
                return None
            found = _char_set(inner[0][0], inner[0][1], inner[0][2], is_bytes)
            if found is None:
                return None
            small, large = small | found[0], large | found[1]
        return (small, large), empty
    return None


def _variable_items(items: Sequence[Any], icase: bool, is_bytes: bool) -> List[Tuple[Any, Any, bool]]:
    """The constructs of ``items`` that can match more than one way (atomic parts excluded)."""
    found: List[Tuple[Any, Any, bool]] = []
    for op, av in items:
        if op is _op("MAX_REPEAT") or op is _op("MIN_REPEAT"):
            if av[0] != av[1]:
                found.append((op, av, icase))
            found.extend(_variable_items(av[2], icase, is_bytes))
        elif op is _op("SUBPATTERN"):
            found.extend(_variable_items(av[3], _local_icase(av, icase), is_bytes))
        elif op is _op("BRANCH"):
            if _ambiguous_branch(av[1], icase, is_bytes):
                found.append((op, av, icase))
            for option in av[1]:
                found.extend(_variable_items(option, icase, is_bytes))
        elif op is _op("GROUPREF") or op is _op("GROUPREF_EXISTS"):
            found.append((op, av, icase))
    return found


def _first_chars(items: Sequence[Any], icase: bool, is_bytes: bool) -> Optional[_CharSet]:
    """The characters a sequence can start with when its first item is one mandatory character."""
    flat = _flatten(items, icase)
    if not flat:
        return None
    op, av, local = flat[0]
    if op is _op("MAX_REPEAT") or op is _op("MIN_REPEAT"):
        repeated = _single_char_repeat(op, av, local, is_bytes)
        return repeated[0] if repeated is not None and av[0] >= 1 else None
    return _char_set(op, av, local, is_bytes)


def _ambiguous_branch(options: Sequence[Any], icase: bool, is_bytes: bool) -> bool:
    starts = [_first_chars(option, icase, is_bytes) for option in options]
    if any(start is None for start in starts):
        return True
    return any(not _disjoint(starts[i], starts[j]) for i in range(len(starts)) for j in range(i + 1, len(starts)))


def _unambiguous_body(body: Sequence[Any], icase: bool, is_bytes: bool) -> bool:
    """True when a repeated body cannot split a run of characters between its iterations in several ways.

    That holds when nothing in it can match more than one way, or when it is one variable single-character
    item plus at least one mandatory character, every other item being one character that the variable
    item cannot match: then the variable item must take exactly the run of its characters.
    """
    variable = _variable_items(body, icase, is_bytes)
    if not variable:
        return True
    if len(variable) != 1:
        return False
    repeated = None
    fixed: List[_CharSet] = []
    mandatory = False
    for op, av, local in _flatten(body, icase):
        single = _single_char_repeat(op, av, local, is_bytes)
        if single is not None and single[1]:
            if repeated is not None:  # pragma: no cover - two variable items were counted above
                return False
            repeated = single[0]
        elif single is not None:  # a fixed count of one character (or a branch of single characters)
            fixed.append(single[0])
            mandatory = mandatory or op is _op("BRANCH") or av[0] >= 1
        elif op is _op("AT"):
            continue  # zero-width
        else:
            chars = _char_set(op, av, local, is_bytes)
            if chars is None:
                return False
            fixed.append(chars)
            mandatory = True
    return repeated is not None and mandatory and all(_disjoint(repeated, chars) for chars in fixed)


def _exponential_repeat(items: Sequence[Any], icase: bool, is_bytes: bool) -> bool:
    for op, av in items:
        if op is _op("MAX_REPEAT") or op is _op("MIN_REPEAT"):
            if av[1] > 1 and not _unambiguous_body(av[2], icase, is_bytes):
                return True
            if _exponential_repeat(av[2], icase, is_bytes):
                return True
        elif op is _op("POSSESSIVE_REPEAT"):
            if _exponential_repeat(av[2], icase, is_bytes):
                return True
        elif op is _op("SUBPATTERN"):
            if _exponential_repeat(av[3], _local_icase(av, icase), is_bytes):
                return True
        elif op is _op("ATOMIC_GROUP"):
            if _exponential_repeat(av, icase, is_bytes):
                return True
        elif op is _op("BRANCH"):
            if any(_exponential_repeat(option, icase, is_bytes) for option in av[1]):
                return True
        elif op is _op("ASSERT") or op is _op("ASSERT_NOT"):
            if _exponential_repeat(av[1], icase, is_bytes):
                return True
        elif op is _op("GROUPREF_EXISTS"):
            if any(_exponential_repeat(branch, icase, is_bytes) for branch in av[1:] if branch is not None):
                return True
    return False


def exponential_regex(source: Any, flags: int) -> bool:
    """True when the regex (``str`` or ``bytes`` source) has an ambiguous repeat inside a repeat.

    Any failure of the private standard-library parser means "not detected" (``False``): the core
    reports invalid expressions itself.
    """
    if _RE_PARSER is None:  # pragma: no cover - every supported Python has it
        return False
    try:
        tree = _RE_PARSER.parse(source, flags)
        icase = bool(tree.state.flags & re.IGNORECASE)
        return _exponential_repeat(tree.data, icase, isinstance(source, bytes))
    except Exception:  # pragma: no cover - the core compiled this expression already
        return False


_EXPONENTIAL_MESSAGE = (
    "has a repeat inside a repeat that can split the same characters in many ways ({example}), which "
    "takes exponential time on data that almost matches, and the regex engine cannot be interrupted. Make "
    "the inner part unambiguous (for example ([a-z]+\\.)+ is fine), give it a fixed length, or use an "
    "atomic group (?>...) or a possessive repeat such as a++ (Python 3.11+)"
)


def _refuse_exponential(source: Any, flags: int, what: str, example: str) -> None:
    if exponential_regex(source, flags):
        raise InputError(f"{what} is invalid: the regular expression " + _EXPONENTIAL_MESSAGE.format(example=example))


# ---------------------------------------------------------------------------
# bounding every call of the regex engine
# ---------------------------------------------------------------------------
#
# Python's regex engine holds the GIL for a whole search call and nothing interrupts it, so one long call
# freezes the entire server -- its event loop included, so not even the hard time limit can fire.  Beyond the
# exponential repeats refused above, any repeat followed by more pattern rescans the rest of the searched
# text from every start position: ``[\x20-\x7e]{8,}\x00`` over a 256 KiB run of letters held the GIL for
# 42 s, ``.*X`` for 13 s, and two such repeats in a row (``a.*.*X``) for hours.
#
# ``regex_step_estimate`` bounds the backtracking work of one start position from the parsed expression (a
# repeat followed by more pattern multiplies the work of what follows by the number of lengths it can take).
# A whole engine call costs that times its start positions, less what the starts provably share: a repeat of
# one character set right after a mandatory character outside the set reads a run no other start reads
# (``call\s+\w+``: linear, whereas ``[a-z]+\.dll`` rescans a run of letters from each letter), and a repeat
# followed only by parts that cannot fail ends the match as the last one does.  Elsewhere the model stays
# conservative: an expression it cannot prove cheap is searched in smaller pieces.
# The searches then hand the engine buffers small enough that no single call exceeds REGEX_STEP_BUDGET:
# find_bytes and find_mapped_bytes scan in smaller blocks (an unbounded match must then end within a smaller
# overlap after its block, which the scan notes say), find_text searches the first characters of very long
# lines.  An expression too costly even for the smallest useful buffer is refused.

#: Steps of the backtracking model one regex engine call on bytes may take (about 0.1 s of GIL time).
REGEX_STEP_BUDGET = 200_000_000
#: Steps one failed attempt of the rest of the expression counts when a repeat gives back a character and what
#: follows is not a plain literal.  The engine skips such attempts cheaply only before a case-sensitive literal;
#: before anything else (a character class, a group, an anchor, a case-insensitive letter) each one is a full
#: match attempt, measured at about six times a step of the scan (``\w*\s`` against ``\w*X``).
BACKTRACK_COST = 6
#: The same for find_text lines: case-insensitive Unicode matching is several times slower per step.
REGEX_LINE_STEP_BUDGET = 50_000_000
#: Smallest block (and unbounded-match overlap) a byte search is given before its regex is refused.
MIN_SCAN_BLOCK = 1024
#: Shortest line prefix find_text may be limited to before its regex is refused.
MIN_LINE_SEARCH = 256
DEFAULT_CHUNK_SIZE = 1 << 20  # core.scanner.DEFAULT_CHUNK_SIZE
DEFAULT_UNBOUNDED_OVERLAP = 1 << 16  # core.scanner.DEFAULT_UNBOUNDED_OVERLAP
MAX_OVERLAP = 1 << 24  # core.scanner.MAX_OVERLAP
SEARCH_WINDOW = 1 << 16  # core.matcher.SEARCH_WINDOW: start positions one windowed regex call covers
_STEP_CAP = 1 << 62
#: Parts of a regex the step model evaluates before it gives up (a 16384-character pattern needs far fewer).
_MAX_MODEL_EVALUATIONS = 200_000
_COSTLY_MESSAGE = (
    "is too costly to search: a repeat followed by more pattern makes Python's regex engine rescan the text from "
    "every start position ({detail}), and the engine cannot be interrupted. Bound the repeats ({{8,256}} instead "
    "of + or *), give them a fixed length, or make what follows them unable to match their characters"
)


def _cap(value: int) -> int:
    return value if value < _STEP_CAP else _STEP_CAP


_LOOKING_OPS = ("ASSERT", "ASSERT_NOT", "GROUPREF", "GROUPREF_EXISTS")


def _reads_ahead(items: Any) -> bool:
    """True when a part of a regex has a lookaround or a backreference: work beyond what it consumes."""
    stack = [items]
    while stack:
        for op, av in stack.pop():
            if any(op is _op(name) for name in _LOOKING_OPS):
                return True
            if op is _op("MAX_REPEAT") or op is _op("MIN_REPEAT") or op is _op("POSSESSIVE_REPEAT"):
                stack.append(av[2])
            elif op is _op("SUBPATTERN"):
                stack.append(av[3])
            elif op is _op("ATOMIC_GROUP"):
                stack.append(av)
            elif op is _op("BRANCH"):
                stack.extend(av[1])
    return False


def _widths(items: Any) -> Tuple[int, Optional[int]]:
    """``(shortest, longest)`` match of a parsed part (``longest`` is None when unknown or unbounded)."""
    try:
        low, high = items.getwidth()
        low, high = max(0, int(low)), int(high)
    except Exception:  # pragma: no cover - every parsed part has a width
        return 0, None
    return low, (high if high < getattr(_RE_PARSER, "MAXREPEAT", 1 << 32) - 1 else None)


def _never_fails(op: Any, av: Any) -> bool:
    """True for a repeat that may match nothing (``*``, ``?``, ``{0,n}``): it matches at its first attempt."""
    return (op is _op("MAX_REPEAT") or op is _op("MIN_REPEAT") or op is _op("POSSESSIVE_REPEAT")) and av[0] == 0


_GROUP_MARK = object()


def _marked(items: Sequence[Any], icase: bool, out: List[Any]) -> List[Any]:
    """``_flatten``'s items, with a marker wherever the compiled expression records a group boundary."""
    for op, av in items:
        if op is _op("SUBPATTERN"):
            if av[0]:
                out.append(_GROUP_MARK)
            _marked(av[3], _local_icase(av, icase), out)
            if av[0]:
                out.append(_GROUP_MARK)
        else:
            out.append((op, av, icase))
    return out


def _backtrack_costs(items: Sequence[Any], icase: bool) -> List[int]:
    """For each item of ``_flatten(items, icase)``: what one failed attempt of what follows it costs when a repeat
    there gives back a character -- 1 before a case-sensitive literal (the engine skips to the positions where it
    occurs), else :data:`BACKTRACK_COST`."""
    events = _marked(items, icase, [])
    costs = []
    for index, event in enumerate(events):
        if event is _GROUP_MARK:
            continue
        following = events[index + 1] if index + 1 < len(events) else None
        literal = following is not None and following is not _GROUP_MARK and following[0] is _op("LITERAL") \
            and not following[2]
        costs.append(1 if literal else BACKTRACK_COST)
    return costs


class _StepModel:
    """Backtracking work of a parsed regex at one start position, with at most ``length`` characters after it.

    Each construct is described by ``(ways, cost)``: how many different ways it can match at one position
    (each one a separate attempt of everything after it) and the steps it takes to try them all.  A sequence
    costs ``sum(cost_i * ways_1 * ... * ways_(i-1))``, with two refinements that keep common expressions
    linear: a repeat of one character set followed by a character it cannot match has one surviving way (each
    shorter run fails at once on that character), and a repeated part that reads no further than it consumes
    works on disjoint stretches of the text, so all its iterations cost about as much as one iteration over the
    whole text plus a constant each.  ``trailing`` marks a construct after which the whole expression has
    matched in a non-overlapping search -- the last one, or one followed only by parts that cannot fail (such
    as ``\\d*`` or ``={0,2}``): its first match ends the match and the search skips what it consumed.
    ``amortized`` holds the repeats (ids of their parsed arguments, see :func:`_amortized_repeats`) whose reading
    of the text is shared by all start positions; each costs a constant per start here, and the caller adds
    their shared work once per engine call.
    """

    def __init__(self, is_bytes: bool, overlapping: bool, group_widths: Sequence[Any] = (),
                 amortized: FrozenSet[int] = frozenset()) -> None:
        self.is_bytes = is_bytes
        self.overlapping = overlapping
        self.unbounded = getattr(_RE_PARSER, "MAXREPEAT", None)
        self.group_widths = list(group_widths)
        self.amortized = amortized
        # each part is evaluated at a few lengths only; without the memo nested repeats would double the work
        # at every level
        self.memo: Dict[Tuple[int, int, bool, bool], Tuple[int, int]] = {}
        self.evaluations = 0

    def sequence(self, items: Any, length: int, icase: bool, trailing: bool) -> Tuple[int, int]:
        key = (id(items), length, icase, trailing)
        known = self.memo.get(key)
        if known is not None:
            return known
        self.evaluations += 1
        if self.evaluations > _MAX_MODEL_EVALUATIONS:
            raise OverflowError("the regex is too complex to estimate")
        data = _flatten(items, icase)
        # final[i]: everything after item i never fails, so the expression has matched once item i has
        final = [True] * len(data)
        for index in range(len(data) - 2, -1, -1):
            following = data[index + 1]
            final[index] = final[index + 1] and _never_fails(following[0], following[1])
        backtrack: Optional[List[int]] = None
        ways, cost = 1, 0
        for index, (op, av, local) in enumerate(data):
            item_ways, item_cost = self.item(op, av, length, local, trailing and final[index])
            cost = _cap(cost + ways * item_cost)
            if item_ways > 1 and index + 1 < len(data) and self.stops(op, av, local, data[index + 1 :]):
                # every shorter run fails at once on the next character -- an attempt each
                backtrack = backtrack or _backtrack_costs(items, icase)
                cost = _cap(cost + ways * (item_ways - 1) * backtrack[index])
                item_ways = 1
            ways = _cap(ways * item_ways)
        result = self.memo[key] = (ways, max(1, cost))
        return result

    def stops(self, op: Any, av: Any, icase: bool, rest: Sequence[Tuple[Any, Any, bool]]) -> bool:
        """True when ``op`` repeats one character set and ``rest`` must start with a character outside it.

        Only a repeat qualifies: its ways have different lengths, so all but the longest run end on a
        character of the set.  (The ways of a branch of single characters all have the same length.)
        """
        if not (op is _op("MAX_REPEAT") or op is _op("MIN_REPEAT")):
            return False
        repeated = _single_char_repeat(op, av, icase, self.is_bytes)
        if repeated is None:
            return False
        first = self.first_set(rest)
        return first is not None and _disjoint(repeated[0], first)

    def first_set(self, rest: Sequence[Tuple[Any, Any, bool]]) -> Optional[_CharSet]:
        """Every character ``rest`` can start with, looking through optional repeats of one character set and
        anchors; ``None`` when that is unknown or ``rest`` can match nothing at all."""
        small: FrozenSet[int] = frozenset()
        large: FrozenSet[Any] = _NO_LARGE
        for op, av, local in rest:
            if op is _op("AT"):
                continue  # zero width: the next item supplies the first character
            single = _single_char_repeat(op, av, local, self.is_bytes)
            if single is not None and (op is _op("MAX_REPEAT") or op is _op("MIN_REPEAT")):
                small, large = small | single[0][0], large | single[0][1]
                if av[0] >= 1:
                    return small, large
                continue  # an optional repeat: what follows it may supply the first character instead
            chars = _char_set(op, av, local, self.is_bytes)
            if chars is None:
                return None
            return small | chars[0], large | chars[1]
        return None

    def item(self, op: Any, av: Any, length: int, icase: bool, trailing: bool) -> Tuple[int, int]:
        if id(av) in self.amortized:
            return 1, 2  # its reading of the text is shared by all starts (counted once per call by the caller)
        if op is _op("MAX_REPEAT") or op is _op("MIN_REPEAT") or op is _op("POSSESSIVE_REPEAT"):
            return self.repeat(op, av, length, icase, trailing)
        if op is _op("ATOMIC_GROUP"):
            return 1, self.sequence(av, length, icase, False)[1]
        if op is _op("BRANCH"):
            results = [self.sequence(option, length, icase, trailing) for option in av[1]]
            ways = [result[0] for result in results]
            cost = _cap(sum(result[1] for result in results))
            # options that cannot start with the same character never both match at one position
            return _cap(sum(ways) if _ambiguous_branch(av[1], icase, self.is_bytes) else max(ways)), cost
        if op is _op("ASSERT") or op is _op("ASSERT_NOT"):
            # tried once and never backtracked into; what it reads is not skipped, so no trailing discount inside
            return 1, self.sequence(av[1], length, icase, False)[1]
        if op is _op("GROUPREF"):
            widths = self.group_widths[av] if 0 <= av < len(self.group_widths) else None
            longest = int(widths[1]) if isinstance(widths, tuple) and len(widths) == 2 else length
            return 1, min(length, longest) + 1  # comparing the captured text: at most the group's longest match
        if op is _op("GROUPREF_EXISTS"):
            yes = self.sequence(av[1], length, icase, trailing)
            no = self.sequence(av[2], length, icase, trailing) if av[2] is not None else (1, 1)
            return _cap(yes[0] + no[0]), _cap(yes[1] + no[1])
        return 1, 1  # one character, a character set or an anchor

    def repeat(self, op: Any, av: Any, length: int, icase: bool, trailing: bool) -> Tuple[int, int]:
        low, high, body = av
        body_ways, body_cost = self.sequence(body, length, icase, False)
        top = length if high == self.unbounded else min(high, length)
        width, longest = _widths(body)
        iterations = top if width == 0 else min(top, length // width)
        looking = _reads_ahead(body)
        # one successful iteration reads about what it consumes (the body's shortest match, never more than the
        # text left); a failing attempt of a body of variable length may read the whole rest of the text first
        unit = body_cost if looking else self.sequence(body, max(1, min(width, length)), icase, False)[1]
        if looking:
            work = iterations * body_cost
        elif longest == width:  # a fixed length: every attempt, the failing one too, reads that many characters
            work = min(top, (length // width + 1) if width else top) * unit
        else:
            work = iterations * unit + body_cost
        if body_ways > 1 and iterations > 1:
            return _STEP_CAP, _STEP_CAP  # an ambiguous body repeated: exponential (refused separately as well)
        if op is _op("POSSESSIVE_REPEAT"):
            return 1, _cap(work + 1)
        if trailing and not self.overlapping and not looking:
            # the search skips what successful iterations consume; the required ones and the one that fails at
            # the end (it may read the whole rest of the text first) are not skipped
            return 1, _cap(min(low, iterations) * unit + body_cost + 1)
        return max(1, iterations - low + 1), _cap(work + 1)


def _leading_anchor(items: Any, flags: int) -> bool:
    """True when every match must start at the beginning of the searched text (``^`` without MULTILINE, ``\\A``).

    The engine then fails at every other start position at once (and only tries the first one).
    """
    data = _flatten(items, False)
    if not data:
        return False
    op, av, _local = data[0]
    if op is _op("AT"):
        return av is _op("AT_BEGINNING_STRING") or (av is _op("AT_BEGINNING") and not flags & re.MULTILINE)
    if op is _op("BRANCH"):
        return all(_leading_anchor(option, flags) for option in av[1])
    return False


def _amortized_repeats(items: Any, icase: bool, is_bytes: bool) -> Dict[int, int]:
    """The repeats of a regex whose reading of the text all start positions share: the id of each one's parsed
    argument, mapped to the steps it takes per character of the text in view (reading it, and failing back over
    it at :func:`_backtrack_costs`).

    Along the leading part of the expression in which every item consumes a known amount from a given start --
    single characters, fixed counts of one character, and the repeats found here -- take a repeat of one
    character set directly after a mandatory character outside that set, ending where a character outside the
    set must follow (or ending the expression).  At a start it reads the run of its characters that begins
    right after that character.  The character before the run of one start cannot lie in the run of another,
    so the runs of different starts never overlap, and the repeat ends at a known place (only its longest run
    can go on), which keeps the next items in known places too.  All starts together therefore read the text
    with such a repeat at most once, and fail back over it (each shorter run stopping at once at the following
    character) at most once more: ``call\\s+\\w+``, ``push\\s+ebp``, ``password\\s*[:=]\\s*\\S+`` and
    ``\\x00\\x00[^\\x00]+\\x00`` cost a few steps per start, while ``[a-z]+\\.dll``, whose repeat any letter can
    start, rescans a run of letters from every one of its letters and is left to the model.
    """
    flat = _flatten(items, icase)
    backtrack = _backtrack_costs(items, icase)
    model = _StepModel(is_bytes, False)
    found: Dict[int, int] = {}
    previous: Optional[_CharSet] = None  # the character set of a mandatory character just consumed
    for index, (op, av, local) in enumerate(flat):
        if op is _op("AT"):
            continue  # zero width: the character before keeps its place
        chars = _char_set(op, av, local, is_bytes)
        if chars is not None:
            previous = chars
            continue
        single = _single_char_repeat(op, av, local, is_bytes) if (op is _op("MAX_REPEAT")
                                                                   or op is _op("MIN_REPEAT")) else None
        if single is None:
            break
        characters, variable = single
        if not variable:  # a fixed count of one character
            if av[0] >= 1:
                previous = characters
            continue
        rest = flat[index + 1 :]
        if previous is None or not _disjoint(characters, previous) or (rest and not model.stops(op, av, local, rest)):
            break
        found[id(av)] = 1 + (backtrack[index] if rest else 0)
        # what precedes the next item: the last character of the run, or (a run that may be empty) the character
        # before it
        previous = characters if av[0] >= 1 else (characters[0] | previous[0], characters[1] | previous[1])
    if found:  # the model recognises these repeats by identity: none may occur anywhere else in the expression
        seen: Dict[int, int] = {}
        stack = [items]
        while stack:
            for op, av in stack.pop():
                if op is _op("MAX_REPEAT") or op is _op("MIN_REPEAT") or op is _op("POSSESSIVE_REPEAT"):
                    seen[id(av)] = seen.get(id(av), 0) + 1
                    stack.append(av[2])
                elif op is _op("SUBPATTERN"):
                    stack.append(av[3])
                elif op is _op("ATOMIC_GROUP"):
                    stack.append(av)
                elif op is _op("BRANCH"):
                    stack.extend(av[1])
                elif op is _op("ASSERT") or op is _op("ASSERT_NOT"):
                    stack.append(av[1])
                elif op is _op("GROUPREF_EXISTS"):
                    stack.extend(branch for branch in av[1:] if branch is not None)
        found = {key: steps for key, steps in found.items() if seen.get(key) == 1}
    return found


class _StepCounter:
    """The step model of one parsed regex, evaluated at any length; ``anchored`` as :func:`_leading_anchor`.

    An expression the private standard-library parser cannot read (the core compiled it already, so this
    does not happen) or that is too complex to evaluate counts as too costly.
    """

    def __init__(self, source: Any, flags: int, overlapping: bool = False) -> None:
        self.tree: Any = None
        self.anchored = False
        self.shared: Dict[int, int] = {}
        self.amortized: FrozenSet[int] = frozenset()
        if _RE_PARSER is None:  # pragma: no cover - every supported Python has it
            return
        try:
            self.tree = _RE_PARSER.parse(source, flags)
            self.icase = bool(self.tree.state.flags & re.IGNORECASE)
            self.anchored = _leading_anchor(self.tree.data, self.tree.state.flags)
            self.shared = _amortized_repeats(self.tree.data, self.icase, isinstance(source, bytes))
            self.amortized = frozenset(self.shared)
        except Exception:
            self.tree = None
            return
        self.is_bytes = isinstance(source, bytes)
        self.overlapping = overlapping
        self.widths = getattr(self.tree.state, "groupwidths", ())

    def per_start(self, length: int, amortize: bool = False) -> int:
        """Upper bound of the steps of one start position with at most ``length`` characters after it (with
        ``amortize``: without the reading the repeats of :func:`_amortized_repeats` share among starts)."""
        if self.tree is None:
            return _STEP_CAP
        model = _StepModel(self.is_bytes, self.overlapping, self.widths,  # a fresh memo: lengths rarely repeat
                           self.amortized if amortize else frozenset())
        try:
            ways, cost = model.sequence(self.tree.data, max(1, length), self.icase, True)
        except Exception:  # the evaluation limit, or anything the private parser's tree did not anticipate
            return _STEP_CAP
        return _cap(ways + cost)

    def call(self, starts: int, length: int) -> int:
        """Steps of one engine call that may start at ``starts`` positions with ``length`` characters in view."""
        per_start = self.per_start(length)
        if self.anchored:
            return _cap(per_start + starts)
        steps = _cap(starts * per_start)
        if self.amortized:
            # each shared repeat reads the text in view at most once and fails back over it at most once more
            shared = sum(self.shared.values()) * (starts + length) + 2 * len(self.shared)
            steps = min(steps, _cap(starts * self.per_start(length, amortize=True) + shared))
        return steps


def regex_step_estimate(source: Any, flags: int, length: int, overlapping: bool = False) -> int:
    """Upper bound of the backtracking steps of one start position with at most ``length`` characters after it.

    ``source`` is ``str`` or ``bytes``.
    """
    return _StepCounter(source, flags, overlapping).per_start(length)


def regex_scan_limits(pattern: Any) -> Tuple[int, int]:
    """``(chunk_size, unbounded_overlap)`` for ``core.scanner.scan`` that keep every regex engine call of a
    regex pattern within REGEX_STEP_BUDGET; raises :class:`InputError` when no block of at least
    MIN_SCAN_BLOCK bytes does.  Other patterns (and regexes the core searches with its own engines) keep the
    core's defaults.

    A windowed regex (one with a maximum length whose matches do not depend on where the buffer ends) is
    searched by calls that each cover at most one block of start positions and see ``reach`` bytes past them;
    any other regex sees the whole block, the overlap after it and the lookbehind context in one call, and
    every position of that buffer can be a start.
    """
    if getattr(pattern, "kind", None) != "regex" or getattr(pattern, "plan", None) is not None:
        return DEFAULT_CHUNK_SIZE, DEFAULT_UNBOUNDED_OVERLAP
    counter = _StepCounter(pattern.regex.pattern, pattern.regex.flags, pattern.overlapping)
    lookbehind = max(0, pattern.lookbehind)
    width = pattern.max_length
    exact = width is not None and width <= MAX_OVERLAP
    if pattern.windowed and exact:
        reach = width + max(0, pattern.lookahead)
        per_start = counter.per_start(reach)
        block = min(DEFAULT_CHUNK_SIZE, max(1, REGEX_STEP_BUDGET // per_start - reach))
        starts = min(max(block, width), SEARCH_WINDOW) + reach  # a block is never shorter than the overlap
        if counter.call(starts, reach) > REGEX_STEP_BUDGET:
            raise InputError("the pattern is invalid: the regular expression " + _COSTLY_MESSAGE.format(
                detail=f"each start can take {per_start} steps, too many for the {starts} starts one call covers")
                + "; for byte patterns with long jumps use kind yara_hex, whose [n-m] jumps are searched in linear "
                "time")
        return block, DEFAULT_UNBOUNDED_OVERLAP
    block = DEFAULT_CHUNK_SIZE
    while block >= MIN_SCAN_BLOCK:
        if exact:
            overlap = width
        elif width is not None:
            overlap = MAX_OVERLAP  # the core caps a longer maximum length at MAX_OVERLAP (core.scanner.overlap_for)
        else:
            overlap = min(block, DEFAULT_UNBOUNDED_OVERLAP)
        visible = max(block, overlap) + overlap + (max(0, pattern.lookahead) if exact else 0) + lookbehind
        if counter.call(visible, visible) <= REGEX_STEP_BUDGET:
            return block, min(block, DEFAULT_UNBOUNDED_OVERLAP)
        block //= 2
    raise InputError("the pattern is invalid: the regular expression " + _COSTLY_MESSAGE.format(
        detail=f"even a {MIN_SCAN_BLOCK}-byte block takes more than {REGEX_STEP_BUDGET} steps"))


def regex_line_limit(source: str, flags: int, longest: int) -> int:
    """The most characters of a line find_text may hand to the regex in one call (at most ``longest``).

    Raises :class:`InputError` when even MIN_LINE_SEARCH characters exceed REGEX_LINE_STEP_BUDGET.  A search
    call on a line tries every start position, so a line of ``n`` characters costs ``n`` times the work of one
    start (unless the regex is anchored at the beginning of the line).
    """
    counter = _StepCounter(source, flags)

    def fits(chars: int) -> bool:
        return counter.call(chars, chars) <= REGEX_LINE_STEP_BUDGET

    if fits(longest):
        return longest
    low, high = 0, longest  # fits(low) holds once low >= 1; fits(high) does not
    while high - low > 1:
        middle = (low + high) // 2
        if fits(middle):
            low = middle
        else:
            high = middle
    if low < MIN_LINE_SEARCH:
        raise InputError("the query is invalid: the regular expression " + _COSTLY_MESSAGE.format(
            detail=f"even a line of {MIN_LINE_SEARCH} characters takes more than {REGEX_LINE_STEP_BUDGET} steps"))
    return low


def _check_variant_size(args: Dict[str, Any], cores: Any) -> None:
    """Refuse an XOR text string whose alternatives certainly exceed the core's size limit (see above)."""
    if args["kind"] != "string" or args.get("variant") != "xor":
        return
    try:
        low, high = cores.pattern.parse_xor_keys(args.get("xor_keys", (1, 255)))
        names = cores.pattern.normalize_encodings(args.get("encoding", "ascii"))
    except cores.errors.ParseError:
        return  # the core reports it
    text = args["pattern"]
    terminator = 1 if args.get("null_terminated", False) else 0
    if args.get("ignore_case", False):
        smallest = len(text) + terminator  # a case variant may encode shorter; every character takes a byte
    else:
        forms = set()
        for name in names:
            try:
                forms.add((text + "\0" * terminator).encode(cores.pattern.codec_name(name)))
            except (UnicodeError, LookupError, ValueError, TypeError):
                continue  # the core reports it
        smallest = sum(len(form) for form in forms) if forms else len(text) + terminator
    if smallest * (high - low + 1) > MAX_VARIANT_BYTES:
        raise InputError("the pattern is invalid: the text has too many variants to search at once; shorten it "
                         "or narrow the XOR keys")


def _compile(args: Dict[str, Any], ctx: CallContext, cores: Any, scope: str, searching: bool = True) -> Tuple[Any, Any]:
    """``(SearchQuery, Pattern)`` from the pattern arguments, as the plugin builds them."""
    kind = args["kind"]
    for option, kinds in _OPTION_KINDS.items():
        if option in args and kind not in kinds:
            ctx.warn(f"{option} applies only to {' and '.join(kinds)} patterns, so it was ignored for this "
                     f"{kind} pattern")
    if kind == "string" and "xor_keys" in args and args.get("variant") != "xor":
        ctx.warn("xor_keys applies only with variant xor, so it was ignored")
    _check_variant_size(args, cores)
    try:
        query = cores.query.SearchQuery(
            kind=kind,
            text=args["pattern"],
            encoding=args.get("encoding", "ascii"),
            ignore_case=args.get("ignore_case", False),
            overlapping=args["overlapping"],
            scope=scope,
            variant=args.get("variant", "plain"),
            xor_keys=args.get("xor_keys", (1, 255)),
            null_terminated=args.get("null_terminated", False),
            width=args.get("width", 4),
            endian=args.get("endian", "little"),
        )
        pattern = query.compile()
    except cores.errors.ParseError as exc:
        raise _input_error("the pattern", exc) from None
    if kind == "regex":
        flags = re.DOTALL | (re.IGNORECASE if query.ignore_case else 0)
        try:
            _refuse_exponential(query.text.encode("latin-1"), flags, "the pattern", "such as (a+)+ or (a|aa)*")
            regex_scan_limits(pattern)
        except InputError as exc:
            if searching:
                raise
            ctx.warn("A search refuses this pattern: " + exc.message)
    # the warnings the plugin shows next to a search (deep_search.plugin._pattern_warnings)
    if kind == "regex":
        slow = cores.pattern.slow_regex_warning(query.text, query.overlapping)
        if slow:
            ctx.warn(slow)
    if kind == "yara_hex":
        hidden = cores.pattern.hidden_by_line_comment(query.text)
        if hidden:
            ctx.warn("The // comment runs to the end of the line, so this part is not searched: '%s'. Use /* */ "
                     "for a comment inside a one-line pattern." % hidden[:60])
    return query, pattern


def _pattern_info(query: Any, pattern: Any, cores: Any) -> Dict[str, Any]:
    return {
        "kind": pattern.kind,
        "label": query.label(200),
        "canonical": cores.textutil.truncate(pattern.canonical, MAX_SHOWN_CHARS),
        "min_length": pattern.min_length,
        "max_length": pattern.max_length,
        "engine": pattern.engine,
        "overlapping": pattern.overlapping,
        "variant_count": len(pattern.variants),
        "capture_groups": [name if name else None for name in pattern.group_names][:MAX_GROUPS],
    }


def _groups(match: Any, names: Sequence[Optional[str]]) -> List[Dict[str, Any]]:
    """The capture groups of a regex match (spans relative to the match start).

    A negative offset means the group lies (partly) before the match start, as a group captured inside a
    lookbehind does; its bytes are not part of the match, so they are not shown (None).
    """
    kept = match.matched_bytes
    result = []
    for number, span in enumerate(match.groups[:MAX_GROUPS], 1):
        name = names[number - 1] if number - 1 < len(names) and names[number - 1] else None
        entry: Dict[str, Any] = {"group": number, "name": name, "offset": None, "length": None, "bytes": None}
        if span is not None:
            entry["offset"], entry["length"] = span[0], span[1] - span[0]
            # otherwise the group lies before the match (a lookbehind) or beyond the 4 KiB the core keeps of it
            if 0 <= span[0] and span[1] <= len(kept):
                entry["bytes"] = bytes_preview(kept[span[0] : span[1]], PREVIEW_BYTES)
        result.append(entry)
    return result


def _match_item(match: Any, pattern: Any, cores: Any) -> Dict[str, Any]:
    kept = match.matched_bytes
    return {
        "length": match.length,
        "bytes": bytes_preview(kept, PREVIEW_BYTES),
        "ascii": cores.report.ascii_preview(kept, PREVIEW_BYTES),
        "complete": match.complete,
        "variant": pattern.variant_of(match) or None,
        "groups": _groups(match, pattern.group_names),
    }


def _scan(ctx: CallContext, cores: Any, pattern: Any, read: Any, ranges: List[Tuple[int, int]],
          readable: Optional[List[Tuple[int, int]]], max_results: int) -> Any:
    """``core.scanner.scan`` with cooperative cancellation; the result's caveats become warnings.

    Regex patterns are scanned in blocks small enough that no regex engine call exceeds REGEX_STEP_BUDGET
    (see ``regex_scan_limits``).
    """
    chunk_size, unbounded_overlap = regex_scan_limits(pattern)
    hint = ""
    inexact = pattern.max_length is None or pattern.max_length > MAX_OVERLAP
    if chunk_size < DEFAULT_CHUNK_SIZE and inexact:
        hint = (" (the blocks are smaller than usual because this regular expression rescans long runs of the "
                "bytes it accepts; bounded repeats such as {8,256} allow larger blocks)")
    result = cores.scanner.scan(read, ranges, pattern, max_results=max_results, chunk_size=chunk_size,
                                cancelled=ctx.should_stop, unbounded_overlap=unbounded_overlap, readable=readable,
                                overlap_hint=hint)
    if result.cancelled:
        ctx.check()  # raises the precise error: timeout or cancelled
        ctx.mark_truncated("the search stopped before it covered every byte")  # a stop the call did not ask for
    if result.truncated:
        ctx.mark_truncated(f"the search stopped after {max_results} matches (max_results); more matches may "
                           "follow the last one reported")
    for note in result.notes:
        ctx.warn(note)
    return result


def _json_size(value: Any) -> int:
    """An upper bound of the UTF-8 JSON size of ``value`` (ASCII escapes are never shorter than UTF-8)."""
    return len(json.dumps(value, separators=(",", ":"))) + 1


def _fit_page(ctx: CallContext, items: Sequence[Any], args: Dict[str, Any], what: str,
              rest: Any = None) -> Dict[str, Any]:
    """``ctx.page`` of ``items``, cut short (truncated, next_offset) when its JSON would not fit the response.

    A page of 1000 matches with 16 capture groups each, or of 1000 non-ASCII listing lines, can exceed the
    response limit; the call then still succeeds with the items that fit and says where to continue.
    ``rest`` is the other data of the result (echoed query, pattern, ranges): its size comes off the page's
    share, so a long echo cannot push the whole result over the limit.
    """
    selected = ctx.page(items, args["offset"], args["limit"])
    budget = max(1024, int(ctx.config.max_response_bytes * PAGE_SHARE) - _json_size(rest))
    kept: List[Any] = []
    used = 0
    for item in selected["items"]:
        size = _json_size(item)
        if kept and used + size > budget:
            break
        kept.append(item)
        used += size
    if len(kept) < selected["returned"]:
        end = selected["offset"] + len(kept)
        ctx.mark_truncated(f"only {len(kept)} of the {selected['returned']} requested {what} fit the response size "
                           f"limit; continue with offset={end}")
        selected.update(returned=len(kept), truncated=True, next_offset=end)
    selected["items"] = kept
    return selected


def _scan_facts(result: Any, max_results: int) -> Dict[str, Any]:
    return {
        "bytes_total": result.bytes_total,
        "bytes_scanned": result.bytes_scanned,
        "exact": result.exact,
        "overlap": result.overlap,
        "max_results": max_results,
        "stopped_at_max_results": result.truncated,
    }


# ---------------------------------------------------------------------------
# deep-search.find_bytes (raw_bytes)
# ---------------------------------------------------------------------------

def _find_bytes(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary
    cores = _Cores(ctx, "query", "pattern", "scanner", "report", "textutil")
    query, pattern = _compile(args, ctx, cores, "raw")
    size = binary.size
    start = args["file_offset"]
    if start > size:
        raise InputError(f"file_offset {start} is past the end of {binary.name} ({size} bytes)")
    end = size
    if "length" in args:
        end = min(size, start + args["length"])
        if start + args["length"] > size:
            ctx.warn(f"the requested range was cut at the end of the file ({size} bytes)")
    if size == 0:
        ctx.warn(f"{binary.name} is empty; there was nothing to search")
    elif start == end:
        ctx.warn("the requested range is empty; there was nothing to search")
    data = binary.data

    def read(address: int, length: int) -> bytes:
        return bytes(data[address : address + length])

    max_results = args["max_results"]
    result = _scan(ctx, cores, pattern, read, [(start, end)], None, max_results)
    items = []
    for match in result.matches:
        item = _match_item(match, pattern, cores)
        item["file_offset"] = match.offset
        items.append(item)
    found: Dict[str, Any] = {
        "file": {"name": binary.name, "size": size, "format": binary.format},
        "pattern": _pattern_info(query, pattern, cores),
        "range": {"file_offset": start, "end_offset": end},
        "scan": _scan_facts(result, max_results),
    }
    found["matches"] = _fit_page(ctx, items, args, "matches", found)
    return found


# ---------------------------------------------------------------------------
# deep-search.find_mapped_bytes (bn_analysis)
# ---------------------------------------------------------------------------

def _blocks(regions: Sequence[Dict[str, Any]], ctx: CallContext) -> Tuple[List[Tuple[int, bytes]], int]:
    """Contiguous ``(start, bytes)`` blocks of the supplied regions (adjacent ones joined) and the empty count."""
    parsed: List[Tuple[int, int, bytes]] = []
    empty = 0
    for index, region in enumerate(regions):
        where = f"$.analysis.regions[{index}]"
        address = parse_address(region["address"], f"{where}.address")
        data = parse_hex_bytes(region["data_hex"], f"{where}.data_hex")
        if not data:
            empty += 1
            continue
        if address + len(data) > 1 << 64:
            raise InputError(f"{where} runs past the end of the 64-bit address space")
        parsed.append((address, index, data))
    if empty:
        ctx.warn(f"{empty} supplied region(s) hold no bytes and were ignored")
    parsed.sort(key=lambda item: (item[0], item[1]))
    blocks: List[Tuple[int, List[bytes], int, int]] = []  # start, parts, end, index of the last region
    for address, index, data in parsed:
        if blocks and address < blocks[-1][2]:
            raise InputError(
                f"$.analysis.regions[{index}] (at {hex_address(address)}) overlaps $.analysis.regions"
                f"[{blocks[-1][3]}]; supply each byte once",
                details={"path": f"$.analysis.regions[{index}]"},
            )
        if blocks and address == blocks[-1][2]:
            start, parts, _end, _last = blocks[-1]
            parts.append(data)
            blocks[-1] = (start, parts, address + len(data), index)
        else:
            blocks.append((address, [data], address + len(data), index))
    return [(start, b"".join(parts)) for start, parts, _end, _last in blocks], empty


def _find_mapped_bytes(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    cores = _Cores(ctx, "query", "pattern", "scanner", "report", "textutil")
    query, pattern = _compile(args, ctx, cores, "segments")
    regions = args["analysis"]["regions"]
    blocks, empty = _blocks(regions, ctx)
    if not blocks:
        ctx.warn("no bytes were supplied in analysis.regions; nothing was searched")
    starts = [start for start, _data in blocks]

    def read(address: int, length: int) -> bytes:
        index = bisect.bisect_right(starts, address) - 1
        if index < 0:
            return b""
        start, data = blocks[index]
        return data[address - start : address - start + length]

    ranges = [(start, start + len(data)) for start, data in blocks]
    max_results = args["max_results"]
    # the supplied regions are the only readable ranges, as the plugin passes a view's segments
    result = _scan(ctx, cores, pattern, read, ranges, ranges, max_results)
    items = []
    for match in result.matches:
        item = _match_item(match, pattern, cores)
        item["address"] = hex_address(match.offset)
        items.append(item)
    if blocks and not items:
        ctx.warn("no match in the supplied bytes; bytes that were not supplied were not searched")
    found: Dict[str, Any] = {
        "regions": {
            "supplied": len(regions),
            "empty": empty,
            "bytes": sum(len(data) for _start, data in blocks),
            # end is exclusive: a region ending at the top of the address space ends at 2**64 (one past MAX_ADDRESS)
            "ranges": [{"start": hex_address(start), "end": f"0x{end:x}"} for start, end in ranges],
        },
        "pattern": _pattern_info(query, pattern, cores),
        "scan": _scan_facts(result, max_results),
    }
    found["matches"] = _fit_page(ctx, items, args, "matches", found)
    return found


# ---------------------------------------------------------------------------
# deep-search.find_text (bn_analysis)
# ---------------------------------------------------------------------------

def _function_names(functions: Sequence[Dict[str, Any]]) -> Dict[int, str]:
    names: Dict[int, str] = {}
    for index, item in enumerate(functions):
        where = f"$.analysis.functions[{index}]"
        address = parse_address(item["address"], f"{where}.address")
        name = item["name"]
        if address in names and names[address] != name:
            raise InputError(f"{where} names the function at {hex_address(address)} {name!r}, but an earlier entry "
                             f"names it {names[address]!r}", details={"path": where})
        names[address] = name
    return names


def _find_text(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    cores = _Cores(ctx, "query", "text_search", "textutil")
    analysis = args["analysis"]
    case_sensitive = args["case_sensitive"]
    try:
        query = cores.query.SearchQuery(
            kind="il",
            text=args["query"],
            ignore_case=not case_sensitive,
            il_level=args["level"],
            match_mode=args["match_mode"],
            function_filter=args.get("function_filter", ""),
        )
        matches = cores.text_search.line_matcher(query.text, not query.ignore_case, query.match_mode)
    except cores.errors.ParseError as exc:
        raise _input_error("the query", exc) from None
    line_chars = MAX_LINE_CHARS
    if query.match_mode == "regex":
        flags = re.IGNORECASE if query.ignore_case else 0
        _refuse_exponential(query.text, flags, "the query", "such as (\\w+\\s?)* or (a|aa)*")
        line_chars = regex_line_limit(query.text, flags, MAX_LINE_CHARS)
    names = _function_names(analysis.get("functions", []))
    target = parse_address(args["function"], "function") if "function" in args else None
    wanted = query.function_filter.casefold()
    lines = analysis["lines"]
    selected: List[Tuple[int, str, Optional[int]]] = []
    without_function = unknown = 0
    for index, line in enumerate(lines):
        where = f"$.analysis.lines[{index}]"
        address = parse_address(line["address"], f"{where}.address")
        function = parse_address(line["function"], f"{where}.function") if "function" in line else None
        if function is None:
            without_function += 1
        elif names and function not in names:
            unknown += 1
        if target is not None and function != target:
            continue
        if wanted and (function is None or wanted not in names.get(function, "").casefold()):
            continue
        selected.append((address, line["text"], function))
    if not lines:
        ctx.warn("analysis.lines is empty; nothing was searched")
    if unknown:
        ctx.warn(f"{unknown} line(s) name a function that analysis.functions does not list (shown without a name)")
    if target is not None and not selected and lines:
        ctx.warn(f"no supplied line belongs to the function at {hex_address(target)}")
    if wanted and (without_function or not names):
        ctx.warn("function_filter matches function names from analysis.functions; lines without a named function "
                 "were not searched")
    max_results = args["max_results"]
    hits: List[Dict[str, Any]] = []
    complete = True
    cut_lines = 0
    for index, (address, text, function) in enumerate(selected):
        ctx.check()  # before every line: one regex line search can take long
        if len(text) > line_chars:
            cut_lines += 1
        if matches(text[:line_chars]):
            hits.append({
                "address": hex_address(address),
                "text": cores.textutil.truncate(text, MAX_SHOWN_CHARS),
                "function": None if function is None else {"address": hex_address(function),
                                                           "name": names.get(function)},
            })
            if len(hits) >= max_results:
                complete = index + 1 == len(selected)
                break
    if not complete:
        ctx.mark_truncated(f"the search stopped after {max_results} matching lines (max_results); later lines "
                           "were not searched")
    if cut_lines:  # only a regex limit can cut a line: the schema already caps lines at MAX_LINE_CHARS
        ctx.mark_truncated(f"{cut_lines} line(s) are longer than {line_chars} characters and only their first "
                           f"{line_chars} characters were searched: this regular expression rescans a line from every "
                           "position, so longer lines would take too long (bounded repeats such as {1,64} allow "
                           "longer lines)")
    if selected and not hits:
        ctx.warn("no supplied line matches; lines that were not supplied (other functions, other levels) were "
                 "not searched")
    data: Dict[str, Any] = {
        "query": {
            "text": query.text,
            "label": query.label(200),
            "level": query.il_level,
            "match_mode": query.match_mode,
            "case_sensitive": case_sensitive,
            "function": None if target is None else hex_address(target),
            "function_filter": query.function_filter or None,
        },
        "searched": {
            "lines_supplied": len(lines),
            "lines_searched": len(selected),
            "functions": len({function for _a, _t, function in selected if function is not None}),
            "lines_without_function": without_function,
        },
    }
    data["matches"] = _fit_page(ctx, hits, args, "matching lines", dict(data, complete=complete))
    data["complete"] = complete
    return ToolResult(data)


# ---------------------------------------------------------------------------
# deep-search.parse_pattern (none)
# ---------------------------------------------------------------------------

def _parse_pattern(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    cores = _Cores(ctx, "query", "pattern", "textutil")
    query, pattern = _compile(args, ctx, cores, "segments", searching=False)
    source = pattern.regex_source.decode("latin-1")
    return {
        "pattern": _pattern_info(query, pattern, cores),
        "regex_source": cores.textutil.truncate(cores.textutil.printable(source), MAX_SHOWN_CHARS),
    }


# ---------------------------------------------------------------------------
# tool specifications
# ---------------------------------------------------------------------------

_REGION_ITEM = object_schema(
    {
        "address": address_schema("Virtual address of the first byte, as Binary Ninja maps it."),
        "data_hex": hex_bytes_schema(
            "The bytes Binary Ninja shows from that address on, two hex digits per byte (bn_bytes_at returns up "
            "to 256 bytes per call; join consecutive reads into one region).",
            MAX_REGION_BYTES,
        ),
    },
    ["address", "data_hex"],
)

_LINE_ITEM = object_schema(
    {
        "address": address_schema("Address of the instruction the line belongs to."),
        "text": {"type": "string", "maxLength": MAX_LINE_CHARS, "description": "The line as Binary Ninja renders it."},
        "function": address_schema("Start address of the function the line belongs to (optional)."),
    },
    ["address", "text"],
)

_FUNCTION_ITEM = object_schema(
    {
        "address": address_schema("Function start address."),
        "name": {"type": "string", "maxLength": 1024, "description": "Function name."},
    },
    ["address", "name"],
)

TOOLS = [
    define_tool(
        name="deep-search.find_bytes",
        title="Find a byte pattern in a file",
        description=(
            "Search the raw bytes of a file (any format, unmapped bytes included) for a hex, YARA hex, regex, "
            "text-string or integer-value pattern, as the Deep Search plugin's Raw file scope does. Returns the "
            "compiled pattern, scan facts and the matches as file offsets with a byte preview, the string variant "
            "that matched (XOR key, encoding, base64 form, byte order) and regex capture groups. Offsets are file "
            "positions, not virtual addresses: map them with the section table (list_sections), or search Binary "
            "Ninja's mapped bytes with deep-search.find_mapped_bytes. A regex with an ambiguous repeat inside a repeat, "
            "such as (a+)+, is refused: it can run for hours. A regex whose unbounded repeat is followed by more "
            "pattern ([a-z]+@) is searched in smaller blocks (see the scan warnings), and one with several such "
            "repeats in a row (.*a.*b) is refused; bounded repeats ({1,64}) avoid both."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            dict(
                {"path": dict(PATH_SCHEMA)},
                **_pattern_properties(),
                file_offset={"type": "integer", "minimum": 0, "default": 0,
                             "description": "File offset the search starts at (default 0)."},
                length={"type": "integer", "minimum": 1,
                        "description": "Bytes to search from file_offset (default: to the end of the file)."},
                **_search_properties("match", "matches"),
            ),
            ["path", "pattern"],
        ),
        impl=_find_bytes,
        data_schema=FIND_BYTES_DATA,
    ),
    define_tool(
        name="deep-search.find_mapped_bytes",
        title="Find a byte pattern in mapped memory",
        description=(
            "Search bytes that Binary Ninja shows at virtual addresses (supplied by the caller) for a hex, YARA "
            "hex, regex, text-string or integer-value pattern, as the Deep Search plugin searches a view's "
            "segments: adjacent regions are searched as one range, so a match may cross them. Returns the matches "
            "as virtual addresses with a byte preview, the matching variant and regex capture groups. Only the "
            "supplied bytes are searched. A regex with an ambiguous repeat inside a repeat, such as (a+)+, or with "
            "several unbounded repeats in a row (.*a.*b) is refused; bounded repeats ({1,64}) avoid that."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_bytes_at", "hexdump_address", "list_segments"],
        input_schema=object_schema(
            dict(
                {
                    "analysis": object_schema(
                        {
                            "regions": {
                                "type": "array",
                                "maxItems": MAX_REGIONS,
                                "description": (
                                    "Bytes of the view, one {address, data_hex} region per contiguous run; regions "
                                    "must not overlap. From Binary Ninja: pick ranges with list_segments, read them "
                                    "with bn_bytes_at (or hexdump_address) and put the bytes in data_hex."
                                ),
                                "items": _REGION_ITEM,
                            }
                        },
                        ["regions"],
                        description="Bytes obtained from Binary Ninja.",
                    )
                },
                **_pattern_properties(),
                **_search_properties("match", "matches"),
            ),
            ["analysis", "pattern"],
        ),
        impl=_find_mapped_bytes,
        data_schema=FIND_MAPPED_DATA,
    ),
    define_tool(
        name="deep-search.find_text",
        title="Find text in disassembly or IL listings",
        description=(
            "Search disassembly, LLIL, MLIL, HLIL, Pseudo C or SSA listing lines supplied by the caller, as the "
            "Deep Search plugin's IL Text search does: substring or whole-word matching that ignores spacing "
            "around punctuation (`mov eax,[ebp-4]` finds `mov eax, [ebp - 4]`), or a regular expression. Returns "
            "the matching lines with their address and function. Lines longer than 2000 characters are shown cut. A "
            "regex with an ambiguous repeat inside a repeat, such as (\\w+\\s?)*, is refused; one whose unbounded "
            "repeats rescan long lines searches only their first characters (a warning says how many), and one too "
            "costly even for short lines (.*a.*b.*c) is refused."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["get_il", "bn_decompile", "decompile_function", "fetch_disassembly", "bn_functions"],
        input_schema=object_schema(
            {
                "analysis": object_schema(
                    {
                        "lines": {
                            "type": "array",
                            "maxItems": MAX_LINES,
                            "description": (
                                "Listing lines {address, text, function?} at one level. From Binary Ninja: for each "
                                "function, take the lines of get_il (llil/mlil/hlil, ssa), bn_decompile (pseudo_c, "
                                "asm) or fetch_disassembly, with each line's instruction address, and set function "
                                "to the function's start address."
                            ),
                            "items": _LINE_ITEM,
                        },
                        "functions": {
                            "type": "array",
                            "maxItems": MAX_FUNCTIONS,
                            "description": "Optional {address, name} pairs from bn_functions, used to name the "
                                           "functions of the matches and for function_filter.",
                            "items": _FUNCTION_ITEM,
                        },
                    },
                    ["lines"],
                    description="Listing text obtained from Binary Ninja.",
                ),
                "query": {"type": "string", "minLength": 1, "maxLength": MAX_QUERY_CHARS,
                          "description": "The text (or regular expression) to find."},
                "match_mode": {"type": "string", "enum": list(MATCH_MODES), "default": "substring",
                               "description": "substring (default), word (no word character may touch the query's "
                                              "word ends) or regex (Python regular expression)."},
                "case_sensitive": {"type": "boolean", "default": False,
                                   "description": "Match case (default false: case is ignored)."},
                "level": {"type": "string", "enum": list(IL_LEVELS), "default": "hlil",
                          "description": "The listing level the lines are (default hlil); reported in the result."},
                "function": address_schema("Only search the lines of the function starting here (optional)."),
                "function_filter": {"type": "string", "maxLength": MAX_FUNCTION_FILTER,
                                    "description": "Only search functions whose name (from analysis.functions) "
                                                   "contains this text, ignoring case (optional)."},
                **_search_properties("match", "matches"),
            },
            ["analysis", "query"],
        ),
        impl=_find_text,
        data_schema=FIND_TEXT_DATA,
    ),
    define_tool(
        name="deep-search.parse_pattern",
        title="Parse and explain a search pattern",
        description=(
            "Compile a Deep Search pattern (hex, YARA hex, regex, text string or integer value) without searching "
            "anything: report its canonical form, the shortest and longest match, the engine that will search it, "
            "the number of variants, capture groups and the equivalent byte regex, or say precisely why it is "
            "invalid. Use it to check a pattern before a search."
        ),
        requirement=NONE,
        input_schema=object_schema(_pattern_properties(), ["pattern"]),
        impl=_parse_pattern,
        data_schema=PARSE_PATTERN_DATA,
    ),
]
