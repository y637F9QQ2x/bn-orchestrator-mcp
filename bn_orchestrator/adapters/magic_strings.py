"""Adapter for the magic-strings plugin (Magic Strings Namer).

The plugin names unnamed functions from the debug and log strings they
reference.  Inside Binary Ninja its ``bn_adapter.collect`` reads the view's
strings, the functions that reference each string (code and data
references), the call sites of those functions (MLIL constants) and the
view's symbol names, then hands plain records to the pure core:
``callsites.analyze_calls`` decides how each string is passed to logging and
assertion calls, and ``engine.plan_names`` classifies, scores and resolves the
names.  None of that can be recovered from file bytes, so:

* ``magic-strings.resolve_names`` (``bn_analysis``) takes the same data from
  the caller (strings, cross-references, functions, call sites, symbol
  names) and runs exactly that pipeline; nothing is renamed.
* ``magic-strings.classify_strings`` (``bn_analysis``) classifies the strings
  of Binary Ninja's string list on their own: the name each one carries and,
  when it carries none, why (``engine.classify_all_for_naming`` and
  ``engine.diagnose_string``).
* ``magic-strings.decode_string`` (``raw_bytes``) decodes the C string at a
  file offset with the core's strict decoder (``textdecode.decode_c_string``,
  the decoder the plugin reads view memory with) and classifies it.
"""

from __future__ import annotations

import bisect
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ..errors import InputError, InternalError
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

PLUGIN_ID = "magic-strings"
PACKAGE = "magic_strings"

#: Bounds of the caller-supplied data: what a model can relay in one call, far below the core's own limits
#: (``models.DEFAULT_MAX_STRINGS`` = 200000 strings, ``callsites.MAX_SITES`` = 2000000 call sites).
MAX_STRINGS = 10_000
MAX_STRING_CHARS = 16_384
MAX_XREFS = 50_000
MAX_FUNCTIONS = 50_000
MAX_CALL_SITES = 50_000
MAX_CALL_ARGS = 64  # callsites.MAX_CALL_ARGS: the core ignores further arguments
MAX_CALL_SITES_PER_FUNCTION = 4096  # bn_adapter.MAX_CALL_SITES: calls the plugin reads per function
MAX_OFFSET = 1_000_000_000  # paging offsets: far above any result count, and a safe JSON integer
MAX_CALLEE_NAMES = 8  # callsites.MAX_NAMES_PER_SITE
MAX_SYMBOL_CHARS = 1024
MAX_RESERVED_NAMES = 100_000
MAX_CODE_SECTIONS = 256
MAX_EXTRA_LOG_FUNCTIONS = 256  # logfuncs.MAX_EXTRA_PATTERNS
MAX_PATTERN_CHARS = 128  # logfuncs.MAX_PATTERN_CHARS
#: Output caps (lists that do not grow with the paged dimension, or only weakly).
MAX_NAMES_PER_STRING = 16
MAX_ALTERNATIVES = 8
MAX_REJECTIONS_LISTED = 200
MAX_LOGGERS_LISTED = 256
MAX_EXCERPT_CHARS = 200  # models.MAX_EXCERPT_CHARS
#: Core defaults and limits (models / sanitizer / textdecode), repeated for the schemas.
DEFAULT_MAX_STRING_LENGTH = 1024
MIN_STRING_LENGTH = 16
DEFAULT_NAME_LENGTH = 128
MIN_NAME_LENGTH = 8
MAX_NAME_LENGTH = 256
DEFAULT_MAX_REFS_PER_STRING = 64
MAX_REFS_PER_STRING = 4096
DEFAULT_MAX_CHARS = 1024
MAX_DECODE_CHARS = 1 << 16  # textdecode.MAX_CHARS_LIMIT
MAX_FILE_OFFSET = (1 << 31) - 1

KINDS = ("assert", "log_prefix", "qualified_name", "file_path", "identifier")
DECODE_ENCODINGS = ("ascii", "latin-1", "utf-8", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be")

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
PAGE = {
    "type": "object",
    "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"],
}


# ---------------------------------------------------------------------------
# shared input schema fragments
# ---------------------------------------------------------------------------

def _kinds_schema() -> Dict[str, Any]:
    return {
        "type": "array",
        "items": {"enum": list(KINDS)},
        "minItems": 1,
        "maxItems": len(KINDS),
        "uniqueItems": True,
        "description": "String kinds that may give a name (default: all): assert (assertion messages), log_prefix "
        "(messages starting with a function name), qualified_name (C++/Objective-C/Swift names and signatures), "
        "file_path (__FILE__ paths) and identifier (a bare __func__).",
    }


def _naming_arguments() -> Dict[str, Dict[str, Any]]:
    return {
        "kinds": _kinds_schema(),
        "keep_scope": {
            "type": "boolean",
            "default": True,
            "description": "Keep C++ scopes in names joined with :: (Net::Socket::connect; outer scopes are dropped "
            "to fit max_name_length); false joins them with _ (Net_Socket_connect). Default true.",
        },
        "max_name_length": {
            "type": "integer",
            "minimum": MIN_NAME_LENGTH,
            "maximum": MAX_NAME_LENGTH,
            "default": DEFAULT_NAME_LENGTH,
            "description": f"Longest proposed name; longer names are shortened (default {DEFAULT_NAME_LENGTH}).",
        },
        "max_string_length": {
            "type": "integer",
            "minimum": MIN_STRING_LENGTH,
            "maximum": MAX_STRING_CHARS,
            "default": DEFAULT_MAX_STRING_LENGTH,
            "description": "Characters of each string examined, as the plugin's Maximum string length setting; longer "
            f"strings are cut and treated as possibly incomplete (default {DEFAULT_MAX_STRING_LENGTH}).",
        },
    }


def _string_item(extra: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, Any]:
    properties: Dict[str, Dict[str, Any]] = {
        "address": address_schema("Start address of the string."),
        "value": {"type": "string", "maxLength": MAX_STRING_CHARS, "description": "The decoded text of the string."},
        "encoding": {
            "type": "string",
            "maxLength": 64,
            "description": "Optional string type as Binary Ninja reports it (AsciiString, Utf8String, Utf16String, "
            "Utf32String, ...). Used only to tell single-byte strings, whose inner addresses can be mapped to "
            "characters, from wide ones.",
        },
        "complete": {
            "type": "boolean",
            "description": "False when value may be a prefix of a longer string (cut by the listing); default true.",
        },
    }
    properties.update(extra or {})
    return object_schema(properties, ["address", "value"])


def _strings_field(description: str, extra: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, Any]:
    return {"type": "array", "maxItems": MAX_STRINGS, "description": description, "items": _string_item(extra)}


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

def _options(config: Any, args: Dict[str, Any], **extra: Any) -> Tuple[Any, List[str]]:
    """``NamingOptions`` from the arguments through the core's own settings parser (``config.options_from_values``)."""
    values: Dict[str, Any] = {
        "kinds": [kind.upper() for kind in args["kinds"]] if "kinds" in args else None,
        "keep_scope": args["keep_scope"],
        "max_name_length": args["max_name_length"],
        "max_string_length": args["max_string_length"],
    }
    values.update(extra)
    return config.options_from_values(**values)


def _option_summary(options: Any) -> Dict[str, Any]:
    return {
        "kinds": sorted(kind.value.lower() for kind in options.kinds),
        "keep_scope": options.keep_scope,
        "max_name_length": options.max_name_length,
        "max_string_length": options.max_string_length,
    }


def _cap_text(value: str, complete: bool, limit: int) -> Tuple[str, bool]:
    """The text the plugin would examine: at most ``limit`` characters (``read_string(max_chars=...)``)."""
    if len(value) > limit:
        return value[:limit], False
    return value, complete


def _names(engine: Any, text: str, complete: bool, options: Any) -> List[Dict[str, Any]]:
    found = engine.classify_all_for_naming(text, options, complete=complete)
    return [
        {
            "name": name,
            "kind": classification.kind.value.lower(),
            "confidence": classification.confidence,
            "extracted": classification.extracted_name,
            "full_name": full or None,
        }
        for classification, name, full in found[:MAX_NAMES_PER_STRING]
    ]


def _role(role: str) -> Optional[str]:
    return role.replace("-", "_") if role else None


NAME_ITEM = {
    "type": "object",
    "required": ["name", "kind", "confidence", "extracted", "full_name"],
    "properties": {
        "name": {"type": "string"},
        "kind": {"enum": list(KINDS)},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "extracted": {"type": "string"},
        "full_name": {"type": ["string", "null"]},
    },
}
NAMES = {"type": "array", "maxItems": MAX_NAMES_PER_STRING, "items": NAME_ITEM}
OPTIONS = {
    "type": "object",
    "required": ["kinds", "keep_scope", "max_name_length", "max_string_length"],
    "properties": {
        "kinds": {"type": "array", "items": {"enum": list(KINDS)},
                  "description": "The string kinds that were allowed to give a name (sorted)."},
        "keep_scope": {"type": "boolean", "description": "Whether C++ scopes were kept, joined with ::."},
        "max_name_length": {"type": "integer", "minimum": 0, "description": "Longest proposed name, in characters."},
        "max_string_length": {"type": "integer", "minimum": 0,
                              "description": "Characters of each string that were examined."},
    },
}


# ---------------------------------------------------------------------------
# magic-strings.classify_strings
# ---------------------------------------------------------------------------

CLASSIFY_DATA_SCHEMA = {
    "type": "object",
    "required": ["results", "summary", "options"],
    "properties": {
        "results": {
            **PAGE,
            "properties": {
                "items": {"type": "array", "items": {
                    "type": "object",
                    "required": ["address", "excerpt", "length", "complete", "names", "diagnosis"],
                    "properties": {
                        "address": HEX,
                        "excerpt": {"type": "string",
                                    "description": "The examined text, cut to the first 200 characters."},
                        "length": {"type": "integer", "minimum": 0,
                                   "description": "Length of the original string in characters."},
                        "complete": {"type": "boolean",
                                     "description": "False when the string was cut (a prefix of a longer one)."},
                        "names": NAMES,
                        "diagnosis": {"type": "string",
                                      "description": "One-line reading of the string, including why it gives no name."},
                    },
                }},
            },
        },
        "summary": {
            "type": "object",
            "required": ["strings", "named", "unnamed"],
            "properties": {
                "strings": {"type": "integer", "minimum": 0},
                "named": {"type": "integer", "minimum": 0},
                "unnamed": {"type": "integer", "minimum": 0},
            },
        },
        "options": OPTIONS,
    },
}


def _classify_strings(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    config = ctx.import_core(PLUGIN_ID, PACKAGE, "config")
    engine = ctx.import_core(PLUGIN_ID, PACKAGE, "engine")
    options, problems = _options(config, args)
    strings = args["analysis"]["strings"]
    results: List[Dict[str, Any]] = []
    named = 0
    for index, item in enumerate(strings):
        if index % 256 == 0:
            ctx.check()
        address = parse_address(item["address"], f"analysis.strings[{index}].address")
        text, complete = _cap_text(item["value"], item.get("complete", True), options.max_string_length)
        names = _names(engine, text, complete, options)
        if names:
            named += 1
        elif not args["include_unnamed"]:
            continue
        results.append(
            {
                "address": hex_address(address),
                "excerpt": text[:MAX_EXCERPT_CHARS],
                "length": len(item["value"]),
                "complete": complete,
                "names": names,
                "diagnosis": engine.diagnose_string(text, options, complete=complete),
            }
        )
    if not strings:
        ctx.warn("analysis.strings is empty: there is nothing to classify")
    elif not named:
        ctx.warn("none of the supplied strings carries a usable function name under the selected kinds")
    data = {
        "results": ctx.page(results, args["offset"], args["limit"]),
        "summary": {"strings": len(strings), "named": named, "unnamed": len(strings) - named},
        "options": _option_summary(options),
    }
    return ToolResult(data, warnings=problems)


CLASSIFY_ANALYSIS_SCHEMA = object_schema(
    {
        "strings": _strings_field(
            "Strings to classify, as {address, value} records: one per entry of Binary Ninja's string list "
            "(bn_strings, list_strings or list_all_strings: address -> address, the string text -> value)."
        ),
    },
    ["strings"],
    description="Strings obtained from Binary Ninja.",
)


# ---------------------------------------------------------------------------
# magic-strings.resolve_names
# ---------------------------------------------------------------------------

EVIDENCE = {
    "type": "object",
    "required": ["string_address", "excerpt", "kind", "confidence", "role", "via_data", "shared_by"],
    "properties": {
        "string_address": HEX,
        "excerpt": {"type": "string"},
        "kind": {"enum": list(KINDS)},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "role": {"enum": ["name_arg", "expression_arg", "log", "file_arg", "format_value", None]},
        "via_data": {"type": "boolean"},
        "shared_by": {"type": "integer", "minimum": 1},
    },
}

RESOLVE_DATA_SCHEMA = {
    "type": "object",
    "required": ["renames", "rejections", "inferred_loggers", "stats", "options"],
    "properties": {
        "renames": {
            **PAGE,
            "properties": {
                "items": {"type": "array", "items": {
                    "type": "object",
                    "required": ["address", "old_name", "new_name", "score", "evidence", "evidence_count",
                                 "alternatives"],
                    "properties": {
                        "address": HEX,
                        "old_name": {"type": ["string", "null"], "description": "The function's current name, or "
                                     "null when it is not among analysis.functions (treated as unnamed)."},
                        "new_name": {"type": "string", "description": "The proposed name."},
                        "score": {"type": "number",
                                  "description": "Score of the winning candidate (0-1; higher is stronger)."},
                        "evidence": {"anyOf": [{"type": "null"}, EVIDENCE],
                                     "description": "The strongest piece of evidence for the winning name, or null."},
                        "evidence_count": {"type": "integer", "minimum": 0,
                                           "description": "Total pieces of evidence for the winning name."},
                        "alternatives": {
                            "type": "array", "maxItems": MAX_ALTERNATIVES,
                            "description": "Other candidate names for this function, best first.",
                            "items": {
                                "type": "object",
                                "required": ["name", "score"],
                                "properties": {"name": {"type": "string"}, "score": {"type": "number"}},
                            },
                        },
                    },
                }},
            },
        },
        "rejections": {
            "type": "object",
            "required": ["total", "counts", "items"],
            "properties": {
                "total": {"type": "integer", "minimum": 0},
                "counts": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 1},
                           "description": "Rejection reason (snake_cased) mapped to how many candidates it rejected."},
                "items": {"type": "array", "maxItems": MAX_REJECTIONS_LISTED, "items": {
                    "type": "object",
                    "required": ["address", "name", "score", "reason", "meaning", "winner"],
                    "properties": {
                        "address": dict(NULLABLE_HEX, description="Function the candidate was for; null when the "
                                        "candidate itself was malformed."),
                        "name": {"type": "string", "description": "The rejected candidate name."},
                        "score": {"type": "number", "description": "Score of the rejected candidate."},
                        "reason": {
                            "enum": ["conflict", "tie", "ambiguous", "competing_names", "shared_name", "superseded",
                                     "name_taken", "already_named", "below_threshold", "duplicate", "invalid_name",
                                     "invalid", "limit"],
                            "description": "Why the candidate was not used (the rejection reason, snake_cased).",
                        },
                        "meaning": {"type": "string", "description": "Human-readable explanation of the reason."},
                        "winner": dict(NULLABLE_HEX, description="Address that won the name for conflict/tie "
                                       "rejections; null otherwise."),
                    },
                }},
            },
        },
        "inferred_loggers": {
            "type": "array",
            "maxItems": MAX_LOGGERS_LISTED,
            "items": {
                "type": "object",
                "required": ["address", "name", "callers", "description"],
                "properties": {"address": HEX, "name": {"type": "string"},
                               "callers": {"type": "integer", "minimum": 0,
                                           "description": "How many call sites were judged logging calls."},
                               "description": {"type": "string",
                                               "description": "Why this function is judged a logging function."}},
            },
        },
        "stats": {
            "type": "object",
            "required": [
                "strings_supplied",
                "strings_in_code_sections",
                "string_records",
                "strings_used",
                "candidates",
                "functions_with_candidates",
                "referencing_functions",
                "call_sites_examined",
                "log_functions",
                "xrefs_ignored",
                "truncated",
            ],
            "properties": dict(
                {name: {"type": "integer", "minimum": 0} for name in [
                    "strings_supplied", "strings_in_code_sections", "string_records", "strings_used", "candidates",
                    "functions_with_candidates", "referencing_functions", "call_sites_examined", "log_functions",
                    "xrefs_ignored"]},
                truncated={"type": "boolean",
                           "description": "Whether the core stopped collecting candidates at one of its limits."},
            ),
        },
        "options": {
            "type": "object",
            "required": [
                "kinds",
                "keep_scope",
                "max_name_length",
                "max_string_length",
                "threshold",
                "margin",
                "max_claimants",
                "max_refs_per_string",
                "detect_log_calls",
                "infer_log_functions",
                "follow_data_refs",
            ],
            "properties": {
                "kinds": {"type": "array", "items": {"enum": list(KINDS)},
                          "description": "The string kinds that were allowed to give a name (sorted)."},
                "keep_scope": {"type": "boolean", "description": "Whether C++ scopes were kept, joined with ::."},
                "max_name_length": {"type": "integer", "minimum": 0,
                                    "description": "Longest proposed name, in characters."},
                "max_string_length": {"type": "integer", "minimum": 0,
                                      "description": "Characters of each string that were examined."},
                "threshold": {"type": "number", "minimum": 0, "maximum": 1,
                              "description": "Lowest score that became a rename."},
                "margin": {"type": "number", "minimum": 0, "maximum": 1,
                           "description": "A function whose best two names scored within this margin was left alone."},
                "max_claimants": {"type": "integer", "minimum": 1,
                                  "description": "A name claimed by more functions than this was treated as a "
                                  "module or class tag and not used."},
                "max_refs_per_string": {"type": "integer", "minimum": 1,
                                        "description": "Strings referenced by more functions than this were ignored."},
                "detect_log_calls": {"type": "boolean",
                                     "description": "Whether call sites were used to find logging/assertion calls."},
                "infer_log_functions": {"type": "boolean",
                                        "description": "Whether unnamed logging functions were inferred."},
                "follow_data_refs": {"type": "boolean",
                                     "description": "Whether strings reached only through data structures were "
                                     "credited."},
            },
        },
    },
}


#: Bytes per code unit of the codecs the supplied strings are re-encoded with to map byte addresses to text.
_UNIT_BYTES = {"latin-1": 1, "utf-8": 1, "utf-16-le": 2, "utf-32-le": 4}


def _codec(encoding: Optional[str], value: str) -> Optional[str]:
    """The codec that maps byte offsets inside the string to characters, or None when it cannot be known.

    Binary Ninja's string types decode as the plugin's ``bn_adapter.string_encoding`` does: AsciiString as
    latin-1, Utf8String as utf-8, Utf16String/Utf32String as UTF-16/UTF-32 (the byte order does not change
    where a code unit starts).  Without a type only ASCII text has a known byte layout.
    """
    if encoding is None:
        return "latin-1" if value.isascii() else None
    key = "".join(character for character in encoding.lower() if character.isalnum())
    if "utf32" in key or "ucs4" in key:
        return "utf-32-le"
    if "utf16" in key or "ucs2" in key or "wide" in key or "wchar" in key:
        return "utf-16-le"
    if "utf8" in key:
        return "utf-8"
    return "latin-1"


class _StringTable:
    """The supplied strings by address: exact lookups, and addresses inside a string.

    The plugin resolves a pointer into the inside of a string (a tail-merged ``"header"`` inside
    ``"parse_header"``, a literal inside a Rust or Go blob) to the text decoded from that byte
    (``bn_adapter._StringIndex.text_at`` / ``read_string(at=...)``) and cuts ``(pointer, length)`` slices to
    that many bytes (``read_string(exact_bytes=...)``).  Here each string is re-encoded in its own encoding
    to find the same bytes; an address that does not start a character decodes to nothing, as there.
    """

    def __init__(self, entries: Dict[int, Tuple[str, bool, Optional[str]]], max_chars: int) -> None:
        self.entries = entries
        self.max_chars = max_chars
        self.starts = sorted(entries)
        self._encoded: Dict[int, Optional[bytes]] = {}

    def _raw(self, start: int) -> Optional[bytes]:
        if start not in self._encoded:
            value, _complete, codec = self.entries[start]
            raw: Optional[bytes] = None
            if codec is not None:
                try:
                    raw = value.encode(codec)
                except UnicodeEncodeError:  # e.g. a lone surrogate, or text outside latin-1
                    raw = None
            self._encoded[start] = raw
        return self._encoded[start]

    def _locate(self, address: int) -> Optional[Tuple[int, bytes, str]]:
        """``(offset, bytes, codec)`` of the string containing ``address`` (None when none does)."""
        index = bisect.bisect_right(self.starts, address) - 1
        if index < 0:
            return None
        start = self.starts[index]
        codec = self.entries[start][2]
        raw = self._raw(start) if codec is not None else None
        if raw is None or codec is None:
            return None
        offset = address - start
        if offset >= len(raw) or offset % _UNIT_BYTES[codec]:
            return None
        return offset, raw, codec

    def lookup(self, address: int) -> Optional[Tuple[str, bool]]:
        """``(text, complete)`` from ``address`` on, at most ``max_chars`` characters; None when not in a string."""
        entry = self.entries.get(address)
        if entry is not None:
            return _cap_text(entry[0], entry[1], self.max_chars)
        located = self._locate(address)
        if located is None:
            return None
        offset, raw, codec = located
        start = address - offset
        value, complete, _codec_ = self.entries[start]
        if _UNIT_BYTES[codec] == 1 and value.isascii():  # one byte per character
            return _cap_text(value[offset : offset + self.max_chars + 1], complete, self.max_chars)
        if codec == "utf-8" and 0x80 <= raw[offset] < 0xC0:
            return None  # a continuation byte: not the start of a character
        if codec == "utf-16-le" and 0xDC <= raw[offset + 1] < 0xE0:
            return None  # a low surrogate: inside a character
        window = raw[offset : offset + 4 * (self.max_chars + 2)]
        # The start is a character boundary of validly encoded text, so only a character cut at the end of
        # the window can fail to decode; that one lies beyond max_chars and is dropped.
        text = window.decode(codec, errors="ignore").split("\x00", 1)[0]
        return _cap_text(text, complete, self.max_chars)

    def cut(self, address: int, size: int) -> Optional[str]:
        """The text of exactly ``size`` bytes from ``address`` (``read_string(exact_bytes=size)``), or None."""
        located = self._locate(address)
        if located is None:
            return None
        offset, raw, codec = located
        if not 0 < size <= len(raw) - offset:
            return None
        try:
            text = raw[offset : offset + size].decode(codec)  # strict: a cut character is no text
        except UnicodeDecodeError:
            return None
        return text.split("\x00", 1)[0][: self.max_chars]

    def remaining(self, address: int) -> int:
        """Bytes from ``address`` to the end of the string containing it (0 when none does)."""
        located = self._locate(address)
        return 0 if located is None else len(located[1]) - located[0]

    def unit(self, address: int) -> int:
        """Bytes per code unit of the string containing ``address``."""
        located = self._locate(address)
        return 1 if located is None else _UNIT_BYTES[located[2]]


def _parse_strings(
    analysis: Dict[str, Any], options: Any, ctx: CallContext
) -> Tuple[Dict[int, Tuple[str, bool, Optional[str]]], Dict[int, Dict[str, Any]], int]:
    """Supplied strings by address (outside the code sections), their raw items, and how many were dropped."""
    sections = []
    for index, section in enumerate(analysis.get("code_sections", [])):
        start = parse_address(section["start"], f"analysis.code_sections[{index}].start")
        end = parse_address(section["end"], f"analysis.code_sections[{index}].end")
        if end <= start:
            raise InputError(f"analysis.code_sections[{index}] is empty or reversed: end must be above start")
        sections.append((start, end))
    entries: Dict[int, Tuple[str, bool, Optional[str]]] = {}
    items: Dict[int, Dict[str, Any]] = {}
    in_code = 0
    for index, item in enumerate(analysis["strings"]):
        if index % 256 == 0:
            ctx.check()
        address = parse_address(item["address"], f"analysis.strings[{index}].address")
        if address in entries:
            raise InputError(
                f"analysis.strings[{index}] repeats the address {hex_address(address)}; supply each string once",
                details={"path": f"$.analysis.strings[{index}].address"},
            )
        if any(start <= address < end for start, end in sections):
            # Bytes in a code section are instructions that happen to decode as text (the plugin skips them).
            in_code += 1
            continue
        # The full value is kept: an address deep inside a long string still decodes from there, and the
        # table caps every text it hands out at max_string_length characters.
        value = item["value"]
        entries[address] = (value, item.get("complete", True), _codec(item.get("encoding"), value))
        items[address] = item
    return entries, items, in_code


def _resolve_names(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    config = ctx.import_core(PLUGIN_ID, PACKAGE, "config")
    engine = ctx.import_core(PLUGIN_ID, PACKAGE, "engine")
    models = ctx.import_core(PLUGIN_ID, PACKAGE, "models")
    callsites = ctx.import_core(PLUGIN_ID, PACKAGE, "callsites")
    logfuncs = ctx.import_core(PLUGIN_ID, PACKAGE, "logfuncs")
    classifiers = ctx.import_core(PLUGIN_ID, PACKAGE, "classifiers")
    report = ctx.import_core(PLUGIN_ID, PACKAGE, "report")
    analysis = args["analysis"]
    options, problems = _options(
        config,
        args,
        threshold=args["threshold"],
        margin=args["margin"],
        max_claimants=args["max_claimants"],
        max_refs_per_string=args["max_refs_per_string"],
        detect_log_calls=args["detect_log_calls"],
        infer_log_functions=args["infer_log_functions"],
        follow_data_refs=args["follow_data_refs"],
        extra_log_functions=args["extra_log_functions"],
    )
    for message in problems:
        ctx.warn(message)

    # 1. Strings and the functions that reference them (bn_adapter.collect: code references over the whole
    #    string range, then data references for name strings that no code references).
    entries, items, in_code = _parse_strings(analysis, options, ctx)
    table = _StringTable(entries, options.max_string_length)
    supplied_sites = analysis.get("call_sites")
    site_args: Dict[int, Tuple[Optional[int], ...]] = {}  # call instruction -> constant arguments
    for index, site in enumerate(supplied_sites or ()):
        if index % 1024 == 0:
            ctx.check()
        address = parse_address(site["address"], f"analysis.call_sites[{index}].address")
        site_args.setdefault(
            address,
            tuple(
                None if value is None else parse_address(value, f"analysis.call_sites[{index}].args[]")
                for value in site.get("args", [])
            ),
        )
    code_refs: Dict[int, Dict[int, None]] = {}  # target -> functions; first seen first
    sources: Dict[int, List[int]] = {}  # target -> referencing instructions (the first 16, as the plugin reads)
    matched: Dict[int, Tuple[str, bool]] = {}
    ignored_xrefs = 0
    for index, xref in enumerate(analysis["xrefs"]):
        if index % 1024 == 0:
            ctx.check()
        target = parse_address(xref["to"], f"analysis.xrefs[{index}].to")
        function = parse_address(xref["function"], f"analysis.xrefs[{index}].function")
        source = parse_address(xref["from"], f"analysis.xrefs[{index}].from")
        found = matched.get(target) or table.lookup(target)
        if found is None:
            ignored_xrefs += 1
            continue
        matched[target] = found
        code_refs.setdefault(target, {})[function] = None
        listed = sources.setdefault(target, [])
        if len(listed) < 16:
            listed.append(source)

    # As bn_adapter.collect: only a target whose text carries a name (possibly once cut to the length passed
    # next to it) becomes a record, and only when no more than max_refs_per_string functions reference it.
    limit = options.max_refs_per_string
    pending: List[Tuple[int, str, bool, Tuple[int, ...], Tuple[int, ...], bool]] = []
    for position, target in enumerate(sorted(code_refs)):
        if position % 256 == 0:
            ctx.check()
        text, complete = matched[target]
        if engine.classify_for_naming(text, options, complete=complete) is None:
            # The slice length counts code units (characters); the table's remaining length counts bytes.
            unit = table.unit(target)
            size = _slice_length(
                sources[target], site_args, target, min(options.max_string_length, table.remaining(target) // unit)
            )
            sliced = None if size is None else table.cut(target, size * unit)
            if sliced is None or sliced == text or engine.classify_for_naming(sliced, options) is None:
                continue
            text, complete = sliced, True
        functions = tuple(sorted(code_refs[target]))
        if len(functions) > limit:
            continue
        pending.append((target, text, complete, functions, (), False))
    if options.follow_data_refs:
        for position, address in enumerate(sorted(items)):
            if position % 256 == 0:
                ctx.check()
            item = items[address]
            data_functions = item.get("data_ref_functions", [])
            if address in code_refs or not data_functions:
                continue
            text, complete = table.lookup(address) or ("", False)
            if engine.classify_for_naming(text, options, complete=complete) is None:
                continue
            functions = tuple(sorted({parse_address(value, "a data_ref_functions entry") for value in data_functions}))
            if len(functions) > limit:
                continue
            pending.append((address, text, complete, functions, functions, bool(item.get("source_location", False))))
    starts = sorted({function for entry in pending for function in entry[3]})
    ctx.check()

    # 2. Call sites of the referencing functions and the roles of the strings they pass (callsites.analyze_calls).
    analysis_result = callsites.EMPTY_ANALYSIS
    if options.detect_log_calls and starts:
        if supplied_sites is None:
            ctx.warn(
                "analysis.call_sites was not supplied: strings passed to logging and assertion functions get no "
                "role bonus, so scores can be lower than inside Binary Ninja"
            )
        else:
            matcher, matcher_warnings = logfuncs.build_log_matcher(options.extra_log_functions)
            for message in matcher_warnings:
                ctx.warn(message)
            per_caller: Dict[int, int] = {caller: 0 for caller in starts}
            sites = []
            for index, site in enumerate(supplied_sites):
                if index % 1024 == 0:
                    ctx.check()
                caller = parse_address(site["caller"], f"analysis.call_sites[{index}].caller")
                # The plugin inspects only the functions that reference a name string, and at most
                # MAX_CALL_SITES_PER_FUNCTION calls of each (bn_adapter.MAX_CALL_SITES).
                if caller not in per_caller or per_caller[caller] >= MAX_CALL_SITES_PER_FUNCTION:
                    continue
                per_caller[caller] += 1
                callee = site.get("callee")
                address = parse_address(site["address"], f"analysis.call_sites[{index}].address")
                sites.append(
                    callsites.CallSite(
                        caller,
                        address,
                        None if callee is None else parse_address(callee, f"analysis.call_sites[{index}].callee"),
                        tuple(dict.fromkeys(name for name in site.get("callee_names", []) if name)),
                        tuple(
                            None if value is None else parse_address(value, f"analysis.call_sites[{index}].args[]")
                            for value in site.get("args", [])
                        ),
                    )
                )
            texts = _argument_texts(sites, table, classifiers, callsites.is_function_text)
            analysis_result = callsites.analyze_calls(sites, texts, matcher, infer=options.infer_log_functions)
    ctx.check()

    records = []
    for address, text, complete, functions, data_functions, source_location in pending:
        roles = {function: analysis_result.role(function, address) for function in functions}
        records.append(
            models.StringRecord(
                address,
                text,
                functions,
                tuple(f for f, role in roles.items() if role in (callsites.ROLE_LOG, callsites.ROLE_FILE)),
                complete,
                tuple(f for f, role in roles.items() if role == callsites.ROLE_NAME),
                tuple(f for f, role in roles.items() if role == callsites.ROLE_EXPRESSION),
                data_functions,
                source_location,
                tuple(f for f, role in roles.items() if role == callsites.ROLE_VALUE),
            )
        )

    # 3. Function names and the names that already exist in the binary.
    supplied_functions: Dict[int, Tuple[str, bool]] = {}
    for index, function in enumerate(analysis.get("functions", [])):
        address = parse_address(function["address"], f"analysis.functions[{index}].address")
        supplied_functions[address] = (function["name"], function.get("auto", True))
    functions = [
        models.FunctionRecord(address, *supplied_functions[address]) for address in starts if address in supplied_functions
    ]
    unknown = [address for address in starts if address not in supplied_functions]
    if unknown:
        ctx.warn(
            f"{len(unknown)} referencing function(s) have no entry in analysis.functions (first: "
            f"{hex_address(unknown[0])}) and are treated as unnamed; supply their current names so that named "
            "functions are never proposed for renaming"
        )
    reserved = set(analysis.get("reserved_names", []))
    reserved.update(name for name, _auto in supplied_functions.values())

    # 4. The plan (engine.plan_names); it is cancellable.
    plan = engine.plan_names(records, functions, options, reserved_names=reserved, should_cancel=ctx.should_stop)
    if plan.cancelled:
        ctx.check()  # raises timeout or cancelled
        raise InternalError("the naming run stopped although the call was neither cancelled nor out of time")
    if plan.truncated:
        ctx.mark_truncated("the core stopped collecting candidates at one of its limits; some names may be missing")

    # plan.candidate / plan.candidates_for scan every candidate: index them once (same order and choice).
    by_function: Dict[int, List[Any]] = {}
    for candidate in plan.candidates:
        by_function.setdefault(candidate.address, []).append(candidate)
    renames = []
    for position, action in enumerate(plan.actions):
        if position % 1024 == 0:
            ctx.check()
        own = by_function.get(action.address, [])
        candidate = next((item for item in own if item.name == action.new_name), None)
        best = candidate.best_evidence if candidate is not None else None
        renames.append(
            {
                "address": hex_address(action.address),
                "old_name": action.old_name,
                "new_name": action.new_name,
                "score": action.score,
                "evidence": None if best is None else _evidence(best),
                "evidence_count": 0 if candidate is None else len(candidate.evidence),
                "alternatives": [
                    {"name": other.name, "score": other.score}
                    for other in sorted(own, key=lambda item: (-item.score, item.name))
                    if other.name != action.new_name
                ][:MAX_ALTERNATIVES],
            }
        )
    rejected = list(plan.rejected)
    if len(rejected) > MAX_REJECTIONS_LISTED:
        ctx.mark_truncated(
            f"only the first {MAX_REJECTIONS_LISTED} of {len(rejected)} rejected candidates are listed; "
            "rejections.counts covers all of them"
        )
    loggers = list(analysis_result.inferred)  # bn_adapter.build_plan reports these as plan.inferred_loggers
    if len(loggers) > MAX_LOGGERS_LISTED:
        ctx.mark_truncated(f"only the first {MAX_LOGGERS_LISTED} of {len(loggers)} inferred loggers are listed")
    if not entries:
        ctx.warn("analysis.strings holds no string outside the code sections: there is nothing to name")
    elif not code_refs and not any(entry[4] for entry in pending):
        ctx.warn(
            "no supplied cross-reference points at or into a supplied string: without them no function can be "
            "named (fill analysis.xrefs from get_xrefs_to for each string)"
        )
    elif not plan.actions:
        ctx.warn("no rename is proposed for the supplied data (see rejections for the candidates that were turned down)")
    if ignored_xrefs:
        ctx.warn(f"{ignored_xrefs} cross-reference(s) do not point at or into a supplied string and were ignored")

    data = {
        "renames": ctx.page(renames, args["offset"], args["limit"]),
        "rejections": {
            "total": len(rejected),
            "counts": {reason.replace("-", "_"): count for reason, count in sorted(plan.rejection_counts().items())},
            "items": [
                {
                    "address": None if item.address is None else hex_address(item.address),
                    "name": item.name,
                    "score": item.score,
                    "reason": item.reason.replace("-", "_"),
                    "meaning": report.rejection_meaning(item.reason),
                    "winner": None if item.winner is None else hex_address(item.winner),
                }
                for item in rejected[:MAX_REJECTIONS_LISTED]
            ],
        },
        "inferred_loggers": [
            {"address": hex_address(item.address), "name": item.name, "callers": item.callers,
             "description": item.description}
            for item in loggers[:MAX_LOGGERS_LISTED]
        ],
        "stats": {
            "strings_supplied": len(analysis["strings"]),
            "strings_in_code_sections": in_code,
            "string_records": len(records),
            "strings_used": plan.strings_used,
            "candidates": len(plan.candidates),
            "functions_with_candidates": len({candidate.address for candidate in plan.candidates}),
            "referencing_functions": len(starts),
            "call_sites_examined": analysis_result.sites_examined,
            "log_functions": len(analysis_result.log_functions),
            "xrefs_ignored": ignored_xrefs,
            "truncated": plan.truncated,
        },
        "options": dict(
            _option_summary(options),
            threshold=options.threshold,
            margin=options.margin,
            max_claimants=options.max_claimants,
            max_refs_per_string=options.max_refs_per_string,
            detect_log_calls=options.detect_log_calls,
            infer_log_functions=options.infer_log_functions,
            follow_data_refs=options.follow_data_refs,
        ),
    }
    return ToolResult(data)


def _evidence(item: Any) -> Dict[str, Any]:
    return {
        "string_address": hex_address(item.string_address),
        "excerpt": item.excerpt,
        "kind": item.kind.value.lower(),
        "confidence": item.confidence,
        "role": _role(item.role),
        "via_data": item.via_data,
        "shared_by": item.shared_by,
    }


def _argument_texts(
    sites: Sequence[Any],
    table: _StringTable,
    classifiers: Any,
    is_function_text: Optional[Callable[[str], bool]] = None,
) -> Dict[int, str]:
    """Text of every call argument that points at or into a supplied string (``bn_adapter._argument_texts``).

    A pointer followed by a smaller length argument is a ``(pointer, length)`` slice (Rust and Go literals are
    not NUL-terminated) and is cut to that length in code units, except for format strings, which stay whole.
    With ``is_function_text`` (``callsites.is_function_text``), a function name or signature whose cut is no
    longer one stays whole too: it is a C string followed by ``__LINE__``, a flag or an error code.
    """
    texts: Dict[int, str] = {}
    slices: Dict[int, int] = {}
    for site in sites:
        for position, value in enumerate(site.args):
            if value is None:
                continue
            if value not in texts:
                found = table.lookup(value)
                if found is None or not found[0]:
                    continue
                texts[value] = found[0]
            following = site.args[position + 1] if position + 1 < len(site.args) else None
            if (
                following is not None
                and 0 < following < len(texts[value])
                and not classifiers.has_printf_conversion(texts[value])
            ):
                slices.setdefault(value, following)
    for value, size in slices.items():
        # The length counts code units: size * unit bytes, decoded strictly (a cut character keeps the text whole).
        sliced = table.cut(value, size * table.unit(value))
        if sliced:
            if is_function_text is not None and is_function_text(texts[value]) and not is_function_text(sliced):
                continue  # a C string followed by __LINE__, a flag or an error code, not a Rust or Go slice
            texts[value] = sliced
    return texts


def _slice_length(
    sources: Sequence[int], site_args: Dict[int, Tuple[Optional[int], ...]], target: int, limit: int
) -> Optional[int]:
    """Length of a ``(pointer, length)`` slice passed next to ``target`` at its references (``bn_adapter._slice_length``).

    The plugin reads the parameters of the call at each referencing instruction; here those are the supplied
    call sites whose address is the ``from`` of a cross-reference to ``target``.  The most frequent length wins
    (the first one seen on a tie).
    """
    lengths: Dict[int, int] = {}
    for source in sources:
        args = site_args.get(source)
        if args is None:
            continue
        for index, value in enumerate(args[: MAX_CALL_ARGS - 1]):
            if value == target and index + 1 < len(args):  # a pointer in the last slot has no length after it
                length = args[index + 1]
                if length is not None and 0 < length <= limit:
                    lengths[length] = lengths.get(length, 0) + 1
    if not lengths:
        return None
    return max(lengths, key=lambda length: lengths[length])


def _address_list(description: str) -> Dict[str, Any]:
    # No uniqueItems: jsonschema checks a list that mixes integers and strings pair by pair, which takes over a
    # second for 4096 addresses -- for every string of a request, before the deadline can stop it.  Duplicate
    # addresses are merged when the list is read.
    return {
        "type": "array",
        "maxItems": MAX_REFS_PER_STRING,
        "items": address_schema("Start address of a function."),
        "description": description + " Repeated addresses count once.",
    }


NULLABLE_ADDRESS = dict(address_schema("A constant argument value (a pointer), or null when not constant."))
NULLABLE_ADDRESS["type"] = ["integer", "string", "null"]

RESOLVE_ANALYSIS_SCHEMA = object_schema(
    {
        "strings": _strings_field(
            "The binary's strings, as {address, value} records: every entry of Binary Ninja's string list (bn_strings, "
            "list_strings or list_all_strings), including format strings, because the roles of call arguments are "
            "decided from their texts.",
            {
                "data_ref_functions": _address_list(
                    "Optional: functions that reach this string only through a data structure (a table of pointers "
                    "they reference; bn_refs_from / get_xrefs_to on the structure). Used only when no code "
                    "cross-reference points at the string."
                ),
                "source_location": {
                    "type": "boolean",
                    "description": "Optional: true when that structure is a std::source_location record, so the "
                    "string certainly is the function name.",
                },
            },
        ),
        "xrefs": {
            "type": "array",
            "maxItems": MAX_XREFS,
            "description": "Code cross-references to the strings, as {from, to, function}: for each string call "
            "get_xrefs_to (or bn_xrefs) on its address and add every code reference: from = the referencing "
            "instruction, to = the referenced address (the string start, or an address inside a single-byte "
            "string), function = the start address of the function that contains the reference.",
            "items": object_schema(
                {
                    "from": address_schema("Address of the referencing instruction."),
                    "to": address_schema("Referenced address: a string start or an address inside a string."),
                    "function": address_schema("Start address of the function containing the reference."),
                },
                ["from", "to", "function"],
            ),
        },
        "functions": {
            "type": "array",
            "maxItems": MAX_FUNCTIONS,
            "description": "Current names of the functions, as {address, name, auto} from bn_functions: auto is false "
            "for a name the user chose (such a function is never renamed). At least every referencing function; "
            "the names of all functions also count as names already in use.",
            "items": object_schema(
                {
                    "address": address_schema("Function start address."),
                    "name": {"type": "string", "maxLength": MAX_SYMBOL_CHARS, "description": "Current function name."},
                    "auto": {
                        "type": "boolean",
                        "description": "True (default) for an automatic name such as sub_401000; false for a user name.",
                    },
                },
                ["address", "name"],
            ),
        },
        "call_sites": {
            "type": "array",
            "maxItems": MAX_CALL_SITES,
            "description": "Calls made by the referencing functions, from their MLIL (get_il with MLIL, or "
            "bn_callees for the callee): {caller, address, callee, callee_names, args} with args = the constant "
            "value of each call parameter in order (null when not constant). Lets the core recognise strings "
            "passed to logging and assertion functions; calls in other functions are ignored.",
            "items": object_schema(
                {
                    "caller": address_schema("Start address of the calling function."),
                    "address": address_schema("Address of the call instruction."),
                    "callee": dict(
                        address_schema("Resolved call target, if known."), type=["integer", "string", "null"]
                    ),
                    "callee_names": {
                        "type": "array",
                        "maxItems": MAX_CALLEE_NAMES,
                        "items": {"type": "string", "maxLength": MAX_SYMBOL_CHARS},
                        "description": "Symbol names of the call target (function name, import name).",
                    },
                    "args": {
                        "type": "array",
                        "maxItems": MAX_CALL_ARGS,
                        "items": NULLABLE_ADDRESS,
                        "description": "Constant value of each argument in order; null for non-constant arguments.",
                    },
                },
                ["caller", "address"],
            ),
        },
        "reserved_names": {
            "type": "array",
            "maxItems": MAX_RESERVED_NAMES,
            "items": {"type": "string", "maxLength": MAX_SYMBOL_CHARS},
            "description": "Other symbol names already in the binary (list_imports, list_exports, data symbols); a "
            "proposed name that is taken is rejected.",
        },
        "code_sections": {
            "type": "array",
            "maxItems": MAX_CODE_SECTIONS,
            "description": "Code sections as {start, end} (end exclusive) from list_sections: strings inside them are "
            "instruction bytes that decode as text and are ignored, as the plugin does.",
            "items": object_schema(
                {
                    "start": address_schema("First address of the code section."),
                    "end": address_schema("First address after the code section."),
                },
                ["start", "end"],
            ),
        },
    },
    ["strings", "xrefs"],
    description="String, cross-reference, function and call data obtained from Binary Ninja.",
)


# ---------------------------------------------------------------------------
# magic-strings.decode_string
# ---------------------------------------------------------------------------

DECODE_DATA_SCHEMA = {
    "type": "object",
    "required": ["file_offset", "encoding", "text", "length", "terminated", "complete", "names", "diagnosis", "options"],
    "properties": {
        "file_offset": {"type": "integer", "minimum": 0},
        "encoding": {"enum": ["ascii", "latin-1", "utf-8", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"]},
        "text": {"type": "string"},
        "length": {"type": "integer", "minimum": 0},
        "terminated": {"type": "boolean"},
        "complete": {"type": "boolean"},
        "names": NAMES,
        "diagnosis": {"type": "string"},
        "options": OPTIONS,
    },
}


def _before_nul_unit(data: Any, unit: int) -> bytes:
    """``data`` up to (not including) its first all-zero code unit of ``unit`` bytes."""
    raw = bytes(data)
    zero = bytes(unit)
    for position in range(0, len(raw) - unit + 1, unit):
        if raw[position : position + unit] == zero:
            return raw[:position]
    return raw


def _decode_string(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    binary = ctx.binary  # any format: strings live in PE, ELF, Mach-O and raw dumps alike
    textdecode = ctx.import_core(PLUGIN_ID, PACKAGE, "textdecode")
    errors = ctx.import_core(PLUGIN_ID, PACKAGE, "errors")
    config = ctx.import_core(PLUGIN_ID, PACKAGE, "config")
    engine = ctx.import_core(PLUGIN_ID, PACKAGE, "engine")
    offset = args["file_offset"]
    if offset >= binary.size:
        raise InputError(
            f"file_offset {offset} is past the end of {binary.name} ({binary.size} bytes)",
            details={"file_size": binary.size},
        )
    max_chars = args["max_chars"]
    requested = args["encoding"]
    window = binary.data[offset : offset + textdecode.max_bytes_for("utf-32-le", max_chars)]
    if requested == "utf-16":
        # The plugin guesses from the string's own bytes (Binary Ninja knows where it ends); a file window runs
        # on past the terminator, so guess from the code units before the first NUL unit only.
        encoding = textdecode.guess_utf16_encoding(_before_nul_unit(window[:512], 2))
    elif requested == "utf-32":
        encoding = textdecode.guess_utf32_encoding(window)
    else:
        encoding = textdecode.normalize_encoding(requested)
    raw = window[: textdecode.max_bytes_for(encoding, max_chars)]
    try:
        decoded = textdecode.decode_c_string(raw, encoding, max_chars=max_chars, strict=args["strict"])
    except errors.ParseError as exc:
        raise InputError(
            f"the bytes at file offset {offset} are not a valid {encoding} string ({exc}); try another encoding "
            "or offset, or pass strict=false to replace undecodable bytes",
            details={"file_offset": offset, "encoding": encoding},
        ) from None
    # As bn_adapter.read_string: text that runs into the end of the file is complete there.
    complete = decoded.complete and (decoded.terminated or offset + len(raw) >= binary.size)
    options, problems = _options(
        config, dict(args, max_string_length=max(MIN_STRING_LENGTH, min(max_chars, MAX_STRING_CHARS)))
    )
    for message in problems:
        ctx.warn(message)
    text, examined_complete = _cap_text(decoded.text, complete, options.max_string_length)
    if not decoded.text:
        ctx.warn(f"the string at file offset {offset} is empty (a NUL right at the offset)")
    return {
        "file_offset": offset,
        "encoding": encoding,
        "text": decoded.text,
        "length": len(decoded.text),
        "terminated": decoded.terminated,
        "complete": complete,
        "names": _names(engine, text, examined_complete, options),
        "diagnosis": engine.diagnose_string(text, options, complete=examined_complete),
        "options": _option_summary(options),
    }


# ---------------------------------------------------------------------------
# the tools
# ---------------------------------------------------------------------------

_naming = _naming_arguments()

TOOLS = [
    define_tool(
        name="magic-strings.resolve_names",
        title="Propose function names from debug strings",
        description=(
            "Propose names for unnamed functions from the debug and log strings they reference (assertion "
            "messages, log prefixes, __FUNCTION__/__PRETTY_FUNCTION__ signatures, __FILE__ paths, bare __func__), "
            "exactly as the Magic Strings plugin plans them inside Binary Ninja: call sites decide whether a "
            "string is passed as the function-name argument of a logging or assertion call, candidates are scored "
            "and conflicts resolved. Returns the proposed renames (old name, new name, score, best evidence, "
            "alternatives), why other candidates were rejected, the logging functions inferred from how they are "
            "called, and statistics. Nothing is renamed: apply the names you accept with rename_function."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=[
            "bn_strings",
            "list_strings",
            "list_all_strings",
            "get_xrefs_to",
            "bn_xrefs",
            "bn_refs_from",
            "bn_functions",
            "get_il",
            "bn_callees",
            "list_imports",
            "list_exports",
            "list_sections",
        ],
        input_schema=object_schema(
            {
                "analysis": RESOLVE_ANALYSIS_SCHEMA,
                **_naming,
                "threshold": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 1,
                    "default": 0.5,
                    "description": "Lowest score that becomes a rename (default 0.5, the plugin's).",
                },
                "margin": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 1,
                    "default": 0.05,
                    "description": "A function whose best two names score within this margin is left alone (default 0.05).",
                },
                "max_claimants": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 1_000_000,
                    "default": 2,
                    "description": "A name claimed by more functions than this is a module or class tag and is not "
                    "used (default 2).",
                },
                "max_refs_per_string": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_REFS_PER_STRING,
                    "default": DEFAULT_MAX_REFS_PER_STRING,
                    "description": "Strings referenced by more functions than this are ignored (default 64).",
                },
                "detect_log_calls": {
                    "type": "boolean",
                    "default": True,
                    "description": "Use analysis.call_sites to find strings passed to logging and assertion calls.",
                },
                "infer_log_functions": {
                    "type": "boolean",
                    "default": True,
                    "description": "Recognise unnamed logging functions (sub_...) from how they are called.",
                },
                "follow_data_refs": {
                    "type": "boolean",
                    "default": True,
                    "description": "Credit strings reached only through data structures (data_ref_functions).",
                },
                "extra_log_functions": {
                    "type": "array",
                    "maxItems": MAX_EXTRA_LOG_FUNCTIONS,
                    "items": {"type": "string", "maxLength": MAX_PATTERN_CHARS},
                    "default": [],
                    "description": "Extra logging function names or */? patterns (my_trace, *_log).",
                },
                "offset": dict(offset_schema("Index of the first proposed rename to return."), maximum=MAX_OFFSET),
                "limit": limit_schema(100, 1000, "Most proposed renames to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_resolve_names,
        data_schema=RESOLVE_DATA_SCHEMA,
    ),
    define_tool(
        name="magic-strings.classify_strings",
        title="Classify strings that carry function names",
        description=(
            "Classify strings from Binary Ninja's string list: for each, the function names it carries (kind: "
            "assert, log_prefix, qualified_name, file_path or identifier; confidence; the sanitized name) and a "
            "one-line diagnosis that also says why a string gives no name. Strings without a name are left out "
            "unless include_unnamed is true."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_strings", "list_strings", "list_all_strings", "list_strings_filter"],
        input_schema=object_schema(
            {
                "analysis": CLASSIFY_ANALYSIS_SCHEMA,
                **_naming,
                "include_unnamed": {
                    "type": "boolean",
                    "default": False,
                    "description": "Also list the strings that carry no usable name, with the reason.",
                },
                "offset": dict(offset_schema("Index of the first result to return."), maximum=MAX_OFFSET),
                "limit": limit_schema(100, 1000, "Most results to return (default 100)."),
            },
            ["analysis"],
        ),
        impl=_classify_strings,
        data_schema=CLASSIFY_DATA_SCHEMA,
    ),
    define_tool(
        name="magic-strings.decode_string",
        title="Decode and classify the string at a file offset",
        description=(
            "Decode the NUL-terminated string at a file offset with the plugin's strict C-string decoder (ascii, "
            "latin-1, utf-8, utf-16/utf-32 with a given or guessed byte order), then say which function names it "
            "carries and why or why not. Returns the text, whether a terminator was found, whether the text is "
            "complete, the names and a diagnosis."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "file_offset": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_FILE_OFFSET,
                    "description": "Position of the string's first byte in the file.",
                },
                "encoding": {
                    "enum": list(DECODE_ENCODINGS),
                    "default": "utf-8",
                    "description": "Text encoding (default utf-8); utf-16 and utf-32 guess the byte order from a BOM "
                    "or the position of the zero bytes.",
                },
                "max_chars": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_DECODE_CHARS,
                    "default": DEFAULT_MAX_CHARS,
                    "description": f"Most characters to decode (default {DEFAULT_MAX_CHARS}).",
                },
                "strict": {
                    "type": "boolean",
                    "default": True,
                    "description": "Fail on invalid or truncated data (default); false replaces it with U+FFFD.",
                },
                "kinds": _kinds_schema(),
                "keep_scope": _naming["keep_scope"],
                "max_name_length": _naming["max_name_length"],
            },
            ["path", "file_offset"],
        ),
        impl=_decode_string,
        data_schema=DECODE_DATA_SCHEMA,
    ),
]
