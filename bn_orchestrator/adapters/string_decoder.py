"""Adapter for the string-decoder plugin (String Decoder): decode encoded strings with recipes and search keys.

The plugin's core decodes byte strings with *recipes* (pipelines of ciphers, encodings and compressors such as
``xor_single(0x55) | base64_decode``), locates encoded strings in raw bytes by their storage layout, splits string
tables, and brute-forces the keys of simple ciphers.  None of that needs Binary Ninja analysis, so most tools take
their bytes from a file (``raw_bytes``, positions are *file offsets*) or from the arguments (``none``).  Decoding the
strings passed to every call of a decryptor function does need Binary Ninja: the call sites and the constant values
of their arguments come from its analysis.  ``string-decoder.decode_call_sites`` therefore takes them, with the bytes
of the binary the strings and keys live in, from the caller (``bn_analysis``) and never derives them from a file.

Core API used (``string_decoder.core``): ``recipe.parse_recipe`` / ``recipe.format_recipe``;
``engine.decode_bytes`` / ``engine.make_outcome`` / ``engine.encoded_length`` / ``engine.DecodeOutcome``;
``extract.extract`` / ``extract.window_size`` / ``extract.window_offset`` / ``extract.effective_terminator``;
``table.split_blob`` / ``table.split_terminated``; ``bruteforce.brute_force`` / ``bruteforce.brute_force_many`` /
``bruteforce.estimate_key_lengths``; ``pipeline.step_names`` / ``pipeline.step_spec``; ``scoring.decode_text`` and
``scoring.DEFAULT_THRESHOLD``; ``refs.ArgRef`` / ``refs.MemRef`` / ``refs.format_ref``; and the error base class
``errors.DecoderError``.  The core raises only ``DecoderError`` subclasses for bad input, so catching that class is
precise.  It keeps no mutable module-level state, so calls need no lock.
"""

from __future__ import annotations

import bisect
import json
import re
import types
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ..errors import InputError, LimitExceededError, UnsupportedBinaryError
from .base import (
    BN_ANALYSIS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    SAFE_INTEGER,
    CallContext,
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

PLUGIN_ID = "string-decoder"
PACKAGE = "string_decoder"

# Constants mirrored from the core, so that the schemas can be built without importing it (the tests check that
# they still agree with the core).
TERMINATORS = ("auto", "none", "nul", "wnul")  # extract.TERMINATORS
LAYOUTS = ("fixed", "cstring", "wstring", "prefix8", "prefix16le", "prefix16be", "prefix32le", "prefix32be",
           "prefix32le_before", "delphi")  # extract.LAYOUTS
LENGTH_UNITS = (1, 2, 4)  # extract.LENGTH_UNITS
MAX_STRING_BYTES = 1 << 20  # extract.MAX_STRING_BYTES: the longest string the core locates
MAX_LENGTH_DELTA = 1 << 16  # extract.MAX_LENGTH_DELTA
MAX_RECIPE_CHARS = 65536  # recipe.MAX_RECIPE_CHARS
MAX_STEPS = 32  # pipeline.MAX_STEPS
FAMILIES = ("xor_single", "add_sub", "rol_byte", "not", "xor_index", "xor_chain", "xor_multi", "xor_rol", "rol_xor",
            "xor_add", "add_xor", "xor_rolling")  # bruteforce.FAMILIES
AGGREGATES = ("mean", "min")  # bruteforce.AGGREGATES
MAX_BRUTE_BYTES = 1 << 20  # bruteforce.MAX_INPUT_BYTES: total bytes one search may score
MAX_KEY_LENGTH = 64  # bruteforce.MAX_KEY_LENGTH
MAX_REF_BYTES = 1 << 16  # refs.MAX_REF_BYTES (and the plugin's MAX_KEY_READ): longest @ADDRESS:LENGTH read
ENCODINGS = ("ascii", "utf-8", "utf-16le", "utf-16be", "binary")  # scoring.decode_text

# Bounds of this adapter (sized for what a model can relay and read).
MAX_DATA_BYTES = MAX_STRING_BYTES  # one encoded string in the arguments
MAX_TABLE_BYTES = 1 << 20  # the plugin's MAX_TABLE_BLOB: largest string table region decoded at once
MAX_FILE_OFFSET = (1 << 31) - 1  # files are at most 2 GiB
MAX_TEXT_CHARS = 1024  # decoded text returned per string (the output preview carries the size)
MAX_OUTCOME_WARNINGS = 16
MAX_TOP = 100  # candidates one brute-force call returns
MAX_SAMPLES = 1000  # encrypted strings one brute-force call scores together
MAX_SHOWN_OUTPUTS = 10  # decoded strings listed per candidate (all of them are scored)
MAX_KEY_LENGTH_HINTS = 8
MAX_CALL_SITES = 5000
MAX_ARGUMENTS = 32  # refs.MAX_ARGUMENT + 1: $arg0 .. $arg31
MAX_MEMORY_BLOCKS = 4096
MAX_BLOCK_BYTES = 1 << 20
MAX_PLACEHOLDERS = 64
MAX_MEMORY_BYTES = 16 * 1024 * 1024  # all supplied memory blocks together
MIN_CONSTANT = -(1 << 63)  # most negative constant argument (taken modulo the address size, as the plugin does)
CONSTANT_PATTERN = r"^-?(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$"
RESPONSE_SHARE = 0.75  # share of the server's response limit one page of decoded strings may use
MAX_SITE_OUTCOMES = 4096  # decoded strings remembered per call (call sites passing the same string decode alike)
MAX_REMEMBERED_BYTES = MAX_MEMORY_BYTES  # resolved key bytes (and bound recipes) remembered per call
_CHECK_EVERY = 64
_SAFE_INT = (1 << 53) - 1

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
HEX_OR_NULL = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
PREVIEW = {
    "type": "object",
    "required": ["hex", "size", "truncated"],
    "properties": {"hex": {"type": "string"}, "size": {"type": "integer", "minimum": 0},
                   "truncated": {"type": "boolean"}},
}
PAGE_KEYS = ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]

OUTCOME_PROPERTIES: Dict[str, Any] = {
    "ok": {"type": "boolean"},
    "error": {"type": ["string", "null"]},
    "text": {"type": ["string", "null"], "maxLength": MAX_TEXT_CHARS},
    "text_truncated": {"type": "boolean"},
    "encoding": {"enum": list(ENCODINGS) + [None]},
    "score": {"type": "number", "minimum": 0, "maximum": 1},
    "plausible": {"type": "boolean"},
    "output": PREVIEW,
    "source": PREVIEW,
    "encoded_length": {"type": "integer", "minimum": 0},
    "terminator_width": {"type": "integer", "minimum": 0, "maximum": 2},
    "warnings": {"type": "array", "maxItems": MAX_OUTCOME_WARNINGS, "items": {"type": "string"}},
}
OUTCOME_SCHEMA = {"type": "object", "required": sorted(OUTCOME_PROPERTIES), "properties": OUTCOME_PROPERTIES}


def _outcome_item(extra: Dict[str, Any]) -> Dict[str, Any]:
    properties = dict(OUTCOME_PROPERTIES)
    properties.update(extra)
    return {"type": "object", "required": sorted(properties), "properties": properties}


def _page_schema(item: Dict[str, Any]) -> Dict[str, Any]:
    return {"type": "object", "required": PAGE_KEYS,
            "properties": {"items": {"type": "array", "items": item}, "total": {"type": "integer", "minimum": 0}}}


COUNTS = {"type": "object", "required": ["total", "decoded", "failed", "plausible"],
          "properties": {name: {"type": "integer", "minimum": 0} for name in ("total", "decoded", "failed", "plausible")}}
STRING_LOCATION = {
    "type": "object",
    "required": ["file_offset", "data_offset", "length", "consumed", "complete"],
    "properties": {"file_offset": {"type": "integer", "minimum": 0}, "data_offset": {"type": "integer", "minimum": 0},
                   "length": {"type": "integer", "minimum": 0}, "consumed": {"type": "integer", "minimum": 0},
                   "complete": {"type": "boolean"}},
}
CANDIDATE = {
    "type": "object",
    "required": ["rank", "family", "recipe", "steps", "score", "rank_score", "penalty", "text", "text_truncated",
                 "encoding", "outputs", "outputs_total"],
    "properties": {
        "rank": {"type": "integer", "minimum": 1, "description": "Position of the candidate, best first (1 is best)."},
        "family": {"type": "string", "description": "Cipher family of the candidate (a families value, or the "
                   "single step's name)."},
        "recipe": {"type": "string", "description": "Complete recipe that decodes with this key (string-decoder "
                   "steps joined by '|')."},
        "steps": {"type": "array", "maxItems": 2 + 2 * MAX_STEPS,
                  "description": "Config of each searched step, in order.",
                  "items": {"type": "object",
                            "properties": {"name": {"type": "string",
                                                    "description": "Step name (a recipe step such as xor_single)."}},
                            "description": "A step's `name` and its parameter values (byte parameters as hex "
                            "strings, large integers as hex)."}},
        "score": {"type": "number", "description": "Plausibility score of the decoded strings, 0 to 1."},
        "rank_score": {"type": "number", "description": "Internal ranking score (score before the penalty and "
                       "rescoring); use `score` to judge plausibility."},
        "penalty": {"type": "number", "minimum": 0, "description": "Penalty subtracted from the score when ranking."},
        "text": {"type": "string", "maxLength": MAX_TEXT_CHARS,
                 "description": "Decoded text of the first string with this key."},
        "text_truncated": {"type": "boolean", "description": "True when `text` was cut to MAX_TEXT_CHARS "
                           "characters."},
        "encoding": {"enum": list(ENCODINGS), "description": "Encoding the decoded text was read as."},
        "outputs": {"type": "array", "maxItems": MAX_SHOWN_OUTPUTS,
                    "description": "Decoded preview of up to MAX_SHOWN_OUTPUTS of the strings (all are scored).",
                    "items": {"type": "object",
                              "required": ["text", "text_truncated", "encoding", "score", "size"],
                              "properties": {
                                  "text": {"type": "string", "maxLength": MAX_TEXT_CHARS,
                                           "description": "Decoded text of this string."},
                                  "text_truncated": {"type": "boolean",
                                                     "description": "True when this text was cut to MAX_TEXT_CHARS."},
                                  "encoding": {"enum": list(ENCODINGS),
                                               "description": "Encoding this string was read as."},
                                  "score": {"type": "number",
                                            "description": "Plausibility score of this string, 0 to 1."},
                                  "size": {"type": "integer", "minimum": 0,
                                           "description": "Length in bytes of this decoded output."},
                              }}},
        "outputs_total": {"type": "integer", "minimum": 1, "description": "Total strings decoded with this key "
                          "(outputs lists at most MAX_SHOWN_OUTPUTS of them)."},
    },
}
KEY_LENGTHS = {
    "type": ["array", "null"],
    "maxItems": MAX_KEY_LENGTH_HINTS,
    "items": {"type": "object", "required": ["length", "coincidence"],
              "properties": {"length": {"type": "integer", "minimum": 1, "maximum": MAX_KEY_LENGTH},
                             "coincidence": {"type": "number"}}},
}

# ---------------------------------------------------------------------------
# argument schemas
# ---------------------------------------------------------------------------

RECIPE_SCHEMA = {
    "type": "string",
    "maxLength": MAX_RECIPE_CHARS,
    "description": (
        "Decoder recipe: steps joined by '|', applied left to right, for example `xor_single(0x55)`, "
        "`base64_decode | rc4(key=\"secret\", drop=256)` or `aes_cbc_decrypt(key=hex:00112233445566778899aabbccddeeff, "
        "iv=data[0:16]) | pkcs7_unpad`. Byte parameters are \"text\" (UTF-8) or hex:0102ff; data[START:END] takes "
        "bytes from the step input. string-decoder.list_steps lists every step and its parameters; "
        "string-decoder.parse_recipe checks a recipe."
    ),
}
TERMINATOR_SCHEMA = {
    "type": "string",
    "enum": list(TERMINATORS),
    "default": "auto",
    "description": (
        "Where the decoded string ends: auto (an aligned NUL UTF-16 unit when the text is UTF-16, else a NUL byte; "
        "default, as in the plugin), nul, wnul, or none (keep every decoded byte)."
    ),
}
THRESHOLD_SCHEMA = {
    "type": "number",
    "minimum": 0,
    "maximum": 1,
    "description": "Plausibility score (0-1) above which a decoded string counts as plausible; default: the plugin's (0.5).",
}
FILE_OFFSET_SCHEMA = {"type": "integer", "minimum": 0, "maximum": MAX_FILE_OFFSET,
                      "description": "Position of the encoded string in the file (a file offset, not a virtual address)."}


def _layout_properties(subject: str = "string") -> Dict[str, Any]:
    return {
        "layout": {
            "type": "string",
            "enum": list(LAYOUTS),
            "default": "cstring",
            "description": (
                f"How the encoded {subject} is stored: fixed (exactly `length` bytes), cstring / wstring (up to a NUL "
                "byte / an aligned NUL UTF-16 unit), prefix8, prefix16le, prefix16be, prefix32le, prefix32be (a length "
                "prefix, then the bytes), prefix32le_before (a 32-bit length in the 4 bytes before the string, as in a "
                "Delphi AnsiString) or delphi (the same, counting UTF-16 characters). Default cstring."
            ),
        },
        "length": {"type": "integer", "minimum": 1, "maximum": MAX_STRING_BYTES,
                   "description": "Size in bytes of a `fixed` string (required for that layout, ignored by the others)."},
        "max_length": {"type": "integer", "minimum": 1, "maximum": MAX_STRING_BYTES,
                       "description": "Longest string accepted, in bytes (default: the plugin's, 4096)."},
        "prefix_unit": {"type": "integer", "enum": list(LENGTH_UNITS), "default": 1,
                        "description": "Bytes per element counted by a length prefix (1, 2 or 4; default 1)."},
        "prefix_delta": {"type": "integer", "minimum": -MAX_LENGTH_DELTA, "maximum": MAX_LENGTH_DELTA, "default": 0,
                         "description": "Added to a length prefix, for counts that include or exclude a terminator "
                                        "(default 0)."},
    }


def _brute_properties() -> Dict[str, Any]:
    return {
        "families": {
            "type": "array",
            "minItems": 1,
            "maxItems": len(FAMILIES),
            "uniqueItems": True,
            "items": {"type": "string", "enum": list(FAMILIES)},
            "description": (
                "Cipher families to search: xor_single, add_sub, rol_byte, not, xor_index (the default set), "
                "xor_chain, xor_multi (repeating XOR keys, solved column by column), xor_rol, rol_xor, and the slow "
                "65,025-key families xor_add, add_xor, xor_rolling."
            ),
        },
        "top": {"type": "integer", "minimum": 1, "maximum": MAX_TOP, "default": 10,
                "description": f"Most candidates to return, best first (default 10, at most {MAX_TOP})."},
        "terminator": TERMINATOR_SCHEMA,
        "sample": {"type": "integer", "minimum": 1, "maximum": MAX_BRUTE_BYTES,
                   "description": "Bytes of each string every key is first scored on (default: the plugin's, 256); "
                                  "the best candidates are then decoded and scored in full."},
        "aggregate": {"type": "string", "enum": list(AGGREGATES), "default": "mean",
                      "description": "How the scores of several strings combine: mean (default) or min."},
        "pre_recipe": {"type": "string", "maxLength": MAX_RECIPE_CHARS,
                       "description": "Recipe run before the searched cipher, for example `base64_decode`."},
        "post_recipe": {"type": "string", "maxLength": MAX_RECIPE_CHARS,
                        "description": "Recipe run after the searched cipher, for example `pkcs7_unpad`; "
                                       "candidates it rejects are skipped."},
        "max_key_length": {"type": "integer", "minimum": 2, "maximum": MAX_KEY_LENGTH,
                           "description": "Longest repeating XOR key tried by xor_multi (default: the plugin's, 16)."},
        "crib_hex": hex_bytes_schema(
            "Known plaintext bytes (hex; for text, its UTF-8 or UTF-16LE bytes) that fix xor_multi key bytes.", 4096),
        "crib_offset": {"type": "integer", "minimum": 0, "maximum": MAX_BRUTE_BYTES,
                        "description": "Position of the crib in the decoded string; searched for when left out."},
        "terminated": {"type": "boolean", "default": False,
                       "description": "The last encrypted byte of each string is an encrypted NUL (default false)."},
    }


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _core(ctx: CallContext, *modules: str) -> Any:
    """The core modules a call uses, imported lazily through the plugin manager (``errors`` always included)."""
    return types.SimpleNamespace(**{name: ctx.import_core(PLUGIN_ID, PACKAGE, name) for name in ("errors",) + modules})


def _clip(text: str) -> Tuple[str, bool]:
    if len(text) > MAX_TEXT_CHARS:
        return text[:MAX_TEXT_CHARS], True
    return text, False


def _json_value(value: Any) -> Any:
    """A step parameter value in JSON form: bytes as hex, references as their text, large integers as hex."""
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value if -_SAFE_INT <= value <= _SAFE_INT else hex(value)
    if isinstance(value, float):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    return str(value)


def _pipeline(core: Any, text: str, what: str = "recipe", *, placeholders: bool = False) -> Any:
    """Parse a recipe; ``$argN`` / ``@ADDRESS:LENGTH`` placeholders are refused unless ``placeholders``."""
    try:
        pipeline = core.recipe.parse_recipe(text)
    except core.errors.DecoderError as exc:
        raise InputError(f"the {what} is invalid: {exc}") from None
    found = pipeline.placeholders
    if found and not placeholders:
        shown = ", ".join(str(item) for item in found)
        raise InputError(
            f"the {what} uses {shown}, which only gets a value at a call site of a decryptor in a Binary Ninja "
            "database; write the value into the recipe (an integer, or key bytes as hex:...) or use "
            "string-decoder.decode_call_sites"
        )
    return pipeline


def _optional_pipeline(core: Any, args: Dict[str, Any], name: str) -> Any:
    text = args.get(name)
    if text is None or not text.strip():
        return None
    pipeline = _pipeline(core, text, name)
    return pipeline or None


def _threshold(core: Any, args: Dict[str, Any]) -> Tuple[Dict[str, Any], float]:
    """Keyword options for the core and the threshold in effect (the core's default unless given)."""
    if "threshold" in args:
        return {"threshold": args["threshold"]}, float(args["threshold"])
    return {}, float(core.scoring.DEFAULT_THRESHOLD)


def _outcome(core: Any, outcome: Any) -> Dict[str, Any]:
    """The curated form of a core ``DecodeOutcome``."""
    text, cut = _clip(outcome.text) if outcome.ok else (None, False)
    warnings = list(outcome.warnings)
    return {
        "ok": outcome.ok,
        "error": outcome.error,
        "text": text,
        "text_truncated": cut,
        "encoding": outcome.encoding if outcome.ok else None,
        "score": round(float(outcome.score), 6),
        "plausible": bool(outcome.plausible),
        "output": bytes_preview(outcome.output),
        "source": bytes_preview(outcome.source),
        "encoded_length": core.engine.encoded_length(outcome),
        "terminator_width": outcome.terminator_width,
        "warnings": warnings[:MAX_OUTCOME_WARNINGS],
    }


def _counts(outcomes: Sequence[Any]) -> Dict[str, int]:
    decoded = sum(1 for item in outcomes if item.ok)
    return {"total": len(outcomes), "decoded": decoded, "failed": len(outcomes) - decoded,
            "plausible": sum(1 for item in outcomes if item.ok and item.plausible)}


def _json_size(value: Any) -> int:
    """The UTF-8 JSON size of ``value`` plus a separator (a lone surrogate counts as its U+FFFD replacement)."""
    text = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    return len(text.encode("utf-8", "surrogatepass")) + 1


def _budget(ctx: CallContext) -> int:
    return max(1024, int(ctx.config.max_response_bytes * RESPONSE_SHARE))


def _fit(ctx: CallContext, items: List[Dict[str, Any]], what: str) -> List[Dict[str, Any]]:
    """The leading ``items`` whose JSON fits the response budget (at least one; marks the data truncated)."""
    budget = _budget(ctx)
    used = 0
    for count, item in enumerate(items):
        used += _json_size(item)
        if count and used > budget:
            ctx.mark_truncated(f"only {count} of the {len(items)} {what} fit the response size limit")
            return items[:count]
    return items


def _fit_page(ctx: CallContext, page: Dict[str, Any], what: str) -> Dict[str, Any]:
    """``page`` (of curated items) cut short, with ``truncated`` and ``next_offset``, when it would not fit."""
    kept = _fit(ctx, page["items"], what)
    if len(kept) < page["returned"]:
        end = page["offset"] + len(kept)
        ctx.warn(f"continue with offset={end} for the next {what}")
        page.update(items=kept, returned=len(kept), truncated=True, next_offset=end)
    return page


def _failed(core: Any, address: Optional[int], message: str, source: bytes = b"") -> Any:
    """A failed outcome, as the plugin records it for a string it could not locate or decode."""
    return core.engine.DecodeOutcome(address, source, b"", 0.0, False, "", "binary", message)


def _require_bytes(ctx: CallContext) -> Any:
    binary = ctx.binary
    if binary.size == 0:
        raise UnsupportedBinaryError(f"{binary.name} is empty: there are no encoded bytes to decode")
    return binary


def _source(args: Dict[str, Any], *, require_length: bool = True) -> Dict[str, Any]:
    """The string layout arguments as ``extract`` keyword arguments (core defaults for those left out)."""
    if require_length and args["layout"] == "fixed" and "length" not in args:
        raise InputError("the fixed layout needs `length` (the size of the encoded string in bytes)")
    source = {"length": args.get("length"), "unit": args["prefix_unit"], "delta": args["prefix_delta"]}
    if "max_length" in args:
        source["max_length"] = args["max_length"]
    return source


def _locate(core: Any, binary: Any, args: Dict[str, Any]) -> Tuple[Any, int, List[str]]:
    """Find the encoded string at ``file_offset``: ``(Extracted, offset of its bytes, warnings)``."""
    layout = args["layout"]
    file_offset = args["file_offset"]
    source = _source(args)
    if file_offset >= binary.size:
        raise InputError(f"file offset {file_offset} is past the end of {binary.name} ({binary.size} bytes)")
    max_length = source.get("max_length", core.extract.DEFAULT_MAX_LENGTH)
    size = core.extract.window_size(layout, source["length"], max_length)
    start = file_offset + core.extract.window_offset(layout)
    if start < 0:
        raise InputError(f"the {layout} layout stores the length {-core.extract.window_offset(layout)} bytes before "
                         f"the string, but file offset {file_offset} leaves no room for it")
    buffer = binary.data[start:start + size]
    try:
        found = core.extract.extract(buffer, layout, **source)
    except core.errors.DecoderError as exc:
        raise InputError(f"no {layout} string at file offset {file_offset} of {binary.name}: {exc}") from None
    notes = []
    if not found.complete:
        if len(buffer) < size:
            notes.append(f"{binary.name} ends before the string's terminator: the string may be truncated")
        else:
            notes.append(f"no terminator within {max_length} bytes: the string may be truncated")
    return found, start + found.offset, notes


def _location(args: Dict[str, Any], found: Any, data_offset: int) -> Dict[str, Any]:
    return {"file_offset": args["file_offset"], "data_offset": data_offset, "length": len(found.data),
            "consumed": found.consumed, "complete": found.complete}


# ---------------------------------------------------------------------------
# decode
# ---------------------------------------------------------------------------

def _decode_one(core: Any, pipeline: Any, data: bytes, args: Dict[str, Any], terminator: str,
                notes: Sequence[str], where: str) -> Tuple[Dict[str, Any], float]:
    options, threshold = _threshold(core, args)
    outcome = core.engine.decode_bytes(pipeline, data, terminator=terminator, warnings=tuple(notes), **options)
    if not outcome.ok:  # the recipe does not fit the bytes: the caller can change either
        raise InputError(f"the recipe failed on {where}: {outcome.error}",
                         details={"source": bytes_preview(outcome.source)})
    return _outcome(core, outcome), threshold


def _decode_bytes(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx, "recipe", "engine", "scoring")
    data = parse_hex_bytes(args["data_hex"], "data_hex")
    if not data:
        raise InputError("data_hex is empty; pass the encoded bytes to decode")
    pipeline = _pipeline(core, args["recipe"])
    result, threshold = _decode_one(core, pipeline, data, args, args["terminator"], (), f"the {len(data)} bytes given")
    return {"recipe": core.recipe.format_recipe(pipeline), "steps": len(pipeline), "terminator": args["terminator"],
            "threshold": threshold, "result": result}


def _decode_at(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx, "recipe", "engine", "extract", "scoring")
    binary = _require_bytes(ctx)
    pipeline = _pipeline(core, args["recipe"])
    found, data_offset, notes = _locate(core, binary, args)
    terminator = core.extract.effective_terminator(args["terminator"], args["layout"])
    for note in notes:
        ctx.warn(note)
    if not found.data:
        ctx.warn(f"the {args['layout']} string at file offset {args['file_offset']} is empty")
    result, threshold = _decode_one(core, pipeline, found.data, args, terminator, notes,
                                    f"the {len(found.data)} bytes at file offset {data_offset}")
    return {"recipe": core.recipe.format_recipe(pipeline), "layout": args["layout"], "terminator": terminator,
            "threshold": threshold, "string": _location(args, found, data_offset), "result": result}


def _decode_table(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx, "recipe", "engine", "table", "scoring")
    binary = _require_bytes(ctx)
    pipeline = _pipeline(core, args["recipe"])
    start, length, kind = args["file_offset"], args["length"], args["kind"]
    if kind == "stride" and "stride" not in args:
        raise InputError("the stride kind needs `stride` (the size of each record in bytes)")
    if start >= binary.size:
        raise InputError(f"file offset {start} is past the end of {binary.name} ({binary.size} bytes)")
    buffer = binary.data[start:start + length]
    if len(buffer) < length:
        ctx.warn(f"the region runs past the end of {binary.name}: only {len(buffer)} of {length} bytes were decoded")
    options, threshold = _threshold(core, args)
    terminator = args["terminator"]
    entries: List[Tuple[int, Any]] = []
    try:
        if kind in ("nul_decoded", "wnul_decoded"):  # table.DECODED_SPLIT_KINDS: the separators are encrypted too
            if pipeline.alignment != 1:
                raise InputError(f"the {kind} kind splits the decoded region at decoded NULs, which needs a byte-wise "
                                 "recipe (decoded byte i comes from encoded byte i); this recipe changes the data length")
            try:
                full = pipeline.apply(buffer)
            except core.errors.DecoderError as exc:
                raise InputError(f"the recipe failed on the {len(buffer)}-byte region: {exc}") from None
            width = 2 if kind == "wnul_decoded" else 1
            pieces = core.table.split_terminated(full, width)
            for number, (offset, plain) in enumerate(pieces):
                if number % _CHECK_EVERY == 0:
                    ctx.check()
                end = offset + len(plain)
                cut = width if full[end:end + width] == b"\x00" * width else 0
                entries.append((offset, core.engine.make_outcome(
                    buffer[offset:end + cut], plain, full_output=full[offset:end + cut], terminator_width=cut,
                    alignment=1, **options)))
        else:
            cut_at = "wnul" if kind == "wnul" and terminator == "auto" else terminator
            pieces = core.table.split_blob(buffer, kind, args.get("stride", 0))
            for number, (offset, data) in enumerate(pieces):
                if number % _CHECK_EVERY == 0:
                    ctx.check()
                entries.append((offset, core.engine.decode_bytes(pipeline, data, terminator=cut_at, **options)))
    except core.errors.DecoderError as exc:  # only the core's entry cap remains for schema-valid arguments
        raise LimitExceededError(f"the region holds too many strings ({exc}); decode a smaller region") from None
    listed = [entry for entry in entries if not args["plausible_only"] or (entry[1].ok and entry[1].plausible)]
    page = ctx.page(listed, args["offset"], args["limit"])
    page["items"] = [dict({"file_offset": start + offset}, **_outcome(core, outcome)) for offset, outcome in page["items"]]
    page = _fit_page(ctx, page, "entries")
    if not entries:
        ctx.warn("the region holds no strings for this table kind")
    return {"recipe": core.recipe.format_recipe(pipeline), "kind": kind, "terminator": terminator,
            "threshold": threshold, "region": {"file_offset": start, "length": len(buffer)},
            "counts": _counts([outcome for _, outcome in entries]),
            "entries": page}


# ---------------------------------------------------------------------------
# brute force
# ---------------------------------------------------------------------------

def _brute(core: Any, ctx: CallContext, samples: List[bytes], args: Dict[str, Any]) -> Dict[str, Any]:
    """Run the key search over ``samples`` and curate the candidates."""
    if sum(len(item) for item in samples) > MAX_BRUTE_BYTES:
        raise LimitExceededError(f"brute force scores at most {MAX_BRUTE_BYTES} bytes per call; pass fewer or "
                                 "shorter strings", details={"max_bytes": MAX_BRUTE_BYTES})
    families = list(args.get("families") or core.bruteforce.DEFAULT_FAMILIES)
    pre = _optional_pipeline(core, args, "pre_recipe")
    post = _optional_pipeline(core, args, "post_recipe")
    stopped: List[bool] = []

    def should_cancel() -> bool:  # remembers whether the search was really cut short
        if ctx.should_stop():
            stopped.append(True)
            return True
        return False

    options: Dict[str, Any] = {"top": args["top"], "terminator": args["terminator"], "should_cancel": should_cancel,
                               "pre": pre, "post": post, "terminated": args["terminated"]}
    if "crib_hex" in args:
        options["crib"] = parse_hex_bytes(args["crib_hex"], "crib_hex")
    for name in ("sample", "max_key_length", "crib_offset"):
        if name in args:
            options[name] = args[name]
    try:
        if len(samples) == 1:
            candidates = core.bruteforce.brute_force(samples[0], families, **options)
        else:
            candidates = core.bruteforce.brute_force_many(samples, families, aggregate=args["aggregate"], **options)
    except core.errors.DecoderError as exc:
        raise InputError(f"the key search rejected its input: {exc}") from None
    if stopped:
        ctx.mark_truncated("the search stopped at the time limit: the candidates are the best found so far")
    hints = None
    if "xor_multi" in families and pre is None:
        lengths = core.bruteforce.estimate_key_lengths(
            samples, args.get("max_key_length", core.bruteforce.DEFAULT_MAX_KEY_LENGTH))
        hints = [{"length": length, "coincidence": value} for length, value in lengths[:MAX_KEY_LENGTH_HINTS]]
    if not candidates:
        ctx.warn("no key of the searched families produced mostly printable output")
    curated = _fit(ctx, [_candidate(core, rank, candidate, pre, post) for rank, candidate in enumerate(candidates, 1)],
                   "candidates")
    return {"families": families, "strings": len(samples), "candidates": curated, "key_lengths": hints,
            "exhaustive": not stopped}


def _candidate(core: Any, rank: int, candidate: Any, pre: Any, post: Any) -> Dict[str, Any]:
    outputs = []
    scores = list(candidate.per_string) or [candidate.score] * len(candidate.outputs)
    for output, score in list(zip(candidate.outputs, scores))[:MAX_SHOWN_OUTPUTS]:
        text, encoding = core.scoring.decode_text(output)
        clipped, cut = _clip(text)
        outputs.append({"text": clipped, "text_truncated": cut, "encoding": encoding, "score": round(float(score), 6),
                        "size": len(output)})
    text, encoding = core.scoring.decode_text(candidate.output)
    clipped, cut = _clip(text)
    return {
        "rank": rank,
        "family": candidate.family,
        "recipe": core.recipe.format_recipe(candidate.recipe_config(pre, post)),
        "steps": [{key: _json_value(value) for key, value in step.items()} for step in candidate.steps],
        "score": round(float(candidate.score), 6),
        "rank_score": float(candidate.rank_score),
        "penalty": round(float(candidate.penalty), 6),
        "text": clipped,
        "text_truncated": cut,
        "encoding": encoding,
        "outputs": outputs,
        "outputs_total": len(candidate.outputs),
    }


def _find_keys(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx, "bruteforce", "recipe", "scoring")
    samples = [parse_hex_bytes(text, f"samples_hex[{index}]") for index, text in enumerate(args["samples_hex"])]
    if not any(samples):
        raise InputError("every string in samples_hex is empty; pass the encrypted bytes to search a key for")
    return _brute(core, ctx, samples, args)


def _find_keys_at(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx, "bruteforce", "recipe", "scoring", "extract")
    binary = _require_bytes(ctx)
    found, data_offset, notes = _locate(core, binary, args)
    for note in notes:
        ctx.warn(note)
    if not found.data:
        raise InputError(f"the {args['layout']} string at file offset {args['file_offset']} is empty; there is "
                         "nothing to search a key for")
    data = _brute(core, ctx, [found.data], args)
    data["string"] = _location(args, found, data_offset)
    return data


# ---------------------------------------------------------------------------
# call sites (bn_analysis)
# ---------------------------------------------------------------------------

class _Memory:
    """Bytes of the binary the caller supplied: non-overlapping ``(address, bytes)`` blocks."""

    def __init__(self, blocks: Sequence[Dict[str, Any]]) -> None:
        parsed = []
        total = 0
        for index, block in enumerate(blocks):
            address = parse_address(block["address"], f"analysis.memory[{index}].address")
            total += len(block["data_hex"]) // 2
            if total > MAX_MEMORY_BYTES:
                raise LimitExceededError(
                    f"the supplied memory holds more than {MAX_MEMORY_BYTES} bytes (at analysis.memory[{index}]); send "
                    "only the blocks holding the strings, pointers and keys the call sites use",
                    details={"max_bytes": MAX_MEMORY_BYTES})
            data = parse_hex_bytes(block["data_hex"], f"analysis.memory[{index}].data_hex")
            if data:  # an empty block holds nothing to read
                parsed.append((address, data, index))
        parsed.sort(key=lambda item: (item[0], item[2]))
        for (first, data, one), (second, _, other) in zip(parsed, parsed[1:]):
            if second < first + len(data):
                raise InputError(f"analysis.memory[{one}] and analysis.memory[{other}] overlap at {hex_address(second)}; "
                                 "merge them into one block")
        self._starts = [item[0] for item in parsed]
        self._blocks = [(item[0], item[1]) for item in parsed]

    def read(self, address: int, length: int) -> bytes:
        """Up to ``length`` contiguous bytes at ``address`` (following adjacent blocks; empty when not supplied)."""
        out = bytearray()
        index = bisect.bisect_right(self._starts, address) - 1
        position = address
        while index >= 0 and index < len(self._blocks) and len(out) < length:
            start, data = self._blocks[index]
            if not start <= position < start + len(data):
                break
            piece = data[position - start:position - start + length - len(out)]
            out += piece
            position += len(piece)
            index += 1
        return bytes(out)

    def pointer(self, address: int, size: int, endian: str) -> Optional[int]:
        data = self.read(address, size)
        if len(data) < size:
            return None
        return int.from_bytes(data, endian)  # type: ignore[arg-type]


class _Site:
    """One call site: its address, its function and its constant arguments (masked to the address size)."""

    def __init__(self, index: int, entry: Dict[str, Any], mask: int) -> None:
        where = f"analysis.call_sites[{index}]"
        self.address = parse_address(entry["address"], f"{where}.address")
        function = entry.get("function")
        self.function = None if function is None else parse_address(function, f"{where}.function")
        self.arguments = [None if value is None else _constant(value, f"{where}.arguments[{number}]") & mask
                          for number, value in enumerate(entry.get("arguments", []))]

    def constant(self, index: int) -> Optional[int]:
        return self.arguments[index] if index < len(self.arguments) else None


_CONSTANT = re.compile(CONSTANT_PATTERN)


def _constant(value: Any, name: str) -> int:
    """A constant argument: an address-like value, or a negative one (``-1``, ``"-0x22"``) down to -2**63."""
    if isinstance(value, str) and _CONSTANT.fullmatch(value.strip()) and value.strip().startswith("-"):
        value = -parse_address(value.strip()[1:], name)
    if isinstance(value, int) and not isinstance(value, bool) and MIN_CONSTANT <= value < 0:
        return value
    if isinstance(value, int) and not isinstance(value, bool) and value < 0:
        raise InputError(f"{name} is below -2**63")
    return parse_address(value, name)


def _resolver(core: Any, site: _Site, memory: _Memory) -> Callable[[Any, Any], Any]:
    """Resolve ``$argN`` from the site's constant arguments and ``@ADDRESS:LENGTH`` from the supplied memory."""
    parse_error = core.errors.ParseError

    def number(value: Any, what: str) -> int:
        if isinstance(value, core.refs.ArgRef):
            resolved = site.constant(value.index)
            if resolved is None:
                raise parse_error(f"{what} {value} is not a constant at this call")
            return resolved
        return value

    def resolve(ref: Any, param: Any) -> Any:
        if isinstance(ref, core.refs.MemRef):
            address = number(ref.address, "the address argument")
            length = number(ref.length, "the length argument")
            if not 1 <= length <= MAX_REF_BYTES:
                raise parse_error(f"{core.refs.format_ref(ref)}: length {length} is outside 1..{MAX_REF_BYTES}")
            data = memory.read(address, length)
            if len(data) < length:
                raise parse_error(f"{core.refs.format_ref(ref)}: only {len(data)} of {length} bytes at "
                                  f"{hex_address(address)} are in the supplied memory")
            return data
        return number(ref, "argument")

    return resolve


class _Decoded:
    """What a call site keeps of its core outcome: the curated result and the flags the counts need, never the
    encoded or decoded bytes (up to max_length each per site, which thousands of sites would multiply)."""

    __slots__ = ("ok", "plausible", "address", "item")

    def __init__(self, core: Any, outcome: Any) -> None:
        self.ok = outcome.ok
        self.plausible = bool(outcome.plausible)
        self.address = outcome.address
        self.item = _outcome(core, outcome)


class _Remembered:
    """Bound pipelines and decoded strings one decode_call_sites call reuses, within MAX_REMEMBERED_BYTES of
    resolved key bytes (and bound recipes) and MAX_SITE_OUTCOMES strings."""

    def __init__(self) -> None:
        self.pipelines: Dict[Tuple[Any, ...], Any] = {}
        self.outcomes: Dict[Tuple[Any, ...], Tuple[_Decoded, Optional[int]]] = {}
        self.spare = MAX_REMEMBERED_BYTES

    def take(self, cost: int) -> bool:
        """Whether ``cost`` more bytes may be remembered (and reserve them)."""
        if cost > self.spare:
            return False
        self.spare -= cost
        return True


def _decode_site(core: Any, site: _Site, pipeline: Any, memory: _Memory, args: Dict[str, Any], pointer_size: int,
                 endian: str, remembered: _Remembered) -> Tuple[_Decoded, Optional[int]]:
    """Decode the string passed at ``site``: ``(outcome, address of its encoded bytes)`` -- as the plugin does."""

    def failed(address: Optional[int], message: str) -> Tuple[_Decoded, Optional[int]]:
        return _Decoded(core, _failed(core, address, message)), None

    pointer_index = args["pointer_index"]
    address = site.constant(pointer_index)
    here = hex_address(site.address)
    if address is None:
        return failed(None, f"argument {pointer_index} is not a constant at {here}")
    layout = args["layout"]
    source = _source(args, require_length=False)
    max_length = source.get("max_length", core.extract.DEFAULT_MAX_LENGTH)
    record_length: Optional[int] = None
    if args["indirect"] != "none":
        table = address
        address = memory.pointer(table, pointer_size, endian)
        if address is None:
            return failed(None, f"no pointer at {hex_address(table)} in the supplied memory (argument "
                                f"{pointer_index} at {here})")
        if args["indirect"] == "ptr_len":
            record_length = memory.pointer(table + pointer_size, pointer_size, endian)
            if record_length is None:
                return failed(address, f"no length after the pointer at {hex_address(table)} in the supplied memory")
    if "length_index" in args:
        record_length = site.constant(args["length_index"])
        if record_length is None:
            return failed(address, f"length argument {args['length_index']} is not a constant at {here}")
    if record_length is not None:
        total = record_length * args["length_unit"] + args["length_delta"]
        if not 1 <= total <= max_length:
            shown = str(record_length) if total == record_length else f"{record_length} ({total} bytes)"
            return failed(address, f"the string length {shown} is outside 1..{max_length} at {here}")
        layout, source = "fixed", {"length": total, "max_length": max(total, max_length)}
    key_bytes = 0
    try:
        bound = pipeline
        key: Tuple[Any, ...] = ()
        if pipeline.placeholders:
            resolve = _resolver(core, site, memory)
            key = tuple(value if isinstance(value, int) else bytes(value)
                        for value in (resolve(ref, None) for ref in pipeline.placeholders))
            key_bytes = sum(len(value) for value in key if not isinstance(value, int))
            bound = remembered.pipelines.get(key)
            if bound is None:
                bound = pipeline.bind(resolve)
                if remembered.take(key_bytes + len(args["recipe"])):
                    remembered.pipelines[key] = bound
        memo = (key, address, layout, tuple(sorted(source.items())))
        if memo in remembered.outcomes:  # the same string decoded with the same values: the same outcome
            return remembered.outcomes[memo]
        size = core.extract.window_size(layout, source.get("length"), source.get("max_length", max_length))
        start = address + core.extract.window_offset(layout)
        buffer = memory.read(start, size) if start >= 0 else b""
        if not buffer:
            return failed(address, f"no bytes at {hex_address(max(start, 0))} in the supplied memory (add a block "
                                   "from bn_bytes_at)")
        found = core.extract.extract(buffer, layout, **source)
    except core.errors.DecoderError as exc:
        return failed(address, str(exc))
    notes = []
    if not found.complete:
        if len(buffer) < size:
            notes.append(f"the supplied memory ends {len(buffer)} bytes after {hex_address(start)}, before the "
                         "string's terminator: the string may be truncated")
        else:
            notes.append(f"no terminator within {source.get('max_length', max_length)} bytes: the string may be "
                         "truncated")
    options, _ = _threshold(core, args)
    outcome = core.engine.decode_bytes(bound, found.data, terminator=core.extract.effective_terminator(
        args["terminator"], layout), address=address, warnings=tuple(notes), **options)
    result = (_Decoded(core, outcome), start + found.offset)
    if len(remembered.outcomes) < MAX_SITE_OUTCOMES and remembered.take(key_bytes):
        remembered.outcomes[memo] = result
    return result


def _decode_call_sites(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx, "recipe", "engine", "extract", "scoring", "refs")
    analysis = args["analysis"]
    pointer_size = analysis.get("address_size", 8)
    endian = analysis.get("endianness", "little")
    mask = (1 << (8 * pointer_size)) - 1
    pipeline = _pipeline(core, args["recipe"], placeholders=True)
    memory = _Memory(analysis.get("memory", []))
    sites = [_Site(index, entry, mask) for index, entry in enumerate(analysis["call_sites"])]
    if "length_index" not in args and args["indirect"] != "ptr_len":
        _source(args)  # a fixed layout without a length is an argument error, not one failure per site
    remembered = _Remembered()
    decoded = []
    for site in sites:
        ctx.check()  # every site: one string may take a while (up to max_length bytes, slow key derivations)
        outcome, data_address = _decode_site(core, site, pipeline, memory, args, pointer_size, endian, remembered)
        decoded.append((site, outcome, data_address))
    listed = [entry for entry in decoded if not args["plausible_only"] or (entry[1].ok and entry[1].plausible)]
    page = ctx.page(listed, args["offset"], args["limit"])
    page["items"] = [dict({
        "call_site": hex_address(site.address),
        "function": None if site.function is None else hex_address(site.function),
        "string_address": None if outcome.address is None else hex_address(outcome.address & mask),
        "data_address": None if data_address is None else hex_address(data_address & mask),
    }, **outcome.item) for site, outcome, data_address in page["items"]]
    page = _fit_page(ctx, page, "call sites")
    counts = _counts([outcome for _, outcome, _ in decoded])
    if not sites:
        ctx.warn("no call sites were supplied; nothing was decoded")
    elif counts["failed"]:
        ctx.warn(f"{counts['failed']} of {counts['total']} call site(s) could not be decoded from the supplied data "
                 "(non-constant arguments, or strings and keys outside the supplied memory); see each result's error")
    _, threshold = _threshold(core, args)
    return {"recipe": core.recipe.format_recipe(pipeline), "layout": args["layout"], "terminator": args["terminator"],
            "threshold": threshold, "counts": counts, "results": page}


# ---------------------------------------------------------------------------
# recipes and steps
# ---------------------------------------------------------------------------

def _parse_recipe(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx, "recipe")
    pipeline = _pipeline(core, args["recipe"], placeholders=True)
    inverse = None
    if pipeline.invertible and not pipeline.placeholders:
        try:
            inverse = core.recipe.format_recipe(pipeline.inverse())
        except core.errors.DecoderError:  # a step with data[...] references cannot be inverted
            inverse = None
    steps = []
    for item in pipeline.steps:
        config = item.config
        steps.append({"name": config.pop("name"),
                      "params": {key: _json_value(value) for key, value in config.items()}})
    return {"recipe": core.recipe.format_recipe(pipeline), "steps": steps,
            "placeholders": [str(item) for item in pipeline.placeholders][:MAX_PLACEHOLDERS],
            "alignment": pipeline.alignment, "invertible": inverse is not None, "inverse_recipe": inverse}


def _param(param: Any) -> Dict[str, Any]:
    numeric = param.kind in ("int", "optint")
    return {
        "name": param.name,
        "kind": param.kind,
        "required": bool(param.required),
        "default": None if param.required else _json_value(param.default),
        "minimum": _json_value(param.low) if numeric else None,
        "maximum": _json_value(param.high) if numeric else None,
        "choices": list(param.choices) or [_json_value(value) for value in param.int_choices] or None,
        "sizes": list(param.sizes) if param.sizes else None,
        "doc": param.doc or None,
    }


def _list_steps(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    core = _core(ctx, "pipeline")
    if "name" in args:
        try:
            specs = [core.pipeline.step_spec(args["name"])]
        except core.errors.DecoderError as exc:
            raise InputError(str(exc)) from None
    else:
        specs = [core.pipeline.step_spec(name) for name in core.pipeline.step_names()]
    steps = []
    for spec in specs:
        # null when it depends on the parameters (a callable) or on the program (dsl: 1 unless it emits or skips)
        alignment = None if callable(spec.alignment) or spec.name == "dsl" else spec.alignment
        steps.append({"name": spec.name, "summary": spec.summary, "invertible": spec.inverse is not None,
                      "alignment": alignment,
                      "params": [_param(param) for param in spec.params]})
    return {"steps": ctx.page(steps, args["offset"], args["limit"])}


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------

STEP_ITEM = {
    "type": "object",
    "required": ["name", "summary", "invertible", "alignment", "params"],
    "properties": {
        "name": {"type": "string", "description": "Step name used in a recipe, for example rc4."},
        "summary": {"type": "string", "description": "One-line description of the step."},
        "invertible": {"type": "boolean", "description": "True when the step can be inverted (used in an encoder)."},
        "alignment": {"type": ["integer", "null"], "minimum": 0,
                      "description": "How the output lines up with the input: 1 (byte by byte), a block size, 0 "
                      "(the length changes), or null when it depends on the parameters or the program."},
        "params": {"type": "array",
                   "description": "The step's parameters.",
                   "items": {"type": "object",
                             "required": ["name", "kind", "required", "default", "minimum", "maximum", "choices",
                                          "sizes", "doc"],
                             "properties": {
                                 "name": {"type": "string", "description": "Parameter name."},
                                 "kind": {"type": "string", "description": "Parameter kind, for example int, "
                                          "optint, bytes, str or choice."},
                                 "required": {"type": "boolean", "description": "True when the parameter must be "
                                              "given."},
                                 "default": {"description": "Default value when the parameter is optional (in its "
                                             "JSON form); null when the parameter is required."},
                                 "minimum": {"type": ["number", "string", "null"],
                                             "description": "Least value for a numeric parameter (a hex string when "
                                             "large); null otherwise."},
                                 "maximum": {"type": ["number", "string", "null"],
                                             "description": "Greatest value for a numeric parameter (a hex string "
                                             "when large); null otherwise."},
                                 "choices": {"type": ["array", "null"],
                                             "description": "Allowed values for an enumerated parameter; null "
                                             "otherwise."},
                                 "sizes": {"type": ["array", "null"], "items": {"type": "integer"},
                                           "description": "Allowed byte sizes for a sized parameter; null "
                                           "otherwise."},
                                 "doc": {"type": ["string", "null"],
                                         "description": "One-line help for the parameter; null when none."},
                             }}},
    },
}
DECODED_HEADER = {"recipe": {"type": "string"}, "terminator": {"enum": list(TERMINATORS)},
                  "threshold": {"type": "number", "minimum": 0, "maximum": 1}}
BRUTE_DATA = {
    "families": {"type": "array", "maxItems": len(FAMILIES), "items": {"enum": list(FAMILIES)}},
    "strings": {"type": "integer", "minimum": 1},
    "candidates": {"type": "array", "maxItems": MAX_TOP, "items": CANDIDATE},
    "key_lengths": KEY_LENGTHS,
    "exhaustive": {"type": "boolean"},
}
CALL_SITE_ITEM = _outcome_item({"call_site": HEX, "function": HEX_OR_NULL, "string_address": HEX_OR_NULL,
                                "data_address": HEX_OR_NULL})
TABLE_ITEM = _outcome_item({"file_offset": {"type": "integer", "minimum": 0}})

ANALYSIS_SCHEMA = object_schema(
    {
        "call_sites": {
            "type": "array",
            "maxItems": MAX_CALL_SITES,
            "description": (
                "Every call of the decryptor function, from bn_callers (or get_xrefs_to on the decryptor's address): "
                "{address: the call instruction, function: the calling function's start, arguments: the call's "
                "arguments in order}. Each argument is its constant value (from get_il on the call's MLIL, or "
                "bn_possible_values when the value set is one constant) or null when it is not a constant. Pointers "
                "to strings and keys are their virtual addresses; negative constants are taken modulo the address size."
            ),
            "items": object_schema(
                {
                    "address": address_schema("Address of the call instruction."),
                    "function": address_schema("Start address of the calling function (optional, for labelling)."),
                    "arguments": {
                        "type": "array",
                        "maxItems": MAX_ARGUMENTS,
                        "description": "Constant argument values by position ($arg0 first); null for a non-constant.",
                        "items": dict(address_schema("A constant argument value (negative values down to -2**63, "
                                                     "as strings such as \"-0x22\" beyond -(2**53-1), are taken "
                                                     "modulo the address size), or null."),
                                      type=["integer", "string", "null"], minimum=-SAFE_INTEGER,
                                      pattern=CONSTANT_PATTERN),
                    },
                },
                ["address", "arguments"],
            ),
        },
        "memory": {
            "type": "array",
            "maxItems": MAX_MEMORY_BLOCKS,
            "description": (
                "Bytes of the binary at virtual addresses, from bn_bytes_at (or hexdump_address): one {address, "
                "data_hex} block per range, covering every encoded string the call sites point to (up to its "
                "terminator or length), every pointer or {pointer, length} record read with `indirect`, and every key "
                "read by an @ADDRESS:LENGTH reference in the recipe. Blocks must not overlap; adjacent blocks join."
            ),
            "items": object_schema(
                {
                    "address": address_schema("Virtual address of the first byte."),
                    "data_hex": hex_bytes_schema("The bytes at that address, two hex digits per byte.", MAX_BLOCK_BYTES),
                },
                ["address", "data_hex"],
            ),
        },
        "address_size": {"type": "integer", "enum": [1, 2, 4, 8],
                         "description": "Pointer size in bytes, from bn_binary_info (default 8)."},
        "endianness": {"type": "string", "enum": ["little", "big"],
                       "description": "Byte order of the binary, from bn_binary_info (default little)."},
    },
    ["call_sites"],
    description="The decryptor's call sites and the bytes of the binary they reference, obtained from Binary Ninja.",
)

TOOLS = [
    define_tool(
        name="string-decoder.decode_bytes",
        title="Decode bytes with a recipe",
        description=(
            "Decode the given encoded bytes with a recipe (a pipeline of ciphers, encodings and compressors), cut the "
            "result at the terminator and score how much it looks like text. Returns the decoded text, its encoding, "
            "the plausibility score and previews of the encoded and decoded bytes."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "data_hex": hex_bytes_schema("The encoded bytes, two hex digits per byte.", MAX_DATA_BYTES),
                "recipe": RECIPE_SCHEMA,
                "terminator": TERMINATOR_SCHEMA,
                "threshold": THRESHOLD_SCHEMA,
            },
            ["data_hex", "recipe"],
        ),
        impl=_decode_bytes,
        data_schema={"type": "object", "required": ["recipe", "steps", "terminator", "threshold", "result"],
                     "properties": dict(DECODED_HEADER, steps={"type": "integer", "minimum": 0, "maximum": MAX_STEPS},
                                        result=OUTCOME_SCHEMA)},
    ),
    define_tool(
        name="string-decoder.decode_at",
        title="Decode the string at a file offset",
        description=(
            "Locate the encoded string stored at a file offset (by its layout: fixed size, NUL-terminated, or with a "
            "length prefix), decode it with a recipe and score the result. Returns where the string's bytes are, the "
            "decoded text, its encoding and plausibility score."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            dict({"path": dict(PATH_SCHEMA), "file_offset": FILE_OFFSET_SCHEMA, "recipe": RECIPE_SCHEMA},
                 **_layout_properties(), terminator=TERMINATOR_SCHEMA, threshold=THRESHOLD_SCHEMA),
            ["path", "file_offset", "recipe"],
        ),
        impl=_decode_at,
        data_schema={"type": "object",
                     "required": ["recipe", "layout", "terminator", "threshold", "string", "result"],
                     "properties": dict(DECODED_HEADER, layout={"enum": list(LAYOUTS)}, string=STRING_LOCATION,
                                        result=OUTCOME_SCHEMA)},
    ),
    define_tool(
        name="string-decoder.decode_table",
        title="Decode a table of encoded strings",
        description=(
            "Split a region of a file into strings -- separated by NUL bytes or NUL UTF-16 units (plain or encrypted "
            "together with the text) or in fixed-size records -- and decode each with a recipe. Returns per-entry "
            "file offsets, decoded text and scores (paged), with counts of decoded, failed and plausible entries."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            {
                "path": dict(PATH_SCHEMA),
                "file_offset": {"type": "integer", "minimum": 0, "maximum": MAX_FILE_OFFSET,
                                "description": "File offset of the start of the table region."},
                "length": {"type": "integer", "minimum": 1, "maximum": MAX_TABLE_BYTES,
                           "description": f"Size of the table region in bytes (at most {MAX_TABLE_BYTES})."},
                "kind": {
                    "type": "string",
                    "enum": ["nul", "wnul", "nul_decoded", "wnul_decoded", "stride"],
                    "default": "nul",
                    "description": (
                        "nul / wnul: strings separated by plain NUL bytes / aligned NUL UTF-16 units (default nul); "
                        "nul_decoded / wnul_decoded: the separators are encrypted too, so the whole region is decoded "
                        "first and split afterwards (needs a byte-wise recipe); stride: records of `stride` bytes."
                    ),
                },
                "stride": {"type": "integer", "minimum": 1, "maximum": MAX_TABLE_BYTES,
                           "description": "Record size in bytes for the stride kind."},
                "recipe": RECIPE_SCHEMA,
                "terminator": TERMINATOR_SCHEMA,
                "threshold": THRESHOLD_SCHEMA,
                "plausible_only": {"type": "boolean", "default": False,
                                   "description": "List only plausible entries (the counts cover all; default false)."},
                "offset": offset_schema("Index of the first listed entry to return."),
                "limit": limit_schema(50, 500, "Most entries to return (default 50, at most 500)."),
            },
            ["path", "file_offset", "length", "recipe"],
        ),
        impl=_decode_table,
        data_schema={"type": "object",
                     "required": ["recipe", "kind", "terminator", "threshold", "region", "counts", "entries"],
                     "properties": dict(
                         DECODED_HEADER,
                         kind={"enum": ["nul", "wnul", "nul_decoded", "wnul_decoded", "stride"],
                               "description": "How the region was split into strings (echoes the kind argument)."},
                         counts=COUNTS, entries=_page_schema(TABLE_ITEM),
                         region={"type": "object", "required": ["file_offset", "length"], "properties": {
                             "file_offset": {"type": "integer", "minimum": 0,
                                             "description": "File offset of the region start."},
                             "length": {"type": "integer", "minimum": 0,
                                        "description": "Bytes of the region actually read (less than requested when "
                                        "it runs past the end of the file)."}}})},
    ),
    define_tool(
        name="string-decoder.find_keys",
        title="Search the key of simple string ciphers",
        description=(
            "Brute-force the keys of simple string ciphers (single-byte XOR, add/sub, rotate, NOT, index XOR, XOR "
            "chains, repeating XOR keys and two-step combinations) for one or more encrypted strings, scoring every "
            "key on all strings together. Returns the best candidates with the complete recipe to decode with, scores "
            "and decoded previews, plus likely repeating-XOR key lengths when xor_multi is searched."
        ),
        requirement=NONE,
        input_schema=object_schema(
            dict({"samples_hex": {
                "type": "array",
                "minItems": 1,
                "maxItems": MAX_SAMPLES,
                "items": hex_bytes_schema("One encrypted string, two hex digits per byte.", MAX_BRUTE_BYTES),
                "description": (
                    "The encrypted strings, ideally every string passed to one decryptor (one key that decodes all of "
                    f"them is far more reliable than one string); at most {MAX_BRUTE_BYTES} bytes in total."
                ),
            }}, **_brute_properties()),
            ["samples_hex"],
        ),
        impl=_find_keys,
        data_schema={"type": "object", "required": sorted(BRUTE_DATA), "properties": BRUTE_DATA},
    ),
    define_tool(
        name="string-decoder.find_keys_at",
        title="Search the key of the string at a file offset",
        description=(
            "Locate the encrypted string stored at a file offset (by its layout) and brute-force the keys of simple "
            "string ciphers for it. Returns where the string's bytes are and the best candidates with the complete "
            "recipe, scores and decoded previews."
        ),
        requirement=RAW_BYTES,
        input_schema=object_schema(
            dict({"path": dict(PATH_SCHEMA), "file_offset": FILE_OFFSET_SCHEMA}, **_layout_properties(),
                 **_brute_properties()),
            ["path", "file_offset"],
        ),
        impl=_find_keys_at,
        data_schema={"type": "object", "required": sorted(BRUTE_DATA) + ["string"],
                     "properties": dict(BRUTE_DATA, string=STRING_LOCATION)},
    ),
    define_tool(
        name="string-decoder.decode_call_sites",
        title="Decode the strings passed to a decryptor",
        description=(
            "Decode the string passed at every call of a string decryptor function, as the plugin does inside Binary "
            "Ninja: the string address comes from a constant call argument (optionally through a pointer or a "
            "{pointer, length} record), its length from another argument or the layout, and $argN / @ADDRESS:LENGTH "
            "references in the recipe are resolved per call. Returns per-call decoded text and scores (paged)."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=["bn_callers", "get_xrefs_to", "get_il", "bn_possible_values", "bn_bytes_at", "hexdump_address",
                    "bn_binary_info"],
        input_schema=object_schema(
            dict({"analysis": ANALYSIS_SCHEMA,
                  "recipe": dict(RECIPE_SCHEMA, description=RECIPE_SCHEMA["description"] + (
                      " Here $argN (a call argument, for example xor_single(key=$arg1)) and @ADDRESS:LENGTH (key bytes "
                      "in the binary, for example rc4(key=@$arg2:16)) are resolved at every call site.")),
                  "pointer_index": {"type": "integer", "minimum": 0, "maximum": MAX_ARGUMENTS - 1, "default": 0,
                                    "description": "Argument holding the encoded string's address (default 0)."},
                  "length_index": {"type": "integer", "minimum": 0, "maximum": MAX_ARGUMENTS - 1,
                                   "description": "Argument holding the string length; the string is then fixed-size."},
                  "length_unit": {"type": "integer", "enum": list(LENGTH_UNITS), "default": 1,
                                  "description": "Bytes per counted element of a length argument or record (2 for "
                                                 "wchar_t counts; default 1)."},
                  "length_delta": {"type": "integer", "minimum": -MAX_LENGTH_DELTA, "maximum": MAX_LENGTH_DELTA,
                                   "default": 0, "description": "Added to a length argument or record (default 0)."},
                  "indirect": {"type": "string", "enum": ["none", "pointer", "ptr_len"], "default": "none",
                               "description": "none: the argument is the string address (default); pointer: the "
                                              "address of a pointer to it; ptr_len: the address of a {pointer, "
                                              "pointer-sized length} record."}},
                 **_layout_properties(),
                 terminator=TERMINATOR_SCHEMA, threshold=THRESHOLD_SCHEMA,
                 plausible_only={"type": "boolean", "default": False,
                                 "description": "List only plausible results (the counts cover all; default false)."},
                 offset=offset_schema("Index of the first listed call site to return."),
                 limit=limit_schema(50, 500, "Most call sites to return (default 50, at most 500).")),
            ["analysis", "recipe"],
        ),
        impl=_decode_call_sites,
        data_schema={"type": "object", "required": ["recipe", "layout", "terminator", "threshold", "counts", "results"],
                     "properties": dict(DECODED_HEADER, layout={"enum": list(LAYOUTS)}, counts=COUNTS,
                                        results=_page_schema(CALL_SITE_ITEM))},
    ),
    define_tool(
        name="string-decoder.parse_recipe",
        title="Check and normalize a decoder recipe",
        description=(
            "Parse and validate a decoder recipe without decoding anything. Returns its canonical text, every step "
            "with all parameter values (defaults filled in), the $argN / @ADDRESS:LENGTH placeholders it needs, how "
            "decoded bytes line up with encoded bytes (1: byte by byte, a block size, or 0: the length changes), and "
            "the inverse recipe (an encoder) when every step can be inverted and no reference is used."
        ),
        requirement=NONE,
        input_schema=object_schema({"recipe": RECIPE_SCHEMA}, ["recipe"]),
        impl=_parse_recipe,
        data_schema={
            "type": "object",
            "required": ["recipe", "steps", "placeholders", "alignment", "invertible", "inverse_recipe"],
            "properties": {
                "recipe": {"type": "string"},
                "steps": {"type": "array", "maxItems": MAX_STEPS, "items": {
                    "type": "object", "required": ["name", "params"], "properties": {
                        "name": {"type": "string", "description": "Step name."},
                        "params": {"type": "object",
                                   "description": "The step's parameter values with defaults filled in (byte "
                                   "parameters as hex strings, references as their text, large integers as hex)."}}}},
                "placeholders": {"type": "array", "maxItems": MAX_PLACEHOLDERS, "items": {"type": "string"}},
                "alignment": {"type": "integer", "minimum": 0},
                "invertible": {"type": "boolean"},
                "inverse_recipe": {"type": ["string", "null"]},
            },
        },
    ),
    define_tool(
        name="string-decoder.list_steps",
        title="List the recipe steps",
        description=(
            "List the steps a decoder recipe can use (ciphers, encodings, compressors and the byte-program dsl step) "
            "with a one-line summary, whether it can be inverted, how its output lines up with its input (1: byte by "
            "byte, a block size, 0: the length changes, null: it depends on the parameters) and every parameter: kind, "
            "default, range, choices and allowed sizes."
        ),
        requirement=NONE,
        input_schema=object_schema(
            {
                "name": {"type": "string", "minLength": 1, "maxLength": 64,
                         "description": "Describe only this step (for example rc4)."},
                "offset": offset_schema("Index of the first step to return."),
                "limit": limit_schema(100, 200, "Most steps to return (default 100, at most 200)."),
            },
        ),
        impl=_list_steps,
        data_schema={"type": "object", "required": ["steps"], "properties": {"steps": _page_schema(STEP_ITEM)}},
    ),
]
