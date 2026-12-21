"""Adapter for the boilerplate-hider plugin (Boilerplate Hider): bn_analysis tools over HLIL statements.

The plugin's core recognises compiler boilerplate in a function's HLIL -- MSVC /GS stack cookies, GCC/Clang
stack protectors, Control Flow Guard checks, stack probes and (opt-in) /GS prolog helpers and /RTC checks --
and decides which statements can be hidden while the listing stays coherent.  It works on HLIL statement
text with nesting depths, which only Binary Ninja can produce, so the analysis tools take that data from the
caller (``bn_analysis``); nothing here reads or lifts a file.

Core API used (``boilerplate_hider.core``): ``models.Statement``, ``engine.HiderEngine`` (with
``recognizers.all_recognizers()``, as the plugin builds it) and its ``analyze_detailed``,
``report.function_report``, ``report.ScanReport.totals``, ``report.render_listing``, ``report.explain_skip``,
``report.NOTHING_FOUND_HINT`` and ``errors.HiderError``.  The plugin's ``bn_adapter.analyze_hlil`` /
``build_function_report`` / ``build_listing`` / ``scan_view`` call the same entry points with statements it
builds from the HLIL AST; here the statements come from the caller, either structured or as the HLIL text
Binary Ninja renders (``bn_decompile``), reshaped line by line (never lifted or invented).
"""

from __future__ import annotations

import json
import re
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ..errors import InputError, LimitExceededError
from .base import (
    BN_ANALYSIS,
    NONE,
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

PLUGIN_ID = "boilerplate-hider"
PACKAGE = "boilerplate_hider"

#: boilerplate_hider.core.recognizers.ALL_PATTERNS (BUILTIN_PATTERNS first, then the opt-in ones).
ALL_PATTERNS = ("MSVC_GS", "GCC_STACK_PROTECTOR", "CFG", "CHKSTK", "MSVC_EH_PROLOG", "MSVC_RTC")
DEFAULT_PATTERNS = ("MSVC_GS", "GCC_STACK_PROTECTOR", "CFG", "CHKSTK")
#: The plugin's default for the setting boilerplateHider.maxStatements (bn_adapter.DEFAULT_MAX_STATEMENTS).
DEFAULT_MAX_STATEMENTS = 20_000
#: Most statements of one function a caller may supply (far below the core's hard limit of 200 000).
MAX_STATEMENTS = 20_000
#: Most characters of rendered HLIL text for one function.
MAX_HLIL_TEXT = 4 * 1024 * 1024
#: Statement text accepted per statement (the core accepts up to 1 000 000).
MAX_STATEMENT_TEXT = 65_536
MAX_REFS = 64
MAX_NAMES = 256
MAX_NAME_CHARS = 4096
MAX_TARGET_CHARS = 256  # boilerplate_hider.core.names.MAX_TARGET_CHARS
MAX_DEPTH = 10_000  # boilerplate_hider.core.models.MAX_DEPTH
#: Functions per scan call, and statements over all of them.
MAX_SCAN_FUNCTIONS = 500
MAX_SCAN_STATEMENTS = 200_000
MAX_SCAN_TEXT = 16 * 1024 * 1024
#: Characters of statement text returned per item (the full text is the caller's own input).
MAX_ITEM_TEXT = 1024
#: Characters of the cleaned listing returned (below the server's default string limit).
MAX_LISTING_CHARS = 200_000
MAX_NOTES = 64  # boilerplate_hider.core.engine.MAX_NOTES
MAX_REASON = 256
#: Characters of one hint (note) returned; the core allows 4096 and a hint can quote a caller-supplied name.
MAX_NOTE_CHARS = 512
#: Shares of the server's response size limit (BN_ORCH_MAX_RESPONSE_BYTES) the variable-size parts may use,
#: measured as ASCII-escaped JSON (an upper bound of the UTF-8 the server writes): a page is cut short, and
#: the listing shortened, so that any schema-valid input answers with data instead of limit_exceeded.
ITEMS_SHARE = 0.45
LISTING_SHARE = 0.25
NOTES_SHARE = 0.1
SUMMARIES_SHARE = 0.6
#: Share for each echoed caller-supplied name (function, binary): a name is cut only when the response size
#: limit is far below the default (a 4096-character name always fits 3% of the default 2 MiB).
NAME_SHARE = 0.03
#: Lines of rendered HLIL text reshaped between two polls of the call's stop check.
_CHECK_LINES = 4096

HEX = {"type": "string", "pattern": "^0x[0-9a-f]+$"}
NULLABLE_HEX = {"type": ["string", "null"], "pattern": "^0x[0-9a-f]+$"}
PAGE = {"type": "object", "required": ["items", "total", "offset", "limit", "returned", "truncated", "next_offset"]}
COUNTS = {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}}

_ADDRESS_COLUMN = re.compile(r"^(?:0[xX])?([0-9a-fA-F]{1,16})(?:  (.*))?$")
_TRUNCATION_MARK = re.compile(r"^\s*\[TRUNCATED\b")
_LABEL = re.compile(r"^[A-Za-z_$?@.][A-Za-z0-9_$?@.]*:$")
_BLOCK_HEADER = re.compile(r"^(?:if|else\s+if|while|for|switch)\s*\(|^case\b.*:$")
_ELSE_IF = re.compile(r"^else\s+(if\b.*)$", re.DOTALL)
#: Marker kinds of the plugin's walker that an ``if`` split out of an ``else if`` must not keep.
_MARKER_KINDS = ("else", "default", "do_while_end")

# ---------------------------------------------------------------------------
# input schemas
# ---------------------------------------------------------------------------

STATEMENT_SCHEMA = object_schema(
    {
        "text": {
            "type": "string",
            "maxLength": MAX_STATEMENT_TEXT,
            "description": "The statement as Binary Ninja renders it in HLIL, without indentation or address "
            "column (for example 'int64_t rax_1 = __security_cookie ^ &var_258' or 'if (rax != *(fsbase + 0x28))').",
        },
        "depth": {
            "type": "integer",
            "minimum": 0,
            "maximum": MAX_DEPTH,
            "default": 0,
            "description": "Nesting level in the HLIL AST: 0 for the function body, 1 inside an if/else/loop body "
            "at level 0, and so on (the indentation of the bn_decompile line divided by four).",
        },
        "address": address_schema("Address of the statement (the address column of bn_decompile), optional."),
        "kind": {
            "type": "string",
            "maxLength": 80,
            "pattern": "^[A-Za-z0-9_]*$",
            "description": "Optional HLIL operation (HLIL_CALL, HLIL_VAR_INIT ...) or a marker: 'else', 'default', "
            "'do_while_end' (the closing 'while (...)' of a do loop). The text is analysed either way.",
        },
        "refs": {
            "type": "array",
            "maxItems": MAX_REFS,
            "items": {"type": "string", "maxLength": 1024},
            "description": "Optional names of the symbols the statement references (from get_il tokens).",
        },
        "reads": {
            "type": "array",
            "maxItems": MAX_NAMES,
            "items": {"type": "string", "maxLength": 1024},
            "description": "Optional variables the statement reads (Binary Ninja's vars_read), for statements too "
            "long or too unusual for the text parser.",
        },
        "writes": {
            "type": "array",
            "maxItems": MAX_NAMES,
            "items": {"type": "string", "maxLength": 1024},
            "description": "Optional variables the statement writes (Binary Ninja's vars_written).",
        },
    },
    ["text"],
)

STATEMENTS_FIELD = {
    "type": "array",
    "maxItems": MAX_STATEMENTS,
    "items": STATEMENT_SCHEMA,
    "description": "The function's HLIL statements in program (AST) order, one object per statement, with "
    "synthetic 'else' / 'default:' / closing 'while (...)' lines as statements of their own. Build them from "
    "bn_decompile (il=hlil, render=ast) or get_il (view=hlil): one statement per rendered line, depth = "
    "indentation / 4, wrapped lines joined with one space. An 'else if (c)' line is split into an 'else' and a "
    "nested 'if (c)' as in the HLIL AST (later statements of the chain move one level deeper), so item indices "
    "count the split statements. Give either statements or hlil_text.",
}

HLIL_TEXT_FIELD = {
    "type": "string",
    "maxLength": MAX_HLIL_TEXT,
    "description": "Alternative to statements: the 'text' of bn_decompile (il=hlil, render=ast) for the whole "
    "function, verbatim, every page concatenated in order. An address column ('18000f5bc  ') is kept as each "
    "statement's address; indentation (4 spaces per level) gives the depth; blank and brace-only lines are "
    "skipped; a deeper line that cannot be a nested statement (the previous one has an open bracket or "
    "takes no body) is a wrapped continuation and is joined to it; 'else if (c)' becomes an 'else' and a "
    "nested 'if (c)' as in the HLIL AST.",
}

FUNCTION_FIELDS = {
    "name": {
        "type": "string",
        "maxLength": MAX_NAME_CHARS,
        "description": "The function's name from bn_functions or bn_decompile (result.function.name). Compiler "
        "runtime routines (__security_check_cookie, __chkstk ...) are recognised by it and never filtered.",
    },
    "address": address_schema("The function's start address (bn_functions 'start')."),
}

TARGET_FIELDS = {
    "platform": {
        "type": "string",
        "maxLength": MAX_TARGET_CHARS,
        "description": "Binary Ninja platform name from bn_binary_info (for example 'windows-x86_64', "
        "'linux-x86_64'). On Windows and UEFI targets thread-local canary slots are not recognised; omit it "
        "when unknown.",
    },
    "view_type": {
        "type": "string",
        "maxLength": MAX_TARGET_CHARS,
        "description": "Binary Ninja view type from bn_binary_info ('PE', 'ELF', 'Mach-O' ...); omit it when unknown.",
    },
}

FIND_ANALYSIS_SCHEMA = object_schema(
    {
        "function": object_schema(FUNCTION_FIELDS, description="The analysed function (optional fields)."),
        **TARGET_FIELDS,
        "statements": STATEMENTS_FIELD,
        "hlil_text": HLIL_TEXT_FIELD,
    },
    [],
    description="One function's HLIL obtained from Binary Ninja: statements or hlil_text, plus the target.",
)

FUNCTION_SCAN_SCHEMA = object_schema(
    {
        "name": FUNCTION_FIELDS["name"],
        "address": FUNCTION_FIELDS["address"],
        "statements": STATEMENTS_FIELD,
        "hlil_text": HLIL_TEXT_FIELD,
    },
    ["address"],
)

SCAN_ANALYSIS_SCHEMA = object_schema(
    {
        "binary": {
            "type": "string",
            "maxLength": MAX_NAME_CHARS,
            "description": "Name of the binary the functions come from (bn_binary_info), used as a label only.",
        },
        **TARGET_FIELDS,
        "functions": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_SCAN_FUNCTIONS,
            "items": FUNCTION_SCAN_SCHEMA,
            "description": "The functions to scan: for each function of bn_functions (start, name), its HLIL as "
            "statements or hlil_text from bn_decompile, exactly as for find_boilerplate. At most "
            f"{MAX_SCAN_FUNCTIONS} functions and {MAX_SCAN_STATEMENTS} statements per call.",
        },
    },
    ["functions"],
    description="HLIL of several functions of one binary, obtained from Binary Ninja.",
)

PATTERNS_ARGUMENT = {
    "type": "array",
    "items": {"enum": list(ALL_PATTERNS)},
    "uniqueItems": True,
    "maxItems": len(ALL_PATTERNS),
    "description": "Patterns to enable (see boilerplate-hider.list_patterns); default: the plugin's defaults "
    f"{', '.join(DEFAULT_PATTERNS)}. MSVC_EH_PROLOG and MSVC_RTC are opt-in.",
}

MAX_STATEMENTS_ARGUMENT = {
    "type": "integer",
    "minimum": 1,
    "maximum": MAX_STATEMENTS,
    "default": DEFAULT_MAX_STATEMENTS,
    "description": "Functions with more statements are skipped, as with the plugin setting "
    f"boilerplateHider.maxStatements (default {DEFAULT_MAX_STATEMENTS}).",
}

# ---------------------------------------------------------------------------
# data schemas
# ---------------------------------------------------------------------------

ITEM_SCHEMA = {
    "type": "object",
    "required": ["index", "address", "depth", "pattern", "role", "text", "text_truncated", "hidden", "reason"],
    "properties": {
        "index": {"type": "integer", "minimum": 0},
        "address": NULLABLE_HEX,
        "depth": {"type": "integer", "minimum": 0},
        "pattern": {"type": "string", "enum": list(ALL_PATTERNS),
                    "description": "The boilerplate pattern that recognised the statement "
                    "(see boilerplate-hider.list_patterns)."},
        "role": {"type": "string",
                 "description": "The statement's function within its pattern. The recognizer role set is closed: "
                 "cookie setup, cookie check, failure path (MSVC_GS); canary load, canary check, failure call "
                 "(GCC_STACK_PROTECTOR); check call, dispatch call (CFG); probe call, probe check (CHKSTK); "
                 "prolog helper (MSVC_EH_PROLOG); stack check (MSVC_RTC); and declaration (a declaration used only "
                 "by hidden statements)."},
        "text": {"type": "string", "maxLength": MAX_ITEM_TEXT},
        "text_truncated": {"type": "boolean"},
        "hidden": {"type": "boolean"},
        "reason": {"type": ["string", "null"],
                   "description": "When hidden is false, why the match stays visible (a compiler runtime routine, "
                   "a value real code also uses, the CFG dispatch call, or a listing-consistency rule); null when "
                   "the statement is hidden."},
    },
}

TARGET_SCHEMA = {
    "type": "object",
    "required": ["platform", "view_type", "tls_canaries"],
    "properties": {
        "platform": {"type": ["string", "null"]},
        "view_type": {"type": ["string", "null"]},
        "tls_canaries": {"type": "boolean"},
    },
}

FIND_DATA_SCHEMA = {
    "type": "object",
    "required": [
        "function", "target", "input_form", "patterns", "statements", "skipped", "skip_explanation",
        "hidden_count", "hidden_per_pattern", "kept_count", "folded_guards", "items", "notes", "listing",
        "listing_truncated", "hint",
    ],
    "properties": {
        "function": {
            "type": "object",
            "required": ["name", "address"],
            "properties": {"name": {"type": ["string", "null"]}, "address": NULLABLE_HEX},
        },
        "target": TARGET_SCHEMA,
        "input_form": {"enum": ["statements", "hlil_text"]},
        "patterns": {"type": "array", "maxItems": 64, "items": {"type": "string"}},
        "statements": {"type": "integer", "minimum": 0},
        "skipped": {"type": ["string", "null"], "enum": ["runtime_routine", "too_many_statements", None]},
        "skip_explanation": {"type": ["string", "null"]},
        "hidden_count": {"type": "integer", "minimum": 0},
        "hidden_per_pattern": COUNTS,
        "kept_count": {"type": "integer", "minimum": 0},
        "folded_guards": {"type": "integer", "minimum": 0},
        "items": dict(PAGE, properties={"items": {"type": "array", "items": ITEM_SCHEMA}}),
        "notes": {"type": "array", "maxItems": MAX_NOTES, "items": {"type": "string"}},
        "listing": {"type": ["string", "null"], "maxLength": MAX_LISTING_CHARS},
        "listing_truncated": {"type": "boolean"},
        "hint": {"type": ["string", "null"]},
    },
}

FUNCTION_SUMMARY_SCHEMA = {
    "type": "object",
    "required": [
        "name", "address", "statements", "hidden_count", "hidden_per_pattern", "kept_count", "folded_guards",
        "skipped", "notes",
    ],
    "properties": {
        "name": {"type": ["string", "null"]},
        "address": HEX,
        "statements": {"type": "integer", "minimum": 0},
        "hidden_count": {"type": "integer", "minimum": 0},
        "hidden_per_pattern": COUNTS,
        "kept_count": {"type": "integer", "minimum": 0},
        "folded_guards": {"type": "integer", "minimum": 0},
        "skipped": {"type": ["string", "null"], "enum": ["runtime_routine", "too_many_statements", None]},
        "notes": {"type": "array", "maxItems": MAX_NOTES, "items": {"type": "string"}},
    },
}

SCAN_DATA_SCHEMA = {
    "type": "object",
    "required": ["binary", "target", "patterns", "complete", "totals", "functions", "hint"],
    "properties": {
        "binary": {"type": ["string", "null"]},
        "target": TARGET_SCHEMA,
        "patterns": {"type": "array", "maxItems": 64, "items": {"type": "string"}},
        "complete": {"type": "boolean"},
        "totals": {
            "type": "object",
            "required": [
                "functions_supplied", "functions", "functions_analysed", "functions_with_hidden",
                "functions_skipped", "functions_skipped_runtime", "functions_failed", "hidden_statements",
                "hidden_per_pattern", "functions_per_pattern",
            ],
            "properties": {
                "functions_supplied": {"type": "integer", "minimum": 0, "description": "Functions given in the request."},
                "functions": {"type": "integer", "minimum": 0, "description": "Functions reported on (those not cut off by a stop)."},
                "functions_analysed": {"type": "integer", "minimum": 0, "description": "Functions analysed, not skipped or failed."},
                "functions_with_hidden": {"type": "integer", "minimum": 0, "description": "Functions with at least one hidden statement."},
                "functions_skipped": {"type": "integer", "minimum": 0, "description": "Functions skipped (runtime routine or too many statements)."},
                "functions_skipped_runtime": {"type": "integer", "minimum": 0, "description": "Functions skipped as compiler runtime routines."},
                "functions_failed": {"type": "integer", "minimum": 0, "description": "Functions that could not be analysed."},
                "hidden_statements": {"type": "integer", "minimum": 0, "description": "Total hidden statements over all functions."},
                "hidden_per_pattern": dict(COUNTS, description="Hidden statements per pattern name."),
                "functions_per_pattern": dict(COUNTS, description="Functions with a hidden statement, per pattern name."),
            },
        },
        "functions": dict(PAGE, properties={"items": {"type": "array", "items": FUNCTION_SUMMARY_SCHEMA}}),
        "hint": {"type": ["string", "null"]},
    },
}

PATTERN_INFO_SCHEMA = {
    "type": "object",
    "required": ["name", "title", "description", "default_enabled", "kept_reason"],
    "properties": {
        "name": {"type": "string"},
        "title": {"type": "string"},
        "description": {"type": "string"},
        "default_enabled": {"type": "boolean"},
        "kept_reason": {"type": "string"},
    },
}

LIST_DATA_SCHEMA = {
    "type": "object",
    "required": ["patterns", "default_patterns"],
    "properties": {
        "patterns": {"type": "array", "maxItems": 64, "items": PATTERN_INFO_SCHEMA},
        "default_patterns": {"type": "array", "maxItems": 64, "items": {"type": "string"}},
    },
}


# ---------------------------------------------------------------------------
# input conversion
# ---------------------------------------------------------------------------

def _split_else_if(entries: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int]:
    """Rewrite rendered ``else if (c)`` chains into the HLIL AST the plugin's walker emits: ``(entries, splits)``.

    Binary Ninja renders an ``if`` whose false branch is another ``if`` as ``else if (c)`` on the outer
    level, but the HLIL AST (and so ``bn_adapter.statements_from_hlil``) holds an ``else`` marker with the
    inner ``if`` nested one level deeper, its body two levels deeper, and every later ``else if`` / ``else``
    of the chain nested once more.  The core reads an ``else if`` line as an ``if`` without an ``else``,
    which lets a canary check written that way be folded out of its ``else`` branch; the AST form keeps
    the structure the plugin itself analyses.  Each entry is a dict with at least ``depth`` and ``text``;
    the ``else`` marker copies the line's address, the nested ``if`` keeps every other field.
    """
    out: List[Dict[str, Any]] = []
    chains: List[List[int]] = []  # [original depth of the chain, levels it has added]
    splits = 0
    shift = 0  # the levels all open chains add (kept as a running sum: chains can be thousands deep)
    for entry in entries:
        depth = entry["depth"]
        text = entry["text"]
        match = _ELSE_IF.match(text)
        continues = match is not None or text == "else"
        while chains and (chains[-1][0] > depth or (chains[-1][0] == depth and not continues)):
            shift -= chains.pop()[1]
        if match is None:
            out.append(dict(entry, depth=min(depth + shift, MAX_DEPTH)))
            continue
        splits += 1
        out.append({"depth": min(depth + shift, MAX_DEPTH), "text": "else", "kind": "else",
                    "address": entry.get("address"), "origin": entry.get("origin")})
        inner = dict(entry, depth=min(depth + shift + 1, MAX_DEPTH), text=match.group(1))
        if str(inner.get("kind", "")).lower() in _MARKER_KINDS:
            inner["kind"] = ""
        out.append(inner)
        if chains and chains[-1][0] == depth:
            chains[-1][1] += 1
        else:
            chains.append([depth, 1])
        shift += 1
    return out, splits


def _structured_statements(models: Any, items: Sequence[Dict[str, Any]], where: str) -> Tuple[List[Any], int]:
    """Core ``Statement`` objects from caller-supplied statement objects: ``(statements, else-if splits)``.

    The index of a statement is its position after ``else if`` lines are split (``_split_else_if``).
    """
    entries = []
    for position, item in enumerate(items):
        address = item.get("address")
        entries.append(
            dict(
                item,
                depth=item.get("depth", 0),
                address=None if address is None else parse_address(address, f"{where}[{position}].address"),
                origin=position,
            )
        )
    entries, splits = _split_else_if(entries)
    statements = []
    for index, entry in enumerate(entries):
        try:
            statements.append(
                models.Statement(
                    index=index,
                    text=entry["text"],
                    kind=entry.get("kind", ""),
                    refs=list(entry.get("refs", [])),
                    depth=entry["depth"],
                    address=entry.get("address"),
                    reads=entry.get("reads"),
                    writes=entry.get("writes"),
                )
            )
        except models.ParseError as exc:
            raise InputError(f"{where}[{entry['origin']}] is not a valid HLIL statement: {exc}") from None
    return statements, splits


def _split_address_column(lines: List[str]) -> Tuple[List[Optional[int]], List[str]]:
    """``(addresses, bodies)``: the address column is recognised only when every non-blank line has one."""
    matches = [_ADDRESS_COLUMN.match(line) if line.strip() else None for line in lines]
    if not any(matches) or any(line.strip() and match is None for line, match in zip(lines, matches)):
        return [None] * len(lines), list(lines)
    addresses: List[Optional[int]] = []
    bodies: List[str] = []
    for match in matches:
        if match is None:
            addresses.append(None)
            bodies.append("")
        else:
            addresses.append(int(match.group(1), 16))
            bodies.append(match.group(2) or "")
    return addresses, bodies


def _strip_braces(text: str) -> str:
    """Pseudo-C style braces carry no statement: '} else {' -> 'else', 'if (x) {' -> 'if (x)', '{' -> ''."""
    text = text.strip()
    if text.startswith("}"):
        text = text[1:].strip()
    if text.endswith("{"):
        text = text[:-1].strip()
    return text


def _bracket_state(text: str, depth: int = 0, quoted: bool = False) -> Tuple[int, bool]:
    """``(open brackets, inside a string literal)`` after ``text``, continuing from ``depth`` and ``quoted``."""
    for char in text:
        if char == '"':
            quoted = not quoted
        elif not quoted:
            if char in "([":
                depth += 1
            elif char in ")]":
                depth -= 1
    return depth, quoted


def _open_brackets(text: str) -> int:
    """Brackets opened and not closed in ``text`` (string literal contents ignored, no escape handling,
    because Binary Ninja renders string literals unescaped: u"\\")."""
    return _bracket_state(text)[0]


def _is_label(text: str) -> bool:
    return bool(_LABEL.match(text)) and not text.startswith(("case ", "default"))


def _opens_block(text: str) -> bool:
    """True for statements that can have nested statements in the HLIL AST (if, else, loops, switch, case)."""
    return text in ("else", "do", "default:") or bool(_BLOCK_HEADER.match(text))


def _text_statements(
    models: Any, text: str, where: str, max_statements: int, check: Optional[Callable[[], None]] = None
) -> Tuple[List[Any], int, int]:
    """Core statements from rendered HLIL text: ``(statements, total, else-if splits)``.

    ``check`` (the call's stop check, when given) is polled every ``_CHECK_LINES`` lines.

    Purely a reshaping of the caller's text, never an analysis of its own:

    * an address column is kept as each statement's address (``_split_address_column``);
    * indentation (4 spaces per level) becomes the depth;
    * a line indented deeper than the previous statement is a wrapped continuation of it, joined with one
      space, when that statement still has an open bracket or cannot have nested statements (Binary Ninja
      wraps call arguments one level deeper and conditions two levels deeper);
    * Binary Ninja renders a ``label_...:`` line one level out of the block it belongs to (as C code is
      written); a label followed by deeper lines gets their depth, so they stay its siblings;
    * an ``else if (c)`` line becomes an ``else`` marker and a nested ``if (c)``, as in the HLIL AST
      (``_split_else_if``);
    * the markers the plugin's own HLIL walker emits ('else', 'default:', the closing 'while' of a do loop)
      get their kinds.

    Past ``max_statements`` only ``max_statements + 1`` statements are built (enough for the engine to skip
    the function, as the plugin does); ``total`` is the full count.
    """
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for number, line in enumerate(lines):
        if _TRUNCATION_MARK.match(line):
            raise InputError(
                f"{where} line {number + 1} is a truncation marker: fetch every page of the function "
                "(continue at next_offset) and pass the concatenated text"
            )
    addresses, bodies = _split_address_column(lines)
    # [indent, pieces of the text, address, open brackets, inside a string, blocks]: a statement wrapped over
    # many lines is joined once at the end and its bracket state kept running, so the work stays linear in
    # the text (rebuilding and rescanning it per wrapped line was quadratic).  ``blocks`` is set once a
    # statement has two pieces: whether it opens a block or is a label, as (not ending, ending) with ':'.
    # From then on the statement holds a space or an opening bracket (never in a label or a bare marker),
    # and _BLOCK_HEADER reads only its start, fixed by the first two pieces, and its last character.
    rows: List[List[Any]] = []
    for number, (address, body) in enumerate(zip(addresses, bodies)):
        if check is not None and number and not number % _CHECK_LINES:
            check()
        expanded = body.expandtabs(4)
        stripped = _strip_braces(expanded)
        if not stripped:
            continue
        indent = len(expanded) - len(expanded.lstrip(" "))
        if rows and indent > rows[-1][0]:
            row = rows[-1]
            pieces = row[1]
            if len(pieces) == 1:
                blocks = _opens_block(pieces[0]) or _is_label(pieces[0])
            else:
                blocks = row[5][pieces[-1].endswith(":")]
            if row[3] > 0 or not blocks:
                joiner = "" if pieces[-1].endswith(("(", "[")) else " "
                if len(pieces) == 1:
                    head = pieces[0] + joiner + stripped
                    row[5] = tuple(_opens_block(head + end) or _is_label(head + end) for end in ("x", ":"))
                pieces.append(joiner)
                pieces.append(stripped)  # a wrapped continuation
                row[3], row[4] = _bracket_state(stripped, row[3], row[4])
                continue
        rows.append([indent, [stripped], address, *_bracket_state(stripped), None])
    rows = [[indent, "".join(pieces), address] for indent, pieces, address, *_state in rows]
    for position in range(len(rows) - 1):
        if _is_label(rows[position][1]) and rows[position + 1][0] > rows[position][0]:
            rows[position][0] = rows[position + 1][0]  # an out-dented label: the depth of its block
    base = min((row[0] for row in rows), default=0)
    entries, splits = _split_else_if(
        [{"depth": min((indent - base) // 4, MAX_DEPTH), "text": body, "address": address} for indent, body, address in rows]
    )
    return _entries_to_statements(models, entries[: max_statements + 1], where), len(entries), splits


def _entries_to_statements(models: Any, entries: List[Dict[str, Any]], where: str) -> List[Any]:
    statements = []
    last_at_depth: Dict[int, str] = {}
    for position, entry in enumerate(entries):
        depth, text, address = entry["depth"], entry["text"], entry["address"]
        kind = ""
        if text == "else":
            kind = "else"
        elif text == "default:":
            kind = "default"
        elif text.startswith("while") and last_at_depth.get(depth) == "do":
            kind = "do_while_end"
        for deeper in [key for key in last_at_depth if key > depth]:
            del last_at_depth[deeper]
        last_at_depth[depth] = text
        try:
            statements.append(models.Statement(position, text, kind, [], depth, address))
        except models.ParseError as exc:
            raise InputError(f"{where}: statement {position} of the HLIL text cannot be used: {exc}") from None
    return statements


def _check_one_form(source: Dict[str, Any], where: str) -> None:
    if ("statements" in source) == ("hlil_text" in source):
        raise InputError(f"{where} needs exactly one of 'statements' and 'hlil_text'")


def _function_statements(
    models: Any, source: Dict[str, Any], where: str, max_statements: int, check: Optional[Callable[[], None]] = None
) -> Tuple[List[Any], str, int, int]:
    """``(statements, input_form, total statement count, else-if splits)`` from ``statements`` or ``hlil_text``."""
    _check_one_form(source, where)
    if "statements" in source:
        statements, splits = _structured_statements(models, source["statements"], f"{where}.statements")
        return statements, "statements", len(statements), splits
    statements, total, splits = _text_statements(
        models, source["hlil_text"], f"{where}.hlil_text", max_statements, check
    )
    return statements, "hlil_text", total, splits


def _engine(core: Any, patterns: Optional[Sequence[str]], max_statements: int) -> Any:
    """``HiderEngine(all_recognizers(), enabled=..., max_statements=...)``, as the plugin builds it."""
    recognizers = core.recognizers.all_recognizers()
    try:
        if patterns is None:
            return core.engine.HiderEngine(recognizers, max_statements=max_statements)
        return core.engine.HiderEngine(recognizers, enabled=list(patterns), max_statements=max_statements)
    except KeyError as exc:
        raise InputError(f"the installed boilerplate-hider core has no pattern {exc}") from None


def _core(ctx: CallContext) -> SimpleNamespace:
    """The core modules the tools use, imported lazily (a missing plugin answers plugin_unavailable)."""
    return SimpleNamespace(
        **{module: ctx.import_core(PLUGIN_ID, PACKAGE, module)
           for module in ("models", "engine", "recognizers", "report", "names", "errors")}
    )


def _target(core: Any, analysis: Dict[str, Any]) -> Dict[str, Any]:
    platform = analysis.get("platform") or None
    view_type = analysis.get("view_type") or None
    return {
        "platform": platform,
        "view_type": view_type,
        "tls_canaries": bool(core.names.tls_canaries_used(platform or "", view_type or "")),
    }


def _skip_code(core: Any, skipped: str) -> Optional[str]:
    if not skipped:
        return None
    if skipped == core.engine.SKIP_RUNTIME:
        return "runtime_routine"
    return "too_many_statements"


def _skip_explanation(core: Any, skipped: str, statements: int, max_statements: int) -> Optional[str]:
    if not skipped:
        return None
    if skipped == core.engine.SKIP_RUNTIME:
        return core.report.explain_skip(skipped)
    return (
        f"the function has {statements} statements, more than max_statements ({max_statements}); nothing was "
        f"analysed, raise max_statements (at most {MAX_STATEMENTS}) to analyse it"
    )


def _clip(text: str, limit: int) -> Tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    return text[: limit - 3] + "...", True


def _json_size(value: Any) -> int:
    """An upper bound of the UTF-8 JSON size of ``value`` (ASCII escapes are never shorter than UTF-8)."""
    return len(json.dumps(value, separators=(",", ":"))) + 1


def _budget(ctx: CallContext, share: float) -> int:
    return max(1024, int(ctx.config.max_response_bytes * share))


def _fit_page(ctx: CallContext, items: Sequence[Any], args: Dict[str, Any], share: float, what: str) -> Dict[str, Any]:
    """``ctx.page`` of ``items``, cut short (truncated, next_offset) when its JSON would not fit the budget."""
    selected = ctx.page(items, args["offset"], args["limit"])
    budget = _budget(ctx, share)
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
        ctx.mark_truncated(
            f"only {len(kept)} of the {selected['returned']} requested {what} fit the response size limit; "
            f"continue with offset={end}"
        )
        selected.update(returned=len(kept), truncated=True, next_offset=end)
    selected["items"] = kept
    return selected


def _notes(
    ctx: CallContext, notes: Sequence[str], budget: Optional[int] = None, message: Optional[str] = None
) -> List[str]:
    """The core's hints, each at most MAX_NOTE_CHARS, as many as fit ``budget`` bytes (when given).

    ``message`` replaces the warning given when hints are left out (one shared text for many functions).
    """
    out: List[str] = []
    used = 0
    for note in list(notes)[:MAX_NOTES]:
        text = _clip(note, MAX_NOTE_CHARS)[0]
        size = _json_size(text)
        if budget is not None and out and used + size > budget:
            ctx.mark_truncated(
                message or f"only {len(out)} of {min(len(notes), MAX_NOTES)} hints fit the response size limit"
            )
            break
        out.append(text)
        used += size
    return out


def _fit_text(text: str, budget: int) -> Tuple[str, bool]:
    """``text`` shortened (with '...') until its JSON fits ``budget`` bytes."""
    if _json_size(text) <= budget:
        return text, False
    low, high = 0, len(text)  # longest prefix that fits: binary search
    while low < high:
        middle = (low + high + 1) // 2
        if _json_size(text[:middle] + "...") <= budget:
            low = middle
        else:
            high = middle - 1
    return text[:low] + "...", True


def _echo_name(ctx: CallContext, name: str, message: str) -> Optional[str]:
    """A caller-supplied name echoed in the data (None when empty), shortened with '...' only when its JSON
    would not fit the NAME_SHARE of the response size limit; ``message`` is the warning then."""
    if not name:
        return None
    text, cut = _fit_text(name, _budget(ctx, NAME_SHARE))
    if cut:
        ctx.mark_truncated(message)
    return text


def _item(entry: Any) -> Dict[str, Any]:
    text, cut = _clip(entry.text, MAX_ITEM_TEXT)
    return {
        "index": entry.index,
        "address": None if entry.address is None else hex_address(entry.address),
        "depth": entry.depth,
        "pattern": entry.pattern,
        "role": entry.role,
        "text": text,
        "text_truncated": cut,
        "hidden": entry.hidden,
        "reason": entry.reason or None,
    }


def _analyze(core: Any, engine: Any, statements: List[Any], name: str, target: Dict[str, Any]) -> Any:
    try:
        return engine.analyze_detailed(
            statements, name, platform=target["platform"] or "", view_type=target["view_type"] or ""
        )
    except core.errors.HiderError as exc:
        raise InputError(f"the supplied HLIL cannot be analysed: {exc}") from None


def _function_identity(source: Dict[str, Any], where: str) -> Tuple[str, Optional[int]]:
    name = source.get("name", "")
    address = source.get("address")
    return name, None if address is None else parse_address(address, f"{where}.address")


# ---------------------------------------------------------------------------
# boilerplate-hider.find_boilerplate
# ---------------------------------------------------------------------------

def _find_boilerplate(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _core(ctx)
    analysis = args["analysis"]
    max_statements = args["max_statements"]
    name, address = _function_identity(analysis.get("function", {}), "analysis.function")
    target = _target(core, analysis)
    statements, form, total, splits = _function_statements(
        core.models, analysis, "analysis", max_statements, ctx.check
    )
    engine = _engine(core, args.get("patterns"), max_statements)
    ctx.check()
    result = _analyze(core, engine, statements, name, target)
    report = core.report.function_report(name, address, statements, result)
    warnings: List[str] = []
    if not statements:
        warnings.append("no statements were supplied: the function body is empty in the supplied data")
    elif form == "hlil_text":
        warnings.append(
            "statements were reconstructed from rendered HLIL text (indentation and line markers); structured "
            "statements with HLIL kinds are more exact"
        )
    if splits:
        warnings.append(
            f"{splits} 'else if' statement(s) were split into an 'else' and a nested 'if', as Binary Ninja's HLIL "
            "AST holds them; item indices and the statement count include the split statements"
        )
    if not target["platform"] and not target["view_type"]:
        warnings.append("no platform or view_type was supplied: thread-local canary slots are assumed possible")
    items = [_item(entry) for entry in report.items]
    if any(item["text_truncated"] for item in items):
        warnings.append(f"statement texts longer than {MAX_ITEM_TEXT} characters are shortened in items")
    explanation = _skip_explanation(core, result.skipped, total, max_statements)
    listing: Optional[str] = None
    listing_cut = False
    if args["include_listing"]:
        if total > len(statements):
            warnings.append("no listing is returned: the function has more statements than max_statements")
        else:
            if result.skipped:
                header = "Boilerplate Hider: nothing hidden: %s." % explanation
            else:
                detail = ", ".join("%s: %d" % pair for pair in result.counts().items())
                header = "Boilerplate Hider: %d of %d statements hidden%s" % (
                    len(result.hidden), result.statement_count, " (%s)" % detail if detail else ""
                )
            listing, listing_cut = _clip(
                core.report.render_listing(statements, result.hidden, header, result.unwrapped), MAX_LISTING_CHARS
            )
            if listing_cut:
                ctx.mark_truncated(f"the cleaned listing was cut to {MAX_LISTING_CHARS} characters")
            listing, cut = _fit_text(listing, _budget(ctx, LISTING_SHARE))
            if cut:
                listing_cut = True
                ctx.mark_truncated(f"the cleaned listing was cut to {len(listing)} characters to fit the response size limit")
    nothing = bool(statements) and not report.items and not result.skipped
    data = {
        "function": {
            "name": _echo_name(ctx, name, "the function name was shortened to fit the response size limit"),
            "address": None if address is None else hex_address(address),
        },
        "target": target,
        "input_form": form,
        "patterns": list(result.patterns),
        "statements": total,
        "skipped": _skip_code(core, result.skipped),
        "skip_explanation": explanation,
        "hidden_count": report.hidden_count,
        "hidden_per_pattern": report.counts(),
        "kept_count": len({entry.index for entry in report.kept_items}),
        "folded_guards": report.folded,
        "items": _fit_page(ctx, items, args, ITEMS_SHARE, "recognised statements"),
        "notes": _notes(ctx, report.notes, _budget(ctx, NOTES_SHARE)),
        "listing": listing,
        "listing_truncated": listing_cut,
        "hint": ("No boilerplate recognised in the supplied HLIL. " + core.report.NOTHING_FOUND_HINT) if nothing else None,
    }
    return ToolResult(data, warnings=warnings)


# ---------------------------------------------------------------------------
# boilerplate-hider.scan
# ---------------------------------------------------------------------------

class _ScanStopped(Exception):
    """The call was cancelled or ran out of time while one function's HLIL text was reshaped."""


def _scan(args: Dict[str, Any], ctx: CallContext) -> ToolResult:
    core = _core(ctx)
    analysis = args["analysis"]
    max_statements = args["max_statements"]
    functions = analysis["functions"]
    total_text = sum(len(item.get("hlil_text", "")) for item in functions)
    total_statements = sum(len(item.get("statements", [])) for item in functions)
    if total_text > MAX_SCAN_TEXT or total_statements > MAX_SCAN_STATEMENTS:
        raise LimitExceededError(
            f"the functions hold {total_statements} statements and {total_text} characters of HLIL text; one scan "
            f"accepts at most {MAX_SCAN_STATEMENTS} statements and {MAX_SCAN_TEXT} characters: split the call",
            details={"max_statements": MAX_SCAN_STATEMENTS, "max_text_chars": MAX_SCAN_TEXT},
        )
    seen: Dict[int, int] = {}
    for position, item in enumerate(functions):
        where = f"analysis.functions[{position}]"
        _check_one_form(item, where)
        start = parse_address(item["address"], f"{where}.address")
        if start in seen:
            raise InputError(f"{where} repeats the function at {hex_address(start)} (analysis.functions[{seen[start]}])")
        seen[start] = position
    target = _target(core, analysis)
    engine = _engine(core, args.get("patterns"), max_statements)
    reports = []
    summaries: List[Dict[str, Any]] = []
    stopped = False
    built = 0  # statements built so far, with 'else if' splits and statements rebuilt from hlil_text

    def stop_check() -> None:
        if ctx.should_stop():
            raise _ScanStopped()

    for position, item in enumerate(functions):
        if ctx.should_stop():
            if not reports:
                ctx.check()  # nothing to report yet: answer timeout or cancelled
            stopped = True
            break
        where = f"analysis.functions[{position}]"
        name, address = _function_identity(item, where)
        try:
            statements, _form, total, _splits = _function_statements(
                core.models, item, where, max_statements, stop_check
            )
        except _ScanStopped:
            if not reports:
                ctx.check()
            stopped = True
            break
        built += len(statements)
        if built > MAX_SCAN_STATEMENTS:
            raise LimitExceededError(
                f"the functions up to {where} hold {built} statements, counting the statements rebuilt from "
                f"hlil_text and the 'else if' lines split in two; one scan accepts at most {MAX_SCAN_STATEMENTS} "
                "statements: split the call",
                details={"max_statements": MAX_SCAN_STATEMENTS, "max_text_chars": MAX_SCAN_TEXT},
            )
        result = _analyze(core, engine, statements, name, target)
        report = core.report.function_report(name, address, statements, result)
        reports.append(report)
        summaries.append(
            {
                "name": _echo_name(ctx, name, "some function names were shortened to fit the response size limit"),
                "address": hex_address(address),
                "statements": total,
                "hidden_count": report.hidden_count,
                "hidden_per_pattern": report.counts(),
                "kept_count": len({entry.index for entry in report.kept_items}),
                "folded_guards": report.folded,
                "skipped": _skip_code(core, report.skipped),
                "notes": _notes(
                    ctx, report.notes, _budget(ctx, NOTES_SHARE),
                    "some functions' hints were left out to fit the response size limit",
                ),
            }
        )
    notes: Tuple[str, ...] = ()
    if stopped:
        notes = ("Scan stopped after %d of %d functions." % (len(reports), len(functions)),)
        ctx.mark_truncated(
            f"the scan stopped at the time limit after {len(reports)} of {len(functions)} functions; the totals "
            "cover the functions listed only"
        )
    scan = core.report.ScanReport(
        analysis.get("binary", ""), engine.enabled_names(), tuple(reports), stopped, notes, len(functions)
    )
    totals = scan.totals()
    hint = None
    if not totals["hidden_statements"] and totals["functions_analysed"]:
        hint = "No boilerplate recognised in the supplied functions. " + core.report.NOTHING_FOUND_HINT
    data = {
        "binary": _echo_name(
            ctx, analysis.get("binary", ""), "the binary name was shortened to fit the response size limit"
        ),
        "target": target,
        "patterns": list(scan.patterns),
        "complete": not stopped,
        "totals": dict(totals, functions_supplied=len(functions)),
        "functions": _fit_page(ctx, summaries, args, SUMMARIES_SHARE, "function summaries"),
        "hint": hint,
    }
    return ToolResult(data)


# ---------------------------------------------------------------------------
# boilerplate-hider.list_patterns
# ---------------------------------------------------------------------------

def _list_patterns(args: Dict[str, Any], ctx: CallContext) -> Dict[str, Any]:
    recognizers = ctx.import_core(PLUGIN_ID, PACKAGE, "recognizers")
    items = [
        {
            "name": recognizer.name,
            "title": recognizer.title,
            "description": recognizer.description,
            "default_enabled": bool(recognizer.default_enabled),
            "kept_reason": recognizer.kept_reason,
        }
        for recognizer in recognizers.all_recognizers()
    ]
    return {"patterns": items, "default_patterns": [item["name"] for item in items if item["default_enabled"]]}


BN_SOURCES = ["bn_decompile", "get_il", "bn_functions", "bn_binary_info"]

TOOLS = [
    define_tool(
        name="boilerplate-hider.find_boilerplate",
        title="Find compiler boilerplate in one function's HLIL",
        description=(
            "Find the compiler boilerplate in one function's HLIL -- MSVC /GS stack-cookie setup and checks, "
            "GCC/Clang stack-protector canaries, Control Flow Guard check calls, stack probes, and optionally "
            "/GS prolog helpers and /RTC checks -- and decide which statements can be hidden while the listing "
            "stays coherent. Returns each recognised statement with its pattern and role, whether it is hidden "
            "or kept visible (and why), per-pattern counts, folded canary guards, hints, and optionally the "
            "cleaned HLIL listing."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=BN_SOURCES,
        input_schema=object_schema(
            {
                "analysis": FIND_ANALYSIS_SCHEMA,
                "patterns": PATTERNS_ARGUMENT,
                "max_statements": MAX_STATEMENTS_ARGUMENT,
                "include_listing": {
                    "type": "boolean",
                    "default": False,
                    "description": "Also return the function's HLIL with the hidden statements removed "
                    f"(at most {MAX_LISTING_CHARS} characters).",
                },
                "offset": offset_schema("Index of the first recognised statement to return."),
                "limit": limit_schema(100, 1000, "Most recognised statements to return."),
            },
            ["analysis"],
        ),
        impl=_find_boilerplate,
        data_schema=FIND_DATA_SCHEMA,
    ),
    define_tool(
        name="boilerplate-hider.scan",
        title="Scan many functions for compiler boilerplate",
        description=(
            "Scan the HLIL of many functions of one binary for compiler boilerplate (stack cookies, canaries, "
            "CFG checks, stack probes) as find_boilerplate does for one. Returns whole-scan totals (functions "
            "analysed, skipped, failed, hidden statements per pattern) and a per-function summary page."
        ),
        requirement=BN_ANALYSIS,
        bn_sources=BN_SOURCES,
        input_schema=object_schema(
            {
                "analysis": SCAN_ANALYSIS_SCHEMA,
                "patterns": PATTERNS_ARGUMENT,
                "max_statements": MAX_STATEMENTS_ARGUMENT,
                "offset": offset_schema("Index of the first function summary to return."),
                "limit": limit_schema(100, 1000, "Most function summaries to return."),
            },
            ["analysis"],
        ),
        impl=_scan,
        data_schema=SCAN_DATA_SCHEMA,
    ),
    define_tool(
        name="boilerplate-hider.list_patterns",
        title="List the boilerplate patterns",
        description=(
            "List the boilerplate patterns the plugin recognises, with a title, what each hides, whether it is "
            "enabled by default, and why its matches can stay visible. Use the names in the patterns argument "
            "of find_boilerplate and scan."
        ),
        requirement=NONE,
        input_schema=object_schema({}, []),
        impl=_list_patterns,
        data_schema=LIST_DATA_SCHEMA,
    ),
]
