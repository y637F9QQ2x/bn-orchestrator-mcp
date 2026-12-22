"""The adapter contract: :class:`ToolSpec`, :class:`CallContext` and shared helpers.

An adapter module ``bn_orchestrator/adapters/<plugin_module>.py`` exposes
``TOOLS: list[ToolSpec]`` for exactly one plugin.  The registry discovers it
automatically.  The normative description is ``docs/adapter-contract.md``;
the short version:

* Tool names are ``<plugin-id>.<verb>`` (``pe-triage.scan``).
* Every tool declares a requirement: ``raw_bytes`` (it reads the file named
  by its ``path`` argument through the secure loader), ``bn_analysis`` (the
  caller supplies Binary Ninja analysis data in its ``analysis`` argument; the
  tool never derives IL, cross-references or decompiler output from bytes) or
  ``none`` (everything is in its arguments).
* A handler takes the argument object and returns an envelope; it never
  raises.  :func:`define_tool` builds such a handler from an implementation
  function ``impl(args, ctx)`` that returns data (or a :class:`ToolResult`)
  and raises :class:`~bn_orchestrator.errors.OrchestratorError` subclasses for
  expected failures.
* Plugin cores are imported lazily, inside the implementation, with
  :meth:`CallContext.import_core` -- never at module import time, so a
  missing plugin still lists its tools.
"""

from __future__ import annotations

import contextlib
import contextvars
import copy
import itertools
import json
import logging
import math
import re
import threading
import time
import zlib
from dataclasses import dataclass, field
from types import ModuleType
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

import jsonschema
from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match

from .. import jsonscan, plugins
from ..config import Config
from ..envelope import (
    BN_ANALYSIS,
    DEFAULT_PAGE_LIMIT,
    MAX_PAGE_LIMIT,
    NONE,
    RAW_BYTES,
    REQUIREMENTS,
    RESERVED_META_KEYS,
    failure,
    finalize,
    page,
    success,
)
from ..errors import (
    CallCancelledError,
    DeadlineExceededError,
    InputError,
    InternalError,
    LimitExceededError,
    OrchestratorError,
    RegistrationError,
    clip_text,
)
from ..loader import LoadedBinary, load_binary

__all__ = [
    "ANALYSIS_ARGUMENT",
    "BN_ANALYSIS",
    "MAX_ADDRESS",
    "MAX_ARGUMENT_DEPTH",
    "MAX_ARGUMENT_NODES",
    "MAX_FILES_PER_CALL",
    "MAX_GZIP_MEMBERS",
    "MAX_HEX_BYTES",
    "MAX_TOOL_NAME_CHARS",
    "NONE",
    "ORCHESTRATOR_NAMESPACE",
    "PATH_ARGUMENT",
    "PATH_SCHEMA",
    "RAW_BYTES",
    "REQUIREMENTS",
    "REQUIREMENT_HELP",
    "SAFE_INTEGER",
    "TOOL_NAME_PATTERN",
    "CallContext",
    "StrictValidator",
    "ToolResult",
    "ToolSpec",
    "address_schema",
    "bytes_preview",
    "call_scope",
    "check_argument_bounds",
    "check_json_density",
    "gunzip_capped",
    "current_context",
    "define_tool",
    "hex_address",
    "hex_bytes_schema",
    "limit_schema",
    "object_schema",
    "offset_schema",
    "parse_address",
    "parse_hex_bytes",
]

_log = logging.getLogger("bn_orchestrator.adapters")

TOOL_NAME_PATTERN = re.compile(r"^(?P<plugin>[a-z][a-z0-9]*(?:-[a-z0-9]+)*)\.(?P<verb>[a-z][a-z0-9]*(?:_[a-z0-9]+)*)$")
#: Longest canonical tool name: its underscore alias (one character longer) then still fits the
#: 64-character tool-name limit of common LLM APIs.  Shorter is better: clients prefix MCP tool names.
MAX_TOOL_NAME_CHARS = 63
MAX_TITLE_CHARS = 80
MAX_DESCRIPTION_CHARS = 4000
MAX_BN_SOURCES = 16
MAX_TIMEOUT_S = 3600.0
ORCHESTRATOR_NAMESPACE = "orchestrator"
PATH_ARGUMENT = "path"
ANALYSIS_ARGUMENT = "analysis"
#: Deepest nesting accepted in tool arguments.
MAX_ARGUMENT_DEPTH = 64
#: Most JSON values (objects, arrays and scalars) accepted in the arguments of one call.
MAX_ARGUMENT_NODES = 4_000_000
MAX_ADDRESS = (1 << 64) - 1
#: Largest magnitude of a JSON integer in tool arguments (and in input schemas): the range RFC 8259 calls
#: interoperable, which every JSON parser -- also the ones that read numbers as doubles, such as JavaScript's --
#: holds exactly.  A larger integer may already have been rounded on its way here, so it is refused; addresses and
#: other 64-bit values travel as decimal or ``0x`` hex strings.
SAFE_INTEGER = (1 << 53) - 1
ADDRESS_PATTERN = r"^(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$"
#: Most files one call may read through the secure loader (``path`` plus ``<role>_path`` arguments);
#: with the per-file size limit this bounds the memory one call can pin.
MAX_FILES_PER_CALL = 4
#: Largest byte string a ``hex_bytes_schema`` argument may declare.
MAX_HEX_BYTES = 16 * 1024 * 1024
#: Most gzip members :func:`gunzip_capped` reads (the files it serves are written as one member; the same cap as
#: com-guid-resolver's ``jsonio.MAX_GZIP_MEMBERS``).
MAX_GZIP_MEMBERS = 64
#: Compressed bytes handed to the inflater at a time by :func:`gunzip_capped`.
_GZIP_CHUNK = 1 << 16
#: Hex digits only; :func:`parse_hex_bytes` checks that they come in pairs.  (``^(?:[0-9a-fA-F]{2})*$`` says both,
#: but Python's regex engine needs about 4 s for 32 million digits and holds the GIL all that time; a run of one
#: character set takes a fraction of a second.)
HEX_BYTES_PATTERN = r"^[0-9a-fA-F]*$"

_ARGUMENT_NAME = re.compile(r"^[a-z][a-z0-9_]*$")
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_BN_SOURCE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
_TOP_LEVEL_SCHEMA_KEYS = frozenset({"type", "properties", "required", "additionalProperties", "description", "title"})
_FORBIDDEN_SCHEMA_KEYS = frozenset({"$ref", "$defs", "definitions", "$dynamicRef", "$dynamicAnchor", "$anchor", "$id", "$schema"})
_HEX_ADDRESS = re.compile(r"0[xX][0-9a-fA-F]{1,16}")
_DEC_ADDRESS = re.compile(r"[0-9]{1,20}")
_HEX_DIGITS = re.compile(r"[0-9a-fA-F]*")
_MAX_VALIDATION_ERRORS = 50
#: Longest array a schema may declare ``uniqueItems`` for: a list jsonschema cannot sort (objects, or integers
#: mixed with strings) is checked pair by pair, quadratic in its length and not interruptible.
MAX_UNIQUE_ITEMS = 256

#: What each requirement means for the caller (shown in tool descriptions and the catalog).
REQUIREMENT_HELP: Mapping[str, str] = {
    RAW_BYTES: (
        "Pass `path`: the absolute path of the file on the machine that runs this server. The orchestrator reads "
        "the file itself (read-only; it is never executed) from the directories in BN_ORCH_ALLOWED_ROOTS."
    ),
    BN_ANALYSIS: (
        "Pass `analysis`: data obtained from Binary Ninja, for example through a Binary Ninja MCP server. This "
        "tool does not disassemble, lift or decompile anything itself, and its results are only as complete as "
        "the data supplied. Never invent analysis data."
    ),
    NONE: "Everything the tool needs is in its arguments; no file and no Binary Ninja data are required.",
}


# ---------------------------------------------------------------------------
# JSON Schema helpers
# ---------------------------------------------------------------------------

def _strict_integer(_checker: Any, instance: Any) -> bool:
    return isinstance(instance, int) and not isinstance(instance, bool)


#: Draft 2020-12 validator in which ``integer`` excludes floats such as ``1.0``
#: (JSON Schema accepts them; Python code receiving them would misbehave).
StrictValidator = jsonschema.validators.extend(
    Draft202012Validator,
    type_checker=Draft202012Validator.TYPE_CHECKER.redefine("integer", _strict_integer),
)

PATH_SCHEMA: Mapping[str, Any] = {
    "type": "string",
    "minLength": 1,
    "maxLength": 4096,
    "description": (
        "Absolute path of the file to analyse on the machine that runs the server. It is read, never executed, "
        "and must lie inside BN_ORCH_ALLOWED_ROOTS."
    ),
}


def address_schema(description: str) -> Dict[str, Any]:
    """Schema of an address argument: a decimal/``0x`` hex string in 0 .. 2**64-1, or an integer up to
    :data:`SAFE_INTEGER` (larger addresses, such as kernel ones, are strings)."""
    return {
        "type": ["integer", "string"],
        "minimum": 0,
        "maximum": SAFE_INTEGER,
        "pattern": ADDRESS_PATTERN,
        "description": description,
    }


def offset_schema(description: str = "Index of the first item to return (paging; default 0).") -> Dict[str, Any]:
    return {"type": "integer", "minimum": 0, "maximum": SAFE_INTEGER, "default": 0, "description": description}


def limit_schema(default: int = DEFAULT_PAGE_LIMIT, maximum: int = MAX_PAGE_LIMIT, description: Optional[str] = None) -> Dict[str, Any]:
    if not 1 <= default <= maximum <= MAX_PAGE_LIMIT:
        raise RegistrationError(f"limit_schema needs 1 <= default <= maximum <= {MAX_PAGE_LIMIT}")
    return {
        "type": "integer",
        "minimum": 1,
        "maximum": maximum,
        "default": default,
        "description": description or f"Most items to return (paging; default {default}, at most {maximum}).",
    }


def object_schema(
    properties: Mapping[str, Mapping[str, Any]],
    required: Sequence[str] = (),
    *,
    description: Optional[str] = None,
) -> Dict[str, Any]:
    """A closed object schema (``additionalProperties: false``)."""
    schema: Dict[str, Any] = {
        "type": "object",
        "properties": copy.deepcopy(dict(properties)),
        "required": list(required),
        "additionalProperties": False,
    }
    if description:
        schema["description"] = description
    return schema


def _json_path(parts: Sequence[Any]) -> str:
    """``$.a[0]["b c"]`` -- the same notation as ``meta.truncations`` paths.

    This must stay in step with ``envelope._child_path``: the registry looks truncation records up by this
    path, so the two formatters have to write every key the same way.
    """
    text = "$"
    for part in parts:
        if isinstance(part, int):
            text += f"[{part}]"
        elif _IDENTIFIER.match(str(part)):
            text += f".{part}"
        else:
            text += f"[{json.dumps(clip_text(str(part), 64))}]"
    return text


def _argument_path(parts: Sequence[Any]) -> str:
    """The path of a client-supplied argument, in the notation of :func:`_json_path`, for error reports.

    Keys come from the client and the path is copied into error messages and ``details.path``, so every key
    is shortened to 64 characters, and only a key that is wholly an identifier (no trailing newline) is
    written in the dotted form. Apart from a key ending in a newline, a key of 64 characters or fewer comes out
    exactly as :func:`_json_path` writes it.
    """
    text = "$"
    for part in parts:
        if isinstance(part, int):
            text += f"[{part}]"
            continue
        key = clip_text(str(part), 64)
        if _IDENTIFIER.fullmatch(key):
            text += f".{key}"
        else:
            text += f"[{json.dumps(key)}]"
    return text


# ---------------------------------------------------------------------------
# argument helpers
# ---------------------------------------------------------------------------

def _declares_hex_bytes(schema: Any) -> bool:
    """True when a schema has a :func:`hex_bytes_schema` field anywhere."""
    stack = [schema]
    while stack:
        item = stack.pop()
        if isinstance(item, Mapping):
            if item.get("pattern") == HEX_BYTES_PATTERN:
                return True
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


def _odd_hex_bytes(schema: Mapping[str, Any], arguments: Any) -> Optional[List[Any]]:
    """The path of the first :func:`hex_bytes_schema` value with an odd number of digits, else None.

    ``HEX_BYTES_PATTERN`` checks the digits only (a repeated pair would cost the regex engine seconds for long
    strings), so the pairs are counted here, with the same JSON paths as schema errors.
    """
    stack: List[Tuple[Any, Any, List[Any]]] = [(schema, arguments, [])]
    while stack:
        node, value, parts = stack.pop()
        if not isinstance(node, Mapping):
            continue
        if node.get("pattern") == HEX_BYTES_PATTERN and isinstance(value, str) and len(value) % 2:
            return parts
        for key in ("anyOf", "oneOf", "allOf"):
            for option in node.get(key, ()):
                stack.append((option, value, parts))
        properties = node.get("properties")
        if isinstance(value, dict) and isinstance(properties, Mapping):
            for name, child in value.items():
                if name in properties:
                    stack.append((properties[name], child, parts + [name]))
        items = node.get("items")
        if isinstance(value, list) and isinstance(items, Mapping):
            for index, child in enumerate(value):
                stack.append((items, child, parts + [index]))
    return None


def _crumb_path(crumb: Any) -> str:
    parts: List[Any] = []
    while crumb is not None:
        key, crumb = crumb
        parts.append(key)
    return _argument_path(list(reversed(parts)))


def _check_argument_scalar(item: Any, crumb: Any) -> None:
    if isinstance(item, float):
        if not math.isfinite(item):
            raise InputError(f"non-finite number in the arguments (at {_crumb_path(crumb)})")
    elif isinstance(item, int):
        if not -SAFE_INTEGER <= item <= SAFE_INTEGER and not isinstance(item, bool):
            raise InputError(
                f"the integer at {_crumb_path(crumb)} is beyond +-(2**53-1), which JSON parsers that read numbers as "
                "doubles round (it may already have been changed on its way here); give addresses and other 64-bit "
                "values as 0x hex strings, such as \"0xfffff80000001000\"",
                details={"path": _crumb_path(crumb), "max_integer": SAFE_INTEGER},
            )
    elif item is not None and not isinstance(item, str):
        raise InputError(f"unsupported value of type {type(item).__name__} in the arguments (at {_crumb_path(crumb)})")


def check_argument_bounds(value: Any, *, max_depth: int = MAX_ARGUMENT_DEPTH, max_nodes: int = MAX_ARGUMENT_NODES) -> None:
    """Reject arguments that are too deep, too large or not plain JSON (iterative; no recursion).

    Only objects and arrays wait on the work stack (values are checked where they are found, and their
    location is spelled out only for an error), so the check needs memory for the containers alone.
    """
    def too_deep(crumb: Any) -> LimitExceededError:
        return LimitExceededError(f"the arguments are nested deeper than {max_depth} levels (at {_crumb_path(crumb)})",
                                  details={"max_depth": max_depth})

    if not isinstance(value, (dict, list)):
        _check_argument_scalar(value, None)
        return
    stack: List[Tuple[Any, int, Any]] = [(value, 0, None)]
    nodes = 1
    while stack:
        item, depth, crumb = stack.pop()
        nodes += len(item)
        if nodes > max_nodes:
            raise LimitExceededError(f"the arguments hold more than {max_nodes} values", details={"max_nodes": max_nodes})
        is_object = isinstance(item, dict)
        for key, child in (item.items() if is_object else enumerate(item)):
            if is_object and not isinstance(key, str):
                raise InputError(f"object keys must be strings (at {_crumb_path(crumb)})")
            if depth + 1 > max_depth:
                raise too_deep((key, crumb))
            if isinstance(child, (dict, list)):
                stack.append((child, depth + 1, (key, crumb)))
            else:
                _check_argument_scalar(child, (key, crumb))


def parse_address(value: Any, name: str = "address") -> int:
    """An address argument (integer, decimal string or ``0x`` hex string) as an int in 0 .. 2**64-1."""
    if isinstance(value, bool):
        raise InputError(f"{name} must be an integer or a hex string such as 0x401000, not a boolean")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if _HEX_ADDRESS.fullmatch(text):
            number = int(text, 16)
        elif _DEC_ADDRESS.fullmatch(text):
            number = int(text, 10)
        else:
            raise InputError(f"{name} must be an integer or a hex string such as 0x401000, not {clip_text(repr(value), 80)}")
    else:
        raise InputError(f"{name} must be an integer or a hex string such as 0x401000")
    if not 0 <= number <= MAX_ADDRESS:
        raise InputError(f"{name} is outside 0 .. 2**64-1")
    return number


def hex_address(value: int) -> str:
    """``0x``-prefixed lower-case hex text of an address (the output form of every address)."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_ADDRESS:
        raise InternalError(f"not an address: {value!r}")
    return f"0x{value:x}"


def hex_bytes_schema(description: str, max_bytes: int) -> Dict[str, Any]:
    """Schema of a byte-string argument: hex digits, two per byte (``"4d5a90"``), at most ``max_bytes`` bytes.

    The one way tools take raw bytes in their arguments; name such arguments
    ``<role>_hex`` (``data_hex``, ``key_hex``) and read them with :func:`parse_hex_bytes`.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= MAX_HEX_BYTES:
        raise RegistrationError(f"hex_bytes_schema needs 1 <= max_bytes <= {MAX_HEX_BYTES}")
    return {"type": "string", "pattern": HEX_BYTES_PATTERN, "maxLength": 2 * max_bytes, "description": description}


def parse_hex_bytes(value: Any, name: str = "data_hex") -> bytes:
    """A :func:`hex_bytes_schema` argument as bytes (hex digits, two per byte, no ``0x`` and no separators)."""
    if not isinstance(value, str) or len(value) % 2 or not _HEX_DIGITS.fullmatch(value):
        raise InputError(f"{name} must be hex digits, two per byte, without 0x or separators (for example 4d5a90)")
    return bytes.fromhex(value)


def gunzip_capped(data: bytes, limit: int) -> bytes:
    """The content of gzip data, as ``gzip.GzipFile(...).read(limit + 1)`` gives it: every member in turn
    (each one's CRC and length checked), zero padding after the last ignored, at most ``limit + 1`` bytes
    produced -- so a result longer than ``limit`` means the content is.  Raises ``ValueError`` for data that is
    not gzip, is damaged, ends early or holds more than :data:`MAX_GZIP_MEMBERS` members.

    The input is fed to the inflater in :data:`_GZIP_CHUNK` pieces from a moving offset, so the work is linear
    in the input: the tail after a member is never copied (many small members would otherwise cost quadratic
    time).
    """
    view = memoryview(data)
    out = bytearray()
    pos = 0
    members = 0
    while len(out) <= limit:
        members += 1
        if members > MAX_GZIP_MEMBERS:
            raise ValueError(f"more than {MAX_GZIP_MEMBERS} gzip members")
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        while not inflater.eof:
            if pos >= len(view):
                raise ValueError("the gzip data ends early")
            chunk = view[pos:pos + _GZIP_CHUNK]
            try:
                out += inflater.decompress(chunk, limit + 1 - len(out))
            except zlib.error as exc:
                raise ValueError(f"damaged gzip data: {exc}") from None
            if len(out) > limit:
                return bytes(out)
            pos += len(chunk) - len(inflater.unused_data)
        if view[pos:pos + 2] == b"\x1f\x8b":
            continue
        if view[pos:].tobytes().strip(b"\x00"):
            raise ValueError("unexpected bytes after the gzip data")
        break
    return bytes(out)


def check_json_density(text: Any, what: str, max_containers: int) -> None:
    """Refuse JSON text read from a file before it is parsed when it holds more objects and arrays than any valid
    document of its kind can (``max_containers``).

    Parsed, an empty object or array costs about 50 times its two characters, so a small file -- or a compressed
    one, a few kilobytes for tens of megabytes of text -- of nothing but brackets would make the parser allocate
    gigabytes.  Every ``{`` and ``[`` is counted first (fast); only when that exceeds the limit are those inside
    strings left out (:func:`bn_orchestrator.jsonscan.bounded_counts`), so a document that merely quotes many
    brackets is still parsed.
    """
    containers = jsonscan.bounded_counts(text, max_containers, len(text))[0]
    if containers > max_containers:
        raise LimitExceededError(
            f"{what} holds {containers} objects and arrays ('{{' and '[' characters outside strings), more than a "
            f"valid document can ({max_containers}); it was not parsed",
            details={"containers": containers, "max_containers": max_containers},
        )


def bytes_preview(data: Any, limit: int = 64) -> Dict[str, Any]:
    """The output form of a byte string: ``{"hex": <first limit bytes as hex>, "size": n, "truncated": bool}``.

    Bytes are rarely useful to a model; return a short preview, never bulk content.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise InternalError(f"bytes_preview needs a positive limit, not {limit!r}")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise InternalError(f"bytes_preview needs bytes, not {type(data).__name__}")
    size = len(data) if not isinstance(data, memoryview) else data.nbytes
    return {"hex": bytes(data[:limit]).hex(), "size": size, "truncated": size > limit}


# ---------------------------------------------------------------------------
# the tool specification
# ---------------------------------------------------------------------------

Handler = Callable[[Dict[str, Any]], Dict[str, Any]]


def _bad(name: Any, message: str) -> RegistrationError:
    return RegistrationError(f"tool {name!r}: {message}")


def _check_schema_tree(name: str, schema: Any, where: str) -> None:
    stack = [schema]
    while stack:
        item = stack.pop()
        if isinstance(item, Mapping):
            for key, child in item.items():
                if key in _FORBIDDEN_SCHEMA_KEYS:
                    raise _bad(name, f"{where} must be self-contained: {key!r} is not allowed")
                stack.append(child)
            limit = item.get("maxItems")
            if item.get("uniqueItems") is True and (
                isinstance(limit, bool) or not isinstance(limit, int) or limit > MAX_UNIQUE_ITEMS
            ):
                raise _bad(name, f"{where} may declare uniqueItems only on arrays of at most {MAX_UNIQUE_ITEMS} items "
                                 "(maxItems): jsonschema compares the items of a list it cannot sort pair by pair")
        elif isinstance(item, list):
            stack.extend(item)


_BOUND_KEYWORDS = ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum")


def _check_integer_bounds(name: str, schema: Any) -> None:
    """No bound of an argument schema lies beyond +-:data:`SAFE_INTEGER`: integers there are refused anyway
    (:func:`check_argument_bounds`), so a schema must not advertise them -- larger values are strings."""
    stack = [schema]
    while stack:
        item = stack.pop()
        if isinstance(item, Mapping):
            for keyword in _BOUND_KEYWORDS:
                bound = item.get(keyword)
                if isinstance(bound, (int, float)) and not isinstance(bound, bool) and abs(bound) > SAFE_INTEGER:
                    raise _bad(name, f"input_schema bounds an argument by {bound} ({keyword}); integers in arguments "
                                     "are limited to +-(2**53-1), so accept larger values as decimal or 0x strings")
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _check_meta_schema(name: str, schema: Any, where: str) -> None:
    if not isinstance(schema, Mapping):
        raise _bad(name, f"{where} must be a JSON Schema object")
    try:
        StrictValidator.check_schema(schema)
    except jsonschema.SchemaError as exc:
        raise _bad(name, f"{where} is not a valid JSON Schema: {clip_text(exc.message, 300)}") from None
    _check_schema_tree(name, schema, where)


def _check_analysis_schema(name: str, analysis: Mapping[str, Any]) -> None:
    """The ``analysis`` argument documents exactly the Binary Ninja data it accepts (a closed, described object)."""
    fields = analysis.get("properties")
    if analysis.get("additionalProperties") is not False or not isinstance(fields, Mapping) or not fields:
        raise _bad(
            name,
            "the 'analysis' argument must be a closed object schema that declares the fields it accepts "
            "(build it with object_schema)",
        )
    for field_name, field_schema in fields.items():
        if not _ARGUMENT_NAME.match(field_name):
            raise _bad(name, f"analysis field {field_name!r} must be snake_case")
        text = field_schema.get("description") if isinstance(field_schema, Mapping) else None
        if not isinstance(text, str) or not text.strip():
            raise _bad(name, f"analysis field {field_name!r} needs a description naming the Binary Ninja data it holds")


def _check_spec(spec: "ToolSpec") -> None:
    name = spec.name
    if not isinstance(name, str) or len(name) > MAX_TOOL_NAME_CHARS or not TOOL_NAME_PATTERN.match(name):
        raise _bad(
            name,
            f"the name must look like '<plugin-id>.<verb>' (lower case; verb in snake_case; at most "
            f"{MAX_TOOL_NAME_CHARS} characters)",
        )
    plugin = name.split(".", 1)[0]
    if plugin != ORCHESTRATOR_NAMESPACE and plugin not in plugins.KNOWN_PLUGINS:
        raise _bad(name, f"{plugin!r} is not a known plugin id")
    title = spec.title
    if not isinstance(title, str) or not title.strip() or len(title) > MAX_TITLE_CHARS or "\n" in title:
        raise _bad(name, f"the title must be one line of 1..{MAX_TITLE_CHARS} characters")
    description = spec.description
    if not isinstance(description, str) or not description.strip() or len(description) > MAX_DESCRIPTION_CHARS:
        raise _bad(name, f"the description must be 1..{MAX_DESCRIPTION_CHARS} characters")
    if spec.requirement not in REQUIREMENTS:
        raise _bad(name, f"the requirement must be one of {', '.join(REQUIREMENTS)}")
    if not callable(spec.handler):
        raise _bad(name, "the handler must be callable")
    schema = spec.input_schema
    _check_meta_schema(name, schema, "input_schema")
    _check_integer_bounds(name, schema)
    extra = set(schema) - _TOP_LEVEL_SCHEMA_KEYS
    if extra:
        raise _bad(name, f"input_schema may only use {sorted(_TOP_LEVEL_SCHEMA_KEYS)} at the top level, not {sorted(extra)}")
    if schema.get("type") != "object" or schema.get("additionalProperties") is not False:
        raise _bad(name, "input_schema must be an object schema with additionalProperties: false")
    properties = schema.get("properties")
    if not isinstance(properties, Mapping):
        raise _bad(name, "input_schema needs 'properties'")
    for argument, argument_schema in properties.items():
        if not _ARGUMENT_NAME.match(argument):
            raise _bad(name, f"argument name {argument!r} must be snake_case")
        if not isinstance(argument_schema, Mapping):
            raise _bad(name, f"argument {argument!r} needs a schema object")
        text = argument_schema.get("description")
        if not isinstance(text, str) or not text.strip():
            raise _bad(name, f"argument {argument!r} needs a description")
    required = schema.get("required", [])
    if not isinstance(required, list) or len(set(required)) != len(required) or not set(required) <= set(properties):
        raise _bad(name, "input_schema 'required' must list distinct declared arguments")
    path = properties.get(PATH_ARGUMENT)
    analysis = properties.get(ANALYSIS_ARGUMENT)
    if path is not None and path.get("type") != "string":
        raise _bad(name, "the 'path' argument must be a string")
    if spec.requirement == RAW_BYTES:
        if path is None or PATH_ARGUMENT not in required:
            raise _bad(name, "a raw_bytes tool must require a 'path' argument")
        if analysis is not None:
            raise _bad(name, "a raw_bytes tool cannot take an 'analysis' argument (use bn_analysis)")
    elif spec.requirement == BN_ANALYSIS:
        if analysis is None or ANALYSIS_ARGUMENT not in required or analysis.get("type") != "object":
            raise _bad(name, "a bn_analysis tool must require an object 'analysis' argument")
        _check_analysis_schema(name, analysis)
    elif path is not None or analysis is not None:
        raise _bad(name, "a tool with requirement 'none' cannot take 'path' or 'analysis' arguments")
    if spec.data_schema is not None:
        _check_meta_schema(name, spec.data_schema, "data_schema")
    sources = spec.bn_sources
    if not isinstance(sources, tuple) or not all(isinstance(item, str) and _BN_SOURCE.match(item) for item in sources):
        raise _bad(name, "bn_sources must be short identifiers of Binary Ninja MCP tools")
    if spec.requirement == BN_ANALYSIS:
        if not 1 <= len(sources) <= MAX_BN_SOURCES:
            raise _bad(name, f"a bn_analysis tool must name 1..{MAX_BN_SOURCES} bn_sources the caller can get the data from")
    elif sources:
        raise _bad(name, "only bn_analysis tools have bn_sources")
    timeout = spec.timeout_s
    if timeout is not None and (
        isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= MAX_TIMEOUT_S
    ):
        raise _bad(name, f"timeout_s must be a number in (0, {MAX_TIMEOUT_S:g}]")


@dataclass(frozen=True, eq=False)
class ToolSpec:
    """One MCP tool: identity, contract metadata, argument schema and handler.

    ``handler(arguments) -> envelope`` must never raise; build it with
    :func:`define_tool` unless there is a reason not to.  ``data_schema``
    (optional) describes the envelope's ``data`` on success and is enforced by
    the registry.  ``bn_sources`` names the Binary Ninja MCP tools that can
    supply a ``bn_analysis`` tool's data.  ``timeout_s`` can only shorten the
    server-wide time limit.  Construction validates everything and raises
    :class:`~bn_orchestrator.errors.RegistrationError` on any violation.
    """

    name: str
    title: str
    description: str
    requirement: str
    input_schema: Mapping[str, Any]
    handler: Handler
    data_schema: Optional[Mapping[str, Any]] = None
    bn_sources: Tuple[str, ...] = ()
    timeout_s: Optional[float] = None
    _validator: Any = field(default=None, init=False, repr=False)
    _data_validator: Any = field(default=None, init=False, repr=False)
    _hex_bytes: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        if isinstance(self.bn_sources, list):
            object.__setattr__(self, "bn_sources", tuple(self.bn_sources))
        _check_spec(self)
        object.__setattr__(self, "input_schema", copy.deepcopy(dict(self.input_schema)))
        object.__setattr__(self, "_validator", StrictValidator(self.input_schema))
        object.__setattr__(self, "_hex_bytes", _declares_hex_bytes(self.input_schema))
        if self.data_schema is not None:
            object.__setattr__(self, "data_schema", copy.deepcopy(dict(self.data_schema)))
            object.__setattr__(self, "_data_validator", StrictValidator(self.data_schema))

    @property
    def plugin(self) -> str:
        """The plugin id (``orchestrator`` for the built-in tools)."""
        return self.name.split(".", 1)[0]

    @property
    def verb(self) -> str:
        return self.name.split(".", 1)[1]

    def validate(self, arguments: Mapping[str, Any]) -> Dict[str, Any]:
        """``arguments`` checked against ``input_schema``, with top-level defaults filled in."""
        if not isinstance(arguments, Mapping):
            raise InputError("the arguments must be a JSON object")
        errors = itertools.islice(self._validator.iter_errors(arguments), _MAX_VALIDATION_ERRORS)
        error = best_match(errors)
        if error is not None:
            location = _argument_path(list(error.absolute_path))
            raise InputError(
                f"invalid arguments at {location}: {clip_text(error.message, 500)}",
                details={"path": location, "keyword": str(error.validator)},
            )
        odd = _odd_hex_bytes(self.input_schema, arguments) if self._hex_bytes else None
        if odd is not None:
            location = _argument_path(odd)
            raise InputError(
                f"invalid arguments at {location}: hex digits must come in pairs, two per byte",
                details={"path": location, "keyword": "pattern"},
            )
        args = dict(arguments)
        for argument, argument_schema in self.input_schema["properties"].items():
            if argument not in args and "default" in argument_schema:
                args[argument] = copy.deepcopy(argument_schema["default"])
        return args

    def check_data(self, data: Any) -> None:
        """Raise :class:`InternalError` when ``data`` does not match ``data_schema``."""
        if self._data_validator is None:
            return
        errors = itertools.islice(self._data_validator.iter_errors(data), _MAX_VALIDATION_ERRORS)
        error = best_match(errors)
        if error is not None:
            location = _json_path(list(error.absolute_path))
            raise InternalError(f"{self.name} returned data that violates its data_schema at {location}: "
                                f"{clip_text(error.message, 300)}")


# ---------------------------------------------------------------------------
# the call context
# ---------------------------------------------------------------------------

class CallContext:
    """Per-call services for an implementation: limits, deadline, file loading, warnings.

    The registry creates one per call; :func:`define_tool` creates a default
    one (``Config()``: file access disabled) when a handler is invoked
    directly.  ``preloaded`` maps paths to files an orchestration meta-tool
    already read through the secure loader of the same registry (the step of
    a pipeline reuses them, see :meth:`load`).
    """

    def __init__(
        self,
        tool: str,
        requirement: str,
        config: Optional[Config] = None,
        *,
        timeout_s: Optional[float] = None,
        deadline: Optional[float] = None,
        cancel_event: Optional[threading.Event] = None,
        registry: Any = None,
        preloaded: Optional[Mapping[str, LoadedBinary]] = None,
    ) -> None:
        self.tool = tool
        self.requirement = requirement
        self.config = config if config is not None else Config()
        self.timeout_s = float(timeout_s) if timeout_s is not None else self.config.tool_timeout_s
        self.deadline = deadline if deadline is not None else time.monotonic() + self.timeout_s
        self.cancel_event = cancel_event if cancel_event is not None else threading.Event()
        self.registry = registry
        self.bytes_read = 0
        self._preloaded: Dict[str, LoadedBinary] = dict(preloaded) if preloaded else {}
        self._binary: Optional[LoadedBinary] = None
        self._warnings: List[str] = []
        self._truncated = False
        self._inputs: List[Dict[str, Any]] = []

    # -- time ---------------------------------------------------------------

    def remaining_s(self) -> float:
        """Seconds left before the deadline (0 when it has passed, never more than the timeout)."""
        return min(self.timeout_s, max(0.0, self.deadline - time.monotonic()))

    def should_stop(self) -> bool:
        """True once the call is cancelled or past its deadline (pass to cores as a stop callback)."""
        return self.cancel_event.is_set() or time.monotonic() >= self.deadline

    def check(self) -> None:
        """Raise when the call was cancelled or ran out of time."""
        if self.cancel_event.is_set():
            raise CallCancelledError(f"{self.tool} was cancelled")
        if time.monotonic() >= self.deadline:
            raise DeadlineExceededError(
                f"{self.tool} did not finish within its time limit of {self.timeout_s:g} s",
                details={"timeout_s": self.timeout_s},
            )

    @contextlib.contextmanager
    def hold(self, lock: Any) -> Iterator[None]:
        """Hold ``lock`` (a ``threading`` lock) for the block, waiting for it no longer than the call may run.

        A call abandoned at the hard time limit keeps running and may keep a
        lock, so never wait for one without a timeout; this raises ``timeout``
        (or ``cancelled``) instead of waiting past the deadline, and stops
        waiting as soon as the call is cancelled.
        """
        if not plugins.acquire_lock(lock, self.remaining_s(), self.should_stop):
            self.check()
            raise DeadlineExceededError(
                f"{self.tool} timed out waiting for another call to release the plugin core",
                details={"timeout_s": self.timeout_s},
            )
        try:
            yield
        finally:
            lock.release()

    # -- inputs -------------------------------------------------------------

    def load(self, path: Any) -> LoadedBinary:
        """Read a file through the secure loader (counted in ``meta.bytes_read`` and ``meta.inputs``).

        At most :data:`MAX_FILES_PER_CALL` files per call.  A file preloaded
        for exactly this path by the orchestration meta-tool running the call
        (read through the same registry's loader, so under the same policy)
        is reused instead of being read again.
        """
        self.check()
        if len(self._inputs) >= MAX_FILES_PER_CALL:
            raise LimitExceededError(
                f"{self.tool} may read at most {MAX_FILES_PER_CALL} files per call",
                details={"max_files": MAX_FILES_PER_CALL},
            )
        shared = self._preloaded.get(path) if isinstance(path, str) else None
        binary = shared if shared is not None else load_binary(path, self.config.load_policy())
        self.bytes_read += binary.size
        self._inputs.append(binary.describe())
        return binary

    @property
    def binary(self) -> LoadedBinary:
        """The file named by the ``path`` argument (loaded before the implementation runs)."""
        if self._binary is None:
            raise InternalError(f"{self.tool} has no loaded file (it declares no 'path' argument)")
        return self._binary

    @binary.setter
    def binary(self, value: LoadedBinary) -> None:
        self._binary = value

    def import_core(self, plugin_id: str, pkg: str, module: str = "") -> ModuleType:
        """Import a plugin core module (see :func:`bn_orchestrator.plugins.import_core`).

        Waiting for another call that is still importing the same plugin counts against this call's time: a
        core import that hangs makes later calls time out instead of blocking their workers for ever, and a
        call cancelled while it waits stops waiting at once.
        """
        try:
            with plugins.lock_wait_limit(self.remaining_s(), self.should_stop):
                return plugins.import_core(plugin_id, pkg, module)
        except plugins.PluginBusyError:
            self.check()
            raise DeadlineExceededError(
                f"{self.tool} timed out waiting for the plugin core to finish importing",
                details={"timeout_s": self.timeout_s},
            ) from None

    def within_file_limit(self, requested: int, argument: str) -> int:
        """``requested`` bytes of memory a tool may fill (decompressed or unpacked data), never more than the
        server's file size limit: a call can then hold no more than the operator allows for a file read through
        the loader.  A lowered value is reported as a warning naming ``argument``.
        """
        ceiling = self.config.max_file_bytes
        if requested <= ceiling:
            return requested
        self.warn(f"{argument} asks for {requested} bytes, more than the server's file size limit; it was lowered to "
                  f"{ceiling} bytes (BN_ORCH_MAX_FILE_BYTES)")
        return ceiling

    def require_document(self, binary: LoadedBinary, what: str) -> None:
        """Refuse a file the tool parses whole into Python objects (``what``: "coverage files", ...) when it is
        larger than the server's document limit: parsed, text and JSON take up to about 50 times their size.
        """
        limit = self.config.max_document_bytes
        if binary.size > limit:
            raise LimitExceededError(
                f"{binary.name} is {binary.size} bytes, more than the {limit} bytes this server parses for {what} "
                "(BN_ORCH_MAX_DOCUMENT_BYTES: parsed documents take up to about 50 times their size in memory)",
                details={"size": binary.size, "max_bytes": limit},
            )

    # -- results ------------------------------------------------------------

    def warn(self, message: str) -> None:
        """Add a warning to the envelope (duplicates are dropped)."""
        text = str(message).strip()
        if text and text not in self._warnings:
            self._warnings.append(text)

    @property
    def warnings(self) -> List[str]:
        return list(self._warnings)

    def mark_truncated(self, reason: Optional[str] = None) -> None:
        """Declare the data incomplete (``meta.truncated``); ``reason`` becomes a warning."""
        self._truncated = True
        if reason:
            self.warn(reason)

    @property
    def truncated(self) -> bool:
        return self._truncated

    def page(self, items: Sequence[Any], offset: int = 0, limit: int = DEFAULT_PAGE_LIMIT) -> Dict[str, Any]:
        """:func:`bn_orchestrator.envelope.page`; an incomplete page marks the data truncated."""
        result = page(items, offset, limit)
        if result["truncated"]:
            self._truncated = True
        return result

    def meta(self) -> Dict[str, Any]:
        """The orchestrator-owned ``meta`` fields of this call."""
        out: Dict[str, Any] = {"bytes_read": self.bytes_read, "truncated": self._truncated}
        if self._inputs:
            out["inputs"] = [dict(item) for item in self._inputs]
        if self.requirement == BN_ANALYSIS:
            out["analysis_source"] = "caller_supplied"
        return out


_CURRENT: "contextvars.ContextVar[Optional[CallContext]]" = contextvars.ContextVar("bn_orchestrator_call", default=None)


def current_context() -> Optional[CallContext]:
    """The context of the call running in this thread, if any."""
    return _CURRENT.get()


@contextlib.contextmanager
def call_scope(ctx: CallContext) -> Iterator[CallContext]:
    """Make ``ctx`` the current call context for the duration of the block."""
    token = _CURRENT.set(ctx)
    try:
        yield ctx
    finally:
        _CURRENT.reset(token)


# ---------------------------------------------------------------------------
# define_tool
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ToolResult:
    """What an implementation may return instead of bare data: data plus warnings and extra meta.

    ``meta`` keys must not collide with the orchestrator-owned keys
    (``bytes_read``, ``truncated``, ``truncations``, ``elapsed_ms``,
    ``inputs``, ``analysis_source``).
    """

    data: Any
    warnings: Sequence[str] = ()
    meta: Mapping[str, Any] = field(default_factory=dict)


Impl = Callable[[Dict[str, Any], CallContext], Any]


def _run(spec: ToolSpec, impl: Impl, arguments: Any) -> Dict[str, Any]:
    ctx = current_context()
    scope: Any = contextlib.nullcontext()
    if ctx is None or ctx.tool != spec.name:
        ctx = CallContext(spec.name, spec.requirement, Config(), timeout_s=spec.timeout_s)
        scope = call_scope(ctx)
    with scope:
        try:
            args = spec.validate(arguments)
            if PATH_ARGUMENT in spec.input_schema["properties"] and PATH_ARGUMENT in args:
                ctx.binary = ctx.load(args[PATH_ARGUMENT])
            ctx.check()
            outcome = impl(args, ctx)
            extra_meta: Mapping[str, Any] = {}
            data = outcome
            if isinstance(outcome, ToolResult):
                data = outcome.data
                messages = [outcome.warnings] if isinstance(outcome.warnings, str) else outcome.warnings
                for message in messages:
                    ctx.warn(message)
                extra_meta = outcome.meta
            reserved = sorted(set(extra_meta) & RESERVED_META_KEYS)
            if reserved:
                raise InternalError(f"{spec.name} set orchestrator-owned meta keys {reserved}")
            meta = ctx.meta()
            meta.update(extra_meta)
            envelope = success(spec.name, spec.requirement, data, warnings=ctx.warnings, meta=meta)
        except OrchestratorError as exc:
            envelope = failure(spec.name, spec.requirement, exc, warnings=ctx.warnings, meta=ctx.meta())
        except (Exception, SystemExit) as exc:  # the contract: a handler never raises
            _log.error("%s failed with an unexpected %s", spec.name, type(exc).__name__, exc_info=True)
            envelope = failure(
                spec.name,
                spec.requirement,
                InternalError(f"{spec.name} failed unexpectedly ({type(exc).__name__}); the server log has details"),
                warnings=ctx.warnings,
                meta=ctx.meta(),
            )
        limits = ctx.config.limits()
        try:
            return finalize(envelope, limits)
        except OrchestratorError as exc:
            _log.error("%s produced an unrepresentable result: %s", spec.name, exc.message)
            return finalize(failure(spec.name, spec.requirement, InternalError(exc.message), meta=ctx.meta()), limits)


def define_tool(
    *,
    name: str,
    title: str,
    description: str,
    requirement: str,
    input_schema: Mapping[str, Any],
    impl: Impl,
    data_schema: Optional[Mapping[str, Any]] = None,
    bn_sources: Sequence[str] = (),
    timeout_s: Optional[float] = None,
) -> ToolSpec:
    """Build a :class:`ToolSpec` whose handler runs ``impl(args, ctx)`` inside the contract.

    The handler validates the arguments (filling top-level defaults), loads
    the ``path`` argument through the secure loader when the tool declares
    one (``ctx.binary``), runs ``impl``, and converts its return value -- or
    any exception -- into a finalized envelope.  It never raises.
    """
    if not callable(impl):
        raise _bad(name, "impl must be callable")
    holder: Dict[str, ToolSpec] = {}

    def handler(arguments: Dict[str, Any]) -> Dict[str, Any]:
        return _run(holder["spec"], impl, arguments)

    spec = ToolSpec(
        name=name,
        title=title,
        description=description,
        requirement=requirement,
        input_schema=input_schema,
        handler=handler,
        data_schema=data_schema,
        bn_sources=tuple(bn_sources),
        timeout_s=timeout_s,
    )
    holder["spec"] = spec
    return spec
