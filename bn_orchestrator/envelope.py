"""The uniform result envelope every tool returns.

::

    {
      "ok":          true | false,
      "tool":        "<canonical tool name>",
      "requirement": "raw_bytes" | "bn_analysis" | "none",
      "data":        <any JSON value; null when ok is false>,
      "warnings":    ["<sentence>", ...],
      "error":       null | {"code": "<code>", "message": "<sentence>", "details": {...}},
      "meta":        {"bytes_read": <int>, "truncated": <bool>, "elapsed_ms": <number>, ...}
    }

Envelopes are built with :func:`success` and :func:`failure`, then made safe
with :func:`finalize`, which

* converts the payload to plain JSON values (tuples become lists, enums their
  values, integer keys strings) and refuses anything else -- bytes, sets,
  dataclasses and other objects must be converted by the adapter on purpose;
* refuses integers outside +-(2**53-1) (JSON clients that use IEEE doubles
  would silently corrupt them; emit addresses and 64-bit values as hex
  strings) and non-finite floats;
* bounds the payload: lists longer than ``Limits.max_list_items`` and strings
  longer than ``Limits.max_string_chars`` are cut, every cut is recorded in
  ``meta.truncations`` and ``meta.truncated`` becomes true -- nothing is ever
  dropped silently;
* replaces an envelope whose JSON text exceeds ``Limits.max_response_bytes``
  by a ``limit_exceeded`` failure instead of returning a corrupt half (a
  payload whose strings alone are already larger is refused while it is
  being normalized, before its JSON text is built).

:func:`to_json` renders an envelope deterministically (sorted keys, compact
separators); ``meta.elapsed_ms`` is the only field whose value depends on the
run, and the server can omit it.
"""

from __future__ import annotations

import copy
import enum
import json
import math
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from .errors import (
    ENVELOPE_ERROR_CODES,
    InputError,
    InternalError,
    LimitExceededError,
    OrchestratorError,
    clip_text,
)

__all__ = [
    "BN_ANALYSIS",
    "DEFAULT_LIMITS",
    "DEFAULT_PAGE_LIMIT",
    "ENVELOPE_KEYS",
    "MAX_PAGE_LIMIT",
    "MAX_SAFE_INTEGER",
    "MAX_TRUNCATION_RECORDS",
    "MAX_WARNINGS",
    "MAX_WARNING_CHARS",
    "NONE",
    "RAW_BYTES",
    "RESERVED_META_KEYS",
    "REQUIREMENTS",
    "Limits",
    "check_envelope",
    "envelope_schema",
    "failure",
    "finalize",
    "page",
    "success",
    "to_json",
]

#: The tool reads a file itself (through the secure loader) from a ``path`` argument.
RAW_BYTES = "raw_bytes"
#: The caller supplies Binary Ninja analysis data in an ``analysis`` argument.
BN_ANALYSIS = "bn_analysis"
#: The tool needs neither a file nor analysis data: everything is in its arguments.
NONE = "none"
REQUIREMENTS = (RAW_BYTES, BN_ANALYSIS, NONE)

ENVELOPE_KEYS = ("ok", "tool", "requirement", "data", "warnings", "error", "meta")
#: ``meta`` keys owned by the orchestrator; adapters cannot set them.
RESERVED_META_KEYS = frozenset({"bytes_read", "truncated", "truncations", "elapsed_ms", "inputs", "analysis_source"})

MAX_SAFE_INTEGER = (1 << 53) - 1
MAX_WARNINGS = 100
MAX_WARNING_CHARS = 2000
MAX_TRUNCATION_RECORDS = 50
MAX_TOOL_NAME_CHARS = 256
DEFAULT_PAGE_LIMIT = 100
MAX_PAGE_LIMIT = 10_000
# Warnings kept in the replacement envelope of an oversized response (each clipped further).
_OVERSIZE_WARNINGS = 5
_OVERSIZE_WARNING_CHARS = 500
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# finalize() clips the error message further after normalizing it, so its size is counted once clipped.
_ERROR_MESSAGE_PATH = "$.error.message"
_SURROGATE = re.compile("[\ud800-\udfff]")


@dataclass(frozen=True)
class Limits:
    """Output bounds applied by :func:`finalize`."""

    max_list_items: int = 10_000
    max_string_chars: int = 262_144
    max_depth: int = 64
    max_response_bytes: int = 2 * 1024 * 1024

    def __post_init__(self) -> None:
        for name in ("max_list_items", "max_string_chars", "max_depth", "max_response_bytes"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")


DEFAULT_LIMITS = Limits()


# ---------------------------------------------------------------------------
# construction
# ---------------------------------------------------------------------------

def _base_meta(meta: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = dict(meta) if meta else {}
    out.setdefault("bytes_read", 0)
    out.setdefault("truncated", False)
    return out


def success(
    tool: str,
    requirement: str,
    data: Any,
    *,
    warnings: Iterable[str] = (),
    meta: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """A successful envelope (not yet finalized)."""
    return {
        "ok": True,
        "tool": tool,
        "requirement": requirement,
        "data": data,
        "warnings": list(warnings),
        "error": None,
        "meta": _base_meta(meta),
    }


def failure(
    tool: str,
    requirement: str,
    error: OrchestratorError,
    *,
    warnings: Iterable[str] = (),
    meta: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """A failed envelope for ``error`` (``data`` is null).

    Errors whose code may not appear in an envelope (start-up errors such as a
    :class:`~bn_orchestrator.errors.RegistrationError` raised from inside a
    handler) are reported as ``internal_error``: they are defects, not
    problems with the caller's input.
    """
    if not isinstance(error, OrchestratorError):
        raise TypeError("error must be an OrchestratorError")
    payload = error.to_dict()
    if payload["code"] not in ENVELOPE_ERROR_CODES:
        payload = InternalError(f"{error.code}: {error.message}").to_dict()
    return {
        "ok": False,
        "tool": tool,
        "requirement": requirement,
        "data": None,
        "warnings": list(warnings),
        "error": payload,
        "meta": _base_meta(meta),
    }


# ---------------------------------------------------------------------------
# structural check
# ---------------------------------------------------------------------------

def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def check_envelope(envelope: Any) -> None:
    """Raise :class:`InternalError` unless ``envelope`` has the envelope shape.

    This checks the structure only (keys, types, the ok/error/data
    relationship); :func:`finalize` makes the content JSON-safe and bounded.
    """
    if not isinstance(envelope, dict):
        raise InternalError(f"an envelope must be a dict, not {type(envelope).__name__}")
    keys = set(envelope)
    if keys != set(ENVELOPE_KEYS):
        missing = sorted(set(ENVELOPE_KEYS) - keys)
        extra = sorted(str(key) for key in keys - set(ENVELOPE_KEYS))
        raise InternalError(f"malformed envelope keys (missing: {missing}, unexpected: {extra})")
    if not isinstance(envelope["ok"], bool):
        raise InternalError("envelope 'ok' must be a boolean")
    tool = envelope["tool"]
    if not isinstance(tool, str) or not tool or len(tool) > MAX_TOOL_NAME_CHARS:
        raise InternalError("envelope 'tool' must be a non-empty string")
    if envelope["requirement"] not in REQUIREMENTS:
        raise InternalError(f"envelope 'requirement' must be one of {', '.join(REQUIREMENTS)}")
    warnings = envelope["warnings"]
    if not isinstance(warnings, list) or not all(isinstance(item, str) for item in warnings):
        raise InternalError("envelope 'warnings' must be a list of strings")
    error = envelope["error"]
    if error is not None:
        if not isinstance(error, dict):
            raise InternalError("envelope 'error' must be null or an object")
        if not {"code", "message"} <= set(error) <= {"code", "message", "details"}:
            raise InternalError("envelope 'error' must have 'code' and 'message' (and optionally 'details')")
        if error["code"] not in ENVELOPE_ERROR_CODES:
            raise InternalError(f"unknown error code {error['code']!r}")
        if not isinstance(error["message"], str):
            raise InternalError("error 'message' must be a string")
        if "details" in error and not isinstance(error["details"], dict):
            raise InternalError("error 'details' must be an object")
    meta = envelope["meta"]
    if not isinstance(meta, dict):
        raise InternalError("envelope 'meta' must be an object")
    if not _is_int(meta.get("bytes_read")) or meta["bytes_read"] < 0:
        raise InternalError("meta 'bytes_read' must be a non-negative integer")
    if not isinstance(meta.get("truncated"), bool):
        raise InternalError("meta 'truncated' must be a boolean")
    if "elapsed_ms" in meta:
        elapsed = meta["elapsed_ms"]
        if isinstance(elapsed, bool) or not isinstance(elapsed, (int, float)) or not elapsed >= 0:
            raise InternalError("meta 'elapsed_ms' must be a non-negative number")
    if envelope["ok"] and error is not None:
        raise InternalError("a successful envelope cannot carry an error")
    if not envelope["ok"]:
        if error is None:
            raise InternalError("a failed envelope must carry an error")
        if envelope["data"] is not None:
            raise InternalError("a failed envelope must have null data")


# ---------------------------------------------------------------------------
# normalization and bounding
# ---------------------------------------------------------------------------

def _child_path(path: str, key: str) -> str:
    if _IDENTIFIER.match(key):
        return f"{path}.{key}"
    return f"{path}[{json.dumps(clip_text(key, 64))}]"


class _Oversize(Exception):
    """Raised by :class:`_Normalizer` once the payload's JSON text is certain to exceed the response limit."""

    def __init__(self, at_least: int) -> None:
        super().__init__(at_least)
        self.at_least = at_least


class _Normalizer:
    """Converts a payload to plain JSON values and applies :class:`Limits`."""

    def __init__(self, limits: Limits) -> None:
        self.limits = limits
        self.records: List[Dict[str, Any]] = []
        self.cuts = 0
        self.surrogates = 0
        self.renamed_keys = 0
        # A lower bound of the UTF-8 JSON size of everything normalized so far: every string and object
        # key costs at least its length plus two quotes.  Once it passes the response limit the result
        # can only be refused, so normalization stops before the JSON text is built (and copied).
        self.min_bytes = 0

    def _count(self, chars: int) -> None:
        self.min_bytes += chars + 2
        if self.min_bytes > self.limits.max_response_bytes:
            raise _Oversize(self.min_bytes)

    def _record(self, path: str, kind: str, kept: int, total: int) -> None:
        self.cuts += 1
        if len(self.records) < MAX_TRUNCATION_RECORDS:
            self.records.append({"path": path, "kind": kind, "kept": kept, "total": total})

    def _text(self, value: str) -> str:
        text = value if type(value) is str else str.__str__(value)
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:
            # Lone surrogates cannot be encoded as UTF-8; JSON text written to the client must be.
            text, count = _SURROGATE.subn("�", text)
            self.surrogates += count
        return text

    def _string(self, value: str, path: str) -> str:
        text = self._text(value)
        limit = self.limits.max_string_chars
        if len(text) > limit:
            self._record(path, "string", limit, len(text))
            text = text[:limit]
        if path != _ERROR_MESSAGE_PATH:
            self._count(len(text))
        return text

    def _key(self, key: Any, path: str) -> str:
        if isinstance(key, enum.Enum):
            key = key.value
        if isinstance(key, str):
            return self._text(key)
        if _is_int(key):
            return str(int(key))
        raise InternalError(f"object key {key!r} at {path} is not a string")

    def _mapping(self, value: Mapping[Any, Any], path: str, depth: int) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        # Keys whose text the orchestrator changed (lone surrogates replaced, or renamed below): two keys
        # that were distinct in the payload may meet there, which is not a duplicate in the payload.
        changed = set()
        for key, item in value.items():
            before = self.surrogates
            text = self._key(key, path)
            altered = self.surrogates != before
            if text in out:
                if not (altered or text in changed):
                    raise InternalError(f"duplicate object key {text!r} at {path}")
                number = 2
                while f"{text} ({number})" in out:
                    number += 1
                text = f"{text} ({number})"
                self.renamed_keys += 1
                altered = True
            if altered:
                changed.add(text)
            self._count(len(text))
            out[text] = self.value(item, _child_path(path, text), depth + 1)
        return out

    def value(self, value: Any, path: str, depth: int) -> Any:
        if depth > self.limits.max_depth:
            raise InternalError(f"result data is nested deeper than {self.limits.max_depth} levels at {path}")
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, enum.Enum):
            return self.value(value.value, path, depth)
        if isinstance(value, str):
            return self._string(value, path)
        if isinstance(value, int):
            if -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
                return int(value)
            raise InternalError(
                f"integer at {path} is outside +-(2**53-1); emit addresses and other 64-bit values as hex strings"
            )
        if isinstance(value, float):
            if math.isfinite(value):
                return float(value)
            raise InternalError(f"non-finite number at {path}")
        if isinstance(value, Mapping):
            return self._mapping(value, path, depth)
        if isinstance(value, (list, tuple)):
            total = len(value)
            limit = self.limits.max_list_items
            items = value[:limit] if total > limit else value
            out_list = [self.value(item, f"{path}[{index}]", depth + 1) for index, item in enumerate(items)]
            if total > limit:
                self._record(path, "list", limit, total)
            return out_list
        raise InternalError(
            f"value of type {type(value).__name__} at {path} is not JSON-serializable; "
            "convert it explicitly (see the adapter contract)"
        )


def _bounded_warnings(warnings: Iterable[str], notices: Iterable[str] = ()) -> List[str]:
    """``warnings`` deduplicated, clipped and capped, followed by the orchestrator's own ``notices``.

    The notices always survive the cap: the omission line makes room for them.
    """
    seen = set()
    tail: List[str] = []
    for item in notices:
        text = clip_text(str(item), MAX_WARNING_CHARS)
        if text not in seen:
            seen.add(text)
            tail.append(text)
    out: List[str] = []
    for item in warnings:
        text = clip_text(str(item), MAX_WARNING_CHARS)
        if text in seen:
            continue
        seen.add(text)
        out.append(text)
    if len(out) + len(tail) > MAX_WARNINGS:
        room = MAX_WARNINGS - 1 - len(tail)
        dropped = len(out) - room
        out = out[:room] + [f"{dropped} more warning(s) were omitted"]
    return out + tail


def to_json(envelope: Mapping[str, Any], *, indent: Optional[int] = None) -> str:
    """Deterministic JSON text of an envelope (sorted keys; no NaN or Infinity)."""
    separators = (",", ": ") if indent is not None else (",", ":")
    return json.dumps(envelope, sort_keys=True, ensure_ascii=False, separators=separators, indent=indent, allow_nan=False)


def _oversize_failure(result: Mapping[str, Any], size: int, limits: Limits, *, exact: bool = True) -> Dict[str, Any]:
    amount = f"{size}" if exact else f"at least {size}"
    error = LimitExceededError(
        f"the result is {amount} bytes of JSON, above the response limit of {limits.max_response_bytes} bytes; "
        "request less data (use offset/limit paging or narrower filters)",
        details={"response_bytes": size, "max_response_bytes": limits.max_response_bytes},
    )
    meta: Dict[str, Any] = {"bytes_read": result["meta"]["bytes_read"], "truncated": False}
    if "elapsed_ms" in result["meta"]:
        meta["elapsed_ms"] = result["meta"]["elapsed_ms"]
    warnings = [clip_text(item, _OVERSIZE_WARNING_CHARS) for item in result["warnings"][:_OVERSIZE_WARNINGS]]
    return failure(result["tool"], result["requirement"], error, warnings=warnings, meta=meta)


def _surrogate_notice(normalizer: _Normalizer) -> List[str]:
    if not normalizer.surrogates:
        return []
    return [f"{normalizer.surrogates} unpaired surrogate code point(s) were replaced by U+FFFD"]


def finalize(envelope: Mapping[str, Any], limits: Limits = DEFAULT_LIMITS) -> Dict[str, Any]:
    """Return ``envelope`` checked, normalized to plain JSON values and bounded by ``limits``.

    Raises :class:`InternalError` when the envelope or its payload cannot be
    represented faithfully (wrong structure, unsafe integers, unsupported
    types, excessive nesting).  Finalizing a finalized envelope returns an
    equal envelope.
    """
    check_envelope(envelope)
    normalizer = _Normalizer(limits)
    # The tool name and the warnings are JSON text for the client as well: lone surrogates in them would
    # make the UTF-8 encoding below fail, so they are replaced (and counted) like those in the payload.
    tool = normalizer._text(envelope["tool"])
    warnings = [normalizer._text(item) for item in envelope["warnings"]]
    try:
        data = normalizer.value(envelope["data"], "$.data", 0)
        meta = normalizer.value(envelope["meta"], "$.meta", 0)
        error = envelope["error"]
        if error is not None:
            error = normalizer.value(error, "$.error", 0)
            error["message"] = clip_text(error["message"])
            normalizer._count(len(error["message"]))
    except _Oversize as exc:
        notices = _surrogate_notice(normalizer)
        partial = {
            "tool": tool,
            "requirement": envelope["requirement"],
            "warnings": _bounded_warnings(warnings, notices),
            "meta": envelope["meta"],
        }
        return _oversize_failure(partial, exc.at_least, limits, exact=False)
    records = meta.get("truncations")
    truncations = list(records) if isinstance(records, list) else []
    truncations.extend(normalizer.records)
    if truncations:
        meta["truncations"] = truncations[:MAX_TRUNCATION_RECORDS]
    notices: List[str] = []
    if normalizer.cuts:
        meta["truncated"] = True
        notices.append(
            f"the output was cut to the server limits in {normalizer.cuts} place(s); see meta.truncations"
        )
    notices.extend(_surrogate_notice(normalizer))
    if normalizer.renamed_keys:
        notices.append(
            f"{normalizer.renamed_keys} object key(s) that became equal after the replacement were given "
            "a numeric suffix"
        )
    result = {
        "ok": envelope["ok"],
        "tool": tool,
        "requirement": envelope["requirement"],
        "data": data,
        "warnings": _bounded_warnings(warnings, notices),
        "error": error,
        "meta": meta,
    }
    try:
        size = len(to_json(result).encode("utf-8"))
    except UnicodeEncodeError as exc:  # pragma: no cover - every text above was cleaned
        raise InternalError(f"the result of {clip_text(tool, 128)} could not be encoded as UTF-8") from exc
    if size > limits.max_response_bytes:
        return _oversize_failure(result, size, limits)
    return result


# ---------------------------------------------------------------------------
# paging
# ---------------------------------------------------------------------------

def page(items: Sequence[Any], offset: int = 0, limit: int = DEFAULT_PAGE_LIMIT) -> Dict[str, Any]:
    """One page of ``items`` as a self-describing object.

    ``{"items": [...], "total": N, "offset": o, "limit": l, "returned": k,
    "truncated": bool, "next_offset": int | null}`` -- ``truncated`` is true
    whenever the page does not hold every item (items before ``offset`` or
    after the page exist); ``next_offset`` is the offset of the next page.
    """
    if not isinstance(items, (list, tuple)):
        raise InternalError("page() needs a list or tuple")
    if not _is_int(offset) or offset < 0:
        raise InputError("offset must be a non-negative integer")
    if not _is_int(limit) or not 1 <= limit <= MAX_PAGE_LIMIT:
        raise InputError(f"limit must be an integer between 1 and {MAX_PAGE_LIMIT}")
    total = len(items)
    chunk = list(items[offset : offset + limit])
    end = offset + len(chunk)
    return {
        "items": chunk,
        "total": total,
        "offset": offset,
        "limit": limit,
        "returned": len(chunk),
        "truncated": offset > 0 or end < total,
        "next_offset": end if end < total else None,
    }


# ---------------------------------------------------------------------------
# JSON Schema
# ---------------------------------------------------------------------------

_ERROR_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": ["code", "message"],
    "additionalProperties": False,
    "properties": {
        "code": {"enum": list(ENVELOPE_ERROR_CODES)},
        "message": {"type": "string"},
        "details": {"type": "object"},
    },
}

_META_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "required": ["bytes_read", "truncated"],
    "properties": {
        "bytes_read": {"type": "integer", "minimum": 0},
        "truncated": {"type": "boolean"},
        "elapsed_ms": {"type": "number", "minimum": 0},
        "truncations": {
            "type": "array",
            "maxItems": MAX_TRUNCATION_RECORDS,
            "items": {
                "type": "object",
                "required": ["path", "kind", "kept", "total"],
                "properties": {
                    "path": {"type": "string"},
                    "kind": {"enum": ["list", "string"]},
                    "kept": {"type": "integer", "minimum": 0},
                    "total": {"type": "integer", "minimum": 0},
                },
            },
        },
        "inputs": {"type": "array", "items": {"type": "object"}},
        "analysis_source": {"enum": ["caller_supplied"]},
    },
}


def envelope_schema(data_schema: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """JSON Schema (draft 2020-12 dialect, no ``$schema`` key) of an envelope.

    With ``data_schema`` the ``data`` member must match it or be null (a
    failed envelope always carries null data).
    """
    data: Dict[str, Any] = {} if data_schema is None else {"anyOf": [copy.deepcopy(dict(data_schema)), {"type": "null"}]}
    return {
        "type": "object",
        "required": list(ENVELOPE_KEYS),
        "additionalProperties": False,
        "properties": {
            "ok": {"type": "boolean"},
            "tool": {"type": "string", "minLength": 1},
            "requirement": {"enum": list(REQUIREMENTS)},
            "data": data,
            "warnings": {"type": "array", "maxItems": MAX_WARNINGS, "items": {"type": "string"}},
            "error": {"anyOf": [{"type": "null"}, copy.deepcopy(_ERROR_SCHEMA)]},
            "meta": copy.deepcopy(_META_SCHEMA),
        },
        "oneOf": [
            {"properties": {"ok": {"const": True}, "error": {"type": "null"}}},
            {"properties": {"ok": {"const": False}, "error": {"type": "object"}, "data": {"type": "null"}}},
        ],
    }
