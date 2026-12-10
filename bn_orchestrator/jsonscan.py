"""Counting the structure of JSON text before it is parsed.

A parsed empty object or array costs about 50 times its two characters of
JSON, so text from a client or a file is measured before it reaches a parser:
its ``{``/``[`` characters bound the objects and arrays parsing would build,
its ``,`` characters the values.  :func:`bounded_counts` counts every such
character first (a fast scan) and, only when that exceeds a limit, counts
again leaving out the characters inside strings, so that text that merely
quotes many brackets (pseudo-C, disassembly, an embedded document) is not
refused.

The second count is linear and never one long C-level call: the text is
scanned in pieces of :data:`CHUNK_BYTES`, each with a few bytes operations
(no regular expression, which would backtrack over escape sequences), so the
GIL is released between pieces.  It follows JSON's string syntax exactly --
a string starts and ends at an unescaped ``"``, and a backslash escapes the
next character -- so for valid JSON it is exact; for invalid JSON it is
exact up to the first error, where every parser stops, and therefore never
below what a parser builds.
"""

from __future__ import annotations

from typing import Tuple

__all__ = ["CHUNK_BYTES", "bounded_counts", "outside_strings"]

#: Bytes examined per step of :func:`outside_strings` (a step takes a few milliseconds at most).
CHUNK_BYTES = 256 * 1024
_BACKSLASH = b"\\"
_QUOTE = b'"'
_ESCAPED_BACKSLASH = b"\\\\"
_ESCAPED_QUOTE = b'\\"'
_NEUTRAL_PAIR = b"__"


def _raw(data: bytes) -> Tuple[int, int]:
    return data.count(b"{") + data.count(b"["), data.count(b",")


def outside_strings(data: bytes, chunk_bytes: int = CHUNK_BYTES) -> Tuple[int, int]:
    """``(containers, separators)``: the ``{`` plus ``[`` and the ``,`` characters of ``data`` outside strings.

    Escape sequences are neutralised first (an escaped backslash or quote can neither start nor end a string),
    then every unescaped quote toggles between inside and outside a string.  A backslash outside a string --
    invalid JSON, where a parser stops -- is treated as an escape like any other.
    """
    if isinstance(chunk_bytes, bool) or not isinstance(chunk_bytes, int) or chunk_bytes < 1:
        raise ValueError("chunk_bytes must be a positive integer")
    containers = separators = 0
    inside = False
    escaped = False  # the first byte of the next piece is escaped by a backslash that ended this one
    for start in range(0, len(data), chunk_bytes):
        piece = data[start : start + chunk_bytes]
        if escaped:
            piece = b"_" + piece[1:]
        # pairs first, from the left: in \\\" the first two backslashes are one escape and the quote another
        piece = piece.replace(_ESCAPED_BACKSLASH, _NEUTRAL_PAIR)
        escaped = piece.endswith(_BACKSLASH)
        if escaped:
            piece = piece[:-1]
        piece = piece.replace(_ESCAPED_QUOTE, _NEUTRAL_PAIR)
        found = _raw(piece)
        if found == (0, 0):  # nothing to count here: only whether the piece ends inside a string matters
            if piece.count(_QUOTE) % 2:
                inside = not inside
            continue
        parts = piece.split(_QUOTE)
        outside = b"".join(parts[1::2] if inside else parts[0::2])
        found = _raw(outside)
        containers += found[0]
        separators += found[1]
        if len(parts) % 2 == 0:  # an odd number of quotes
            inside = not inside
    return containers, separators


def bounded_counts(data: bytes, max_containers: int, max_separators: int) -> Tuple[int, int]:
    """``(containers, separators)`` of JSON text: every ``{``/``[`` and ``,`` character while both counts stay
    within the limits (a fast upper bound), else only those outside strings (:func:`outside_strings`)."""
    found = _raw(data)
    if found[0] <= max_containers and found[1] <= max_separators:
        return found
    return outside_strings(data)
