"""Counting the structure of JSON text outside its strings (bn_orchestrator.jsonscan)."""

from __future__ import annotations

import json
import random

import pytest

from bn_orchestrator import jsonscan
from bn_orchestrator.adapters import base
from bn_orchestrator.errors import LimitExceededError

BACKSLASH = 0x5C
QUOTE = 0x22


def lexer_counts(data: bytes, stop_at_stray_backslash: bool = False):
    """A byte-by-byte JSON lexer: ``{``/``[`` and ``,`` outside strings (optionally up to a backslash outside a
    string, where every JSON parser stops)."""
    containers = separators = 0
    inside = escaped = False
    for byte in data:
        if inside:
            if escaped:
                escaped = False
            elif byte == BACKSLASH:
                escaped = True
            elif byte == QUOTE:
                inside = False
        elif byte == QUOTE:
            inside = True
        elif byte == BACKSLASH and stop_at_stray_backslash:
            break
        elif byte in b"{[":
            containers += 1
        elif byte == ord(","):
            separators += 1
    return containers, separators


@pytest.mark.parametrize("chunk", [1, 2, 3, 5, 8, 64, jsonscan.CHUNK_BYTES])
def test_valid_json_is_counted_exactly_whatever_the_pieces(chunk):
    rng = random.Random(chunk)
    fragments = ["{[,", "\\", '"', '\\"[', "a,b", "{}", "\\\\\\", "]", "é{"]
    for _ in range(300):
        items = ["".join(rng.choice(fragments) for _ in range(rng.randrange(0, 6))) for _ in range(rng.randrange(0, 12))]
        text = json.dumps({"a": items, "b": [[], {}, [1, {"c": "x,y"}]], "d": "[{"}).encode("utf-8")
        assert jsonscan.outside_strings(text, chunk) == lexer_counts(text)


@pytest.mark.parametrize("chunk", [1, 2, 3, 7, 64])
def test_any_text_is_counted_at_least_up_to_where_a_parser_stops(chunk):
    rng = random.Random(1000 + chunk)
    alphabet = b'{}[],:" \\ab'
    for _ in range(1500):
        data = bytes(rng.choice(alphabet) for _ in range(rng.randrange(0, 160)))
        got = jsonscan.outside_strings(data, chunk)
        bound = lexer_counts(data, stop_at_stray_backslash=True)
        assert got[0] >= bound[0] and got[1] >= bound[1], data
        if BACKSLASH not in data:  # without escapes there is nothing to interpret: exact
            assert got == lexer_counts(data), data


def test_escapes_across_piece_boundaries():
    # an escaped quote, an escaped backslash before a closing quote, and a run of backslashes split anywhere
    text = b'["a\\"[", "b\\\\", "\\\\\\"{", "c"], [' + b"\\" * 7 + b'"'
    for chunk in range(1, len(text) + 1):
        assert jsonscan.outside_strings(text, chunk) == lexer_counts(text, stop_at_stray_backslash=True)
    assert jsonscan.outside_strings(b'["x\\', 2) == (1, 0)  # a string left open by a final backslash


def test_outside_strings_validates_the_piece_size():
    for bad in (0, -1, True, 1.5):
        with pytest.raises(ValueError, match="chunk_bytes"):
            jsonscan.outside_strings(b"[]", bad)  # type: ignore[arg-type]


def test_bounded_counts_counts_strings_only_when_needed():
    text = json.dumps({"code": "a[i] = {b, c};" * 10, "list": [[1, 2], {}]}).encode("utf-8")
    raw = (text.count(b"{") + text.count(b"["), text.count(b","))
    assert raw == (24, 13)
    assert jsonscan.bounded_counts(text, raw[0], raw[1]) == raw  # within the limits: the fast count as it is
    assert jsonscan.bounded_counts(text, 3, raw[1]) == (4, 3)  # over a limit: only the structure outside strings
    assert jsonscan.bounded_counts(text, raw[0], 1) == (4, 3)


def test_check_json_density_ignores_brackets_inside_strings():
    document = json.dumps({"rules": ["{[" * 50, "]}" * 50]}).encode("utf-8")
    base.check_json_density(document, "doc.json", 2)  # 102 brackets, but only one object and one array
    with pytest.raises(LimitExceededError, match=r"holds 3 objects and arrays \('\{' and '\[' characters outside "
                                                 r"strings\), more than a valid document can \(2\)"):
        base.check_json_density(b'[{"a": "[[["}, []]', "doc.json", 2)
