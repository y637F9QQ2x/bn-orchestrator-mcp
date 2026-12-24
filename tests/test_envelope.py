"""The result envelope: construction, structural checks, normalization, bounds, paging, schema."""

from __future__ import annotations

import copy
import enum
import json
import math

import pytest
from jsonschema import Draft202012Validator

from bn_orchestrator import envelope as env
from bn_orchestrator.envelope import (
    BN_ANALYSIS,
    ENVELOPE_KEYS,
    MAX_SAFE_INTEGER,
    MAX_WARNINGS,
    NONE,
    RAW_BYTES,
    Limits,
    check_envelope,
    envelope_schema,
    failure,
    finalize,
    page,
    success,
    to_json,
)
from bn_orchestrator.errors import (
    ConfigError,
    InputError,
    InternalError,
    LimitExceededError,
    MissingFileError,
    RegistrationError,
)


def ok(data=None, **kwargs):
    return success("pe-triage.scan", RAW_BYTES, data, **kwargs)


# ---------------------------------------------------------------------------
# construction
# ---------------------------------------------------------------------------

def test_success_shape():
    value = ok({"a": 1}, warnings=["w"], meta={"bytes_read": 5})
    assert list(value) == list(ENVELOPE_KEYS)
    assert value == {
        "ok": True,
        "tool": "pe-triage.scan",
        "requirement": "raw_bytes",
        "data": {"a": 1},
        "warnings": ["w"],
        "error": None,
        "meta": {"bytes_read": 5, "truncated": False},
    }


def test_failure_shape():
    value = failure("x.y", NONE, MissingFileError("gone", details={"path": "/x"}))
    assert value["ok"] is False and value["data"] is None
    assert value["error"] == {"code": "file_not_found", "message": "gone", "details": {"path": "/x"}}
    assert value["meta"] == {"bytes_read": 0, "truncated": False}


def test_failure_maps_start_up_errors_to_internal_error():
    for error in (RegistrationError("bad adapter"), ConfigError("bad config")):
        value = failure("x.y", NONE, error)
        assert value["error"]["code"] == "internal_error"
        assert error.message in value["error"]["message"]


def test_failure_requires_an_orchestrator_error():
    with pytest.raises(TypeError):
        failure("x.y", NONE, ValueError("nope"))  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# structural check
# ---------------------------------------------------------------------------

def _mutated(change):
    value = ok({"a": 1})
    change(value)
    return value


@pytest.mark.parametrize(
    "value, fragment",
    [
        ([], "must be a dict"),
        (_mutated(lambda e: e.pop("meta")), "missing"),
        (_mutated(lambda e: e.__setitem__("extra", 1)), "unexpected"),
        (_mutated(lambda e: e.__setitem__("ok", 1)), "'ok'"),
        (_mutated(lambda e: e.__setitem__("tool", "")), "'tool'"),
        (_mutated(lambda e: e.__setitem__("tool", "x" * 300)), "'tool'"),
        (_mutated(lambda e: e.__setitem__("requirement", "bytes")), "'requirement'"),
        (_mutated(lambda e: e.__setitem__("warnings", "w")), "'warnings'"),
        (_mutated(lambda e: e.__setitem__("warnings", [1])), "'warnings'"),
        (_mutated(lambda e: e.__setitem__("error", "boom")), "'error'"),
        (_mutated(lambda e: e.__setitem__("error", {"code": "invalid_input"})), "'code' and 'message'"),
        (_mutated(lambda e: e.__setitem__("error", {"code": "nope", "message": "m"})), "unknown error code"),
        (_mutated(lambda e: e.__setitem__("error", {"code": "invalid_input", "message": 1})), "'message'"),
        (_mutated(lambda e: e.__setitem__("error", {"code": "invalid_input", "message": "m", "details": []})), "'details'"),
        (_mutated(lambda e: e.__setitem__("meta", [])), "'meta'"),
        (_mutated(lambda e: e["meta"].__setitem__("bytes_read", -1)), "bytes_read"),
        (_mutated(lambda e: e["meta"].__setitem__("bytes_read", True)), "bytes_read"),
        (_mutated(lambda e: e["meta"].pop("truncated")), "truncated"),
        (_mutated(lambda e: e["meta"].__setitem__("elapsed_ms", -1)), "elapsed_ms"),
        (_mutated(lambda e: e["meta"].__setitem__("elapsed_ms", True)), "elapsed_ms"),
        (_mutated(lambda e: e["meta"].__setitem__("elapsed_ms", math.nan)), "elapsed_ms"),
        (_mutated(lambda e: e.__setitem__("error", {"code": "invalid_input", "message": "m"})), "cannot carry an error"),
        (_mutated(lambda e: e.__setitem__("ok", False)), "must carry an error"),
        (
            _mutated(lambda e: e.update(ok=False, error={"code": "invalid_input", "message": "m"})),
            "null data",
        ),
    ],
)
def test_check_envelope_rejects(value, fragment):
    with pytest.raises(InternalError, match=fragment):
        check_envelope(value)


def test_check_envelope_accepts_valid_envelopes():
    check_envelope(ok())
    check_envelope(failure("a.b", BN_ANALYSIS, InputError("x")))
    value = ok()
    value["meta"]["elapsed_ms"] = 1.5
    check_envelope(value)


# ---------------------------------------------------------------------------
# normalization
# ---------------------------------------------------------------------------

class Color(enum.Enum):
    RED = "red"


class Level(enum.IntEnum):
    HIGH = 3


class Mode(str, enum.Enum):
    FAST = "fast"


class Text(str):
    pass


def test_values_become_plain_json():
    data = {
        "tuple": (1, 2),
        "nested": [(3,), {"k": (4,)}],
        1: "int key",
        Color.RED: Color.RED,
        "level": Level.HIGH,
        "mode": Mode.FAST,
        "text": Text("sub"),
        "float": 1.5,
        "none": None,
        "bool": True,
    }
    result = finalize(ok(data))
    assert result["data"] == {
        "tuple": [1, 2],
        "nested": [[3], {"k": [4]}],
        "1": "int key",
        "red": "red",
        "level": 3,
        "mode": "fast",
        "text": "sub",
        "float": 1.5,
        "none": None,
        "bool": True,
    }
    assert type(result["data"]["text"]) is str
    assert type(result["data"]["mode"]) is str
    assert type(result["data"]["level"]) is int
    json.dumps(result, allow_nan=False)


@pytest.mark.parametrize(
    "data, fragment",
    [
        ({"big": MAX_SAFE_INTEGER + 1}, "hex strings"),
        ({"small": -(MAX_SAFE_INTEGER + 1)}, "hex strings"),
        ({"nan": math.nan}, "non-finite"),
        ({"inf": math.inf}, "non-finite"),
        ({"raw": b"\x00"}, "bytes"),
        ({"set": {1, 2}}, "set"),
        ({(1, 2): "tuple key"}, "not a string"),
        ({1: "a", "1": "b"}, "duplicate object key"),
        (object(), "object"),
    ],
)
def test_unrepresentable_values_are_refused(data, fragment):
    with pytest.raises(InternalError, match=fragment):
        finalize(ok(data))


def test_boundary_integers_are_kept():
    result = finalize(ok([MAX_SAFE_INTEGER, -MAX_SAFE_INTEGER]))
    assert result["data"] == [MAX_SAFE_INTEGER, -MAX_SAFE_INTEGER]


def test_depth_limit():
    deep = []
    cursor = deep
    for _ in range(70):
        nested = []
        cursor.append(nested)
        cursor = nested
    with pytest.raises(InternalError, match="nested deeper"):
        finalize(ok(deep))
    finalize(ok(deep), Limits(max_depth=100))


def test_long_lists_and_strings_are_cut_and_recorded():
    limits = Limits(max_list_items=3, max_string_chars=300)
    data = {"items": list(range(10)), "text": "x" * 1000, "short": [1]}
    result = finalize(ok(data), limits)
    assert result["data"]["items"] == [0, 1, 2]
    assert result["data"]["text"] == "x" * 300
    assert result["meta"]["truncated"] is True
    assert result["meta"]["truncations"] == [
        {"path": "$.data.items", "kind": "list", "kept": 3, "total": 10},
        {"path": "$.data.text", "kind": "string", "kept": 300, "total": 1000},
    ]
    assert any("cut to the server limits in 2 place(s)" in item for item in result["warnings"])


def test_truncation_paths_quote_unusual_keys():
    result = finalize(ok({"a key": [1, 2, 3], "x": {"y": [[1, 2, 3], [4], [5]]}}), Limits(max_list_items=2))
    paths = [record["path"] for record in result["meta"]["truncations"]]
    assert paths == ['$.data["a key"]', "$.data.x.y[0]", "$.data.x.y"]


def test_truncation_records_are_capped():
    data = {f"k{index}": [1, 2] for index in range(80)}
    result = finalize(ok(data), Limits(max_list_items=100, max_string_chars=300))
    assert "truncations" not in result["meta"] and result["meta"]["truncated"] is False
    result = finalize(ok(data), Limits(max_list_items=1))
    assert len(result["meta"]["truncations"]) == env.MAX_TRUNCATION_RECORDS
    assert any("in 80 place(s)" in item for item in result["warnings"])


def test_lone_surrogates_are_replaced():
    result = finalize(ok({"s": "a\ud800b", "k\udc00": 1}))
    assert result["data"] == {"s": "a�b", "k�": 1}
    assert any("surrogate" in item for item in result["warnings"])
    to_json(result).encode("utf-8")


def test_lone_surrogates_in_the_tool_name_and_warnings_are_replaced():
    result = finalize(success("t\udc80", NONE, None, warnings=["bad \ud800"]))
    assert result["tool"] == "t�"
    assert result["warnings"][0] == "bad �"
    assert "2 unpaired surrogate code point(s) were replaced by U+FFFD" in result["warnings"]
    to_json(result).encode("utf-8")
    assert finalize(copy.deepcopy(result)) == result


def test_keys_that_meet_after_surrogate_replacement_are_kept_apart():
    result = finalize(ok({"a\ud800": 1, "a\udc00": 2, "b": {"�": 3, "\udc81": 4}}))
    assert result["data"] == {"a�": 1, "a� (2)": 2, "b": {"�": 3, "� (2)": 4}}
    assert any("numeric suffix" in item for item in result["warnings"])
    # A genuine key that meets a renamed one is kept apart as well.
    result = finalize(ok({"k\ud800": 1, "k\udc00": 2, "k� (2)": 3}))
    assert result["data"] == {"k�": 1, "k� (2)": 2, "k� (2) (2)": 3}
    to_json(result).encode("utf-8")
    assert finalize(copy.deepcopy(result)) == result
    # Keys that really are equal in the payload are still refused.
    with pytest.raises(InternalError, match="duplicate object key"):
        finalize(ok({1: "a", "1": "b"}))


def test_orchestrator_notices_survive_the_warning_cap():
    value = ok({"items": ["x"] * 20, "s": "a\ud800"}, warnings=[f"w{index}" for index in range(150)])
    result = finalize(value, Limits(max_list_items=10))
    warnings = result["warnings"]
    assert len(warnings) == MAX_WARNINGS
    assert warnings[-3:] == [
        "53 more warning(s) were omitted",
        "the output was cut to the server limits in 1 place(s); see meta.truncations",
        "1 unpaired surrogate code point(s) were replaced by U+FFFD",
    ]
    assert warnings[:97] == [f"w{index}" for index in range(97)]
    assert finalize(copy.deepcopy(result), Limits(max_list_items=10)) == result


def test_oversized_payload_is_refused_before_its_json_is_built(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the oversized payload was serialized")

    monkeypatch.setattr(env, "to_json", refuse)
    blob = "é" * 1000
    value = ok([blob] * 10_000, warnings=["w"], meta={"bytes_read": 3, "elapsed_ms": 1})
    result = finalize(value, Limits(max_response_bytes=4096))
    monkeypatch.undo()
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == "limit_exceeded"
    assert "at least" in result["error"]["message"]
    assert result["error"]["details"]["max_response_bytes"] == 4096
    assert result["error"]["details"]["response_bytes"] > 4096
    assert result["meta"] == {"bytes_read": 3, "truncated": False, "elapsed_ms": 1}
    assert result["warnings"] == ["w"]
    assert len(to_json(result).encode("utf-8")) <= 4096


def test_early_size_refusal_never_rejects_a_result_that_fits():
    # The error message is clipped to 2000 characters after normalization; only the clipped text counts.
    result = finalize(failure("a.b", NONE, InputError("m" * 5000)), Limits(max_response_bytes=4096))
    assert result["error"]["code"] == "invalid_input" and len(result["error"]["message"]) == 2000
    # Strings cut to max_string_chars count with their kept length.
    result = finalize(ok(["x" * 5000]), Limits(max_string_chars=300, max_response_bytes=4096))
    assert result["ok"] is True and result["data"] == ["x" * 300]


def test_finalize_is_idempotent():
    limits = Limits(max_list_items=2, max_string_chars=300)
    once = finalize(ok({"items": [1, 2, 3], "s": "a\ud800"}, warnings=["w"] * 3), limits)
    twice = finalize(copy.deepcopy(once), limits)
    assert twice == once


def test_error_payload_is_normalized_and_clipped():
    value = failure("a.b", NONE, InputError("m" * 5000, details={"items": (1, 2)}))
    result = finalize(value)
    assert len(result["error"]["message"]) == 2000
    assert result["error"]["details"] == {"items": [1, 2]}


def test_warnings_are_deduplicated_clipped_and_capped():
    result = finalize(ok(None, warnings=["a", "a", "b" * 3000]))
    assert result["warnings"][0] == "a"
    assert len(result["warnings"]) == 2 and len(result["warnings"][1]) == 2000
    many = finalize(ok(None, warnings=[f"w{i}" for i in range(250)]))
    assert len(many["warnings"]) == MAX_WARNINGS
    assert many["warnings"][-1] == "151 more warning(s) were omitted"


def test_oversized_response_becomes_a_limit_failure():
    value = ok({"blob": "x" * 5000}, warnings=["w" * 1000] * 3 + ["v"] * 10, meta={"bytes_read": 7, "elapsed_ms": 2})
    result = finalize(value, Limits(max_response_bytes=4096))
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == "limit_exceeded"
    assert result["error"]["details"]["max_response_bytes"] == 4096
    assert result["error"]["details"]["response_bytes"] > 4096
    assert result["meta"] == {"bytes_read": 7, "truncated": False, "elapsed_ms": 2}
    assert len(result["warnings"]) == 2  # deduplicated before the cut
    assert all(len(item) <= 500 for item in result["warnings"])
    assert len(to_json(result).encode("utf-8")) <= 4096


def test_limits_validation():
    for field in ("max_list_items", "max_string_chars", "max_depth", "max_response_bytes"):
        for bad in (0, -1, True, 1.5):
            with pytest.raises(ValueError, match=field):
                Limits(**{field: bad})


# ---------------------------------------------------------------------------
# JSON text
# ---------------------------------------------------------------------------

def test_to_json_is_deterministic():
    first = finalize(ok({"b": 1, "a": [2, {"d": 3, "c": 4}]}))
    second = finalize(ok({"a": [2, {"c": 4, "d": 3}], "b": 1}))
    assert to_json(first) == to_json(second)
    assert " " not in to_json(first).replace("pe-triage.scan", "")
    assert to_json(first, indent=2).startswith("{\n")
    assert json.loads(to_json(first)) == first


def test_to_json_keeps_non_ascii_text():
    result = finalize(ok({"name": "\u95a2\u6570"}))
    assert "\u95a2\u6570" in to_json(result)


# ---------------------------------------------------------------------------
# paging
# ---------------------------------------------------------------------------

def test_page_first_middle_last_and_beyond():
    items = list(range(10))
    assert page(items, 0, 4) == {
        "items": [0, 1, 2, 3], "total": 10, "offset": 0, "limit": 4, "returned": 4, "truncated": True, "next_offset": 4,
    }
    assert page(items, 4, 4)["items"] == [4, 5, 6, 7]
    last = page(items, 8, 4)
    assert last["items"] == [8, 9] and last["next_offset"] is None and last["truncated"] is True
    whole = page(items, 0, 100)
    assert whole["truncated"] is False and whole["next_offset"] is None and whole["returned"] == 10
    beyond = page(items, 50, 5)
    assert beyond["items"] == [] and beyond["truncated"] is True and beyond["next_offset"] is None
    assert page((), 0, 1) == {
        "items": [], "total": 0, "offset": 0, "limit": 1, "returned": 0, "truncated": False, "next_offset": None,
    }


@pytest.mark.parametrize("offset, limit", [(-1, 5), (True, 5), (0, 0), (0, env.MAX_PAGE_LIMIT + 1), (0, 1.5), ("0", 5)])
def test_page_rejects_bad_arguments(offset, limit):
    with pytest.raises(InputError):
        page([1], offset, limit)


def test_page_needs_a_sequence():
    with pytest.raises(InternalError):
        page(iter([1, 2]), 0, 1)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# JSON Schema
# ---------------------------------------------------------------------------

def test_envelope_schema_is_valid_and_matches_envelopes():
    schema = envelope_schema()
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    samples = [
        finalize(ok({"x": [1, 2, 3]})),
        finalize(ok([1, 2, 3], meta={"elapsed_ms": 1.25}), Limits(max_list_items=1)),
        finalize(failure("a.b", BN_ANALYSIS, LimitExceededError("big", details={"n": 1}))),
    ]
    for sample in samples:
        validator.validate(sample)
    broken = copy.deepcopy(samples[0])
    broken["ok"] = False
    assert list(validator.iter_errors(broken))


def test_envelope_schema_with_a_data_schema():
    schema = envelope_schema({"type": "object", "required": ["n"], "properties": {"n": {"type": "integer"}}})
    validator = Draft202012Validator(schema)
    validator.validate(finalize(ok({"n": 1})))
    validator.validate(finalize(failure("a.b", NONE, InputError("x"))))
    assert list(validator.iter_errors(finalize(ok({"m": 1}))))
    assert "$schema" not in schema
