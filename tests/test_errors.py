"""The error taxonomy."""

from __future__ import annotations

import pytest

from bn_orchestrator import errors
from bn_orchestrator.errors import (
    ENVELOPE_ERROR_CODES,
    OrchestratorError,
    PluginUnavailableError,
    clip_text,
)

ALL = [
    value
    for value in vars(errors).values()
    if isinstance(value, type) and issubclass(value, OrchestratorError) and value is not OrchestratorError
]


def test_every_error_derives_from_one_base_and_has_a_unique_code():
    codes = [cls.code for cls in ALL]
    assert len(codes) == len(set(codes)) == 14
    assert OrchestratorError.code == errors.InternalError.code  # an unspecific error is a defect
    assert all(issubclass(cls, Exception) for cls in ALL)


def test_envelope_codes():
    assert set(ENVELOPE_ERROR_CODES) == {cls.code for cls in ALL} - {"config_error", "registration_error"}
    assert len(ENVELOPE_ERROR_CODES) == len(set(ENVELOPE_ERROR_CODES)) == 12
    for code in ENVELOPE_ERROR_CODES:
        assert f"``{code}``" in errors.__doc__


def test_hierarchy():
    assert issubclass(errors.InvalidPathError, errors.InputError)
    assert issubclass(errors.MissingFileError, errors.InputError)
    assert not issubclass(errors.AccessDeniedError, errors.InputError)


def test_to_dict():
    plain = errors.AnalysisError("bad header")
    assert plain.to_dict() == {"code": "analysis_failed", "message": "bad header"}
    assert str(plain) == plain.message == "bad header"
    detailed = errors.LimitExceededError("too big", details={"size": 3})
    assert detailed.to_dict() == {"code": "limit_exceeded", "message": "too big", "details": {"size": 3}}
    long = errors.InputError("x" * 5000)
    assert len(long.to_dict()["message"]) == errors.MAX_MESSAGE_CHARS
    assert long.message == "x" * 5000  # the exception keeps the full text


def test_plugin_unavailable_error():
    exc = PluginUnavailableError("pe-triage", "not found")
    assert exc.plugin_id == "pe-triage" and exc.reason == "not found"
    assert exc.to_dict() == {
        "code": "plugin_unavailable",
        "message": "plugin 'pe-triage' is unavailable: not found",
        "details": {"plugin": "pe-triage"},
    }


def test_clip_text():
    assert clip_text("short", 10) == "short"
    assert clip_text("x" * 20, 10) == "xxxx [...]"
    assert len(clip_text("x" * 20, 10)) == 10
    with pytest.raises(ValueError):
        clip_text("abc", 3)
