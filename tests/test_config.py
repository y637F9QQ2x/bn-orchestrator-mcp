"""Configuration: safe defaults, strict parsing of the environment, validated ranges."""

from __future__ import annotations

import math
import os

import pytest

from bn_orchestrator import config as config_module
from bn_orchestrator import plugins
from bn_orchestrator.config import Config
from bn_orchestrator.errors import ConfigError
from bn_orchestrator.loader import FILE_ACCESS_DISABLED, FILE_ACCESS_RESTRICTED, FILE_ACCESS_UNRESTRICTED


@pytest.fixture(autouse=True)
def _no_source_checkout(monkeypatch):
    monkeypatch.setattr(plugins, "source_checkout_suite_dir", lambda: None)


def test_defaults_are_safe():
    cfg = Config()
    assert cfg.file_access == FILE_ACCESS_DISABLED
    assert cfg.max_file_bytes == 256 * 1024 * 1024
    assert cfg.tool_timeout_s == 120.0 and isinstance(cfg.tool_timeout_s, float)
    assert cfg.max_concurrency == 4
    assert cfg.include_timing is True and cfg.tool_name_style == "dotted"
    limits = cfg.limits()
    assert (limits.max_list_items, limits.max_string_chars, limits.max_response_bytes) == (10_000, 262_144, 2 * 1024 * 1024)
    policy = cfg.load_policy()
    assert policy.max_bytes == cfg.max_file_bytes and policy.mode == FILE_ACCESS_DISABLED


def test_file_access_modes(tmp_path):
    assert Config(allow_any_path=True).file_access == FILE_ACCESS_UNRESTRICTED
    restricted = Config(allowed_roots=(str(tmp_path), str(tmp_path)))
    assert restricted.file_access == FILE_ACCESS_RESTRICTED
    assert restricted.allowed_roots == (os.path.realpath(str(tmp_path)),)  # resolved and de-duplicated
    with pytest.raises(ConfigError, match="cannot both be set"):
        Config(allowed_roots=(str(tmp_path),), allow_any_path=True)
    with pytest.raises(ConfigError, match="not an existing directory"):
        Config(allowed_roots=(str(tmp_path / "missing"),))


def test_summary(tmp_path):
    summary = Config(allowed_roots=(str(tmp_path),), extension_paths=(str(tmp_path),)).summary()
    assert summary["file_access"] == "restricted"
    assert summary["allowed_roots"] == [os.path.realpath(str(tmp_path))]
    assert summary["extension_paths"] == [str(tmp_path)]
    assert summary["missing_extension_paths"] == []
    assert set(summary) == {
        "file_access", "allowed_roots", "refuse_hard_links", "max_file_bytes", "max_document_bytes", "tool_timeout_s",
        "max_concurrency",
        "max_response_bytes", "max_message_bytes", "max_list_items", "max_string_chars", "include_timing",
        "tool_name_style", "extension_paths", "missing_extension_paths",
    }


def test_a_missing_plugin_root_is_reported_not_fatal(tmp_path):
    suite = tmp_path / "suite"
    suite.mkdir()
    missing = tmp_path / "not-mounted"
    cfg = Config.from_env({"BN_EXTENSIONS_PATH": os.pathsep.join([str(missing), str(suite)])})
    assert cfg.extension_paths == (str(suite),)
    assert cfg.missing_extension_paths == (str(missing),)
    assert cfg.summary()["missing_extension_paths"] == [str(missing)]


@pytest.mark.parametrize(
    "kwargs, fragment",
    [
        ({"max_file_bytes": 0}, "BN_ORCH_MAX_FILE_BYTES"),
        ({"max_file_bytes": True}, "BN_ORCH_MAX_FILE_BYTES"),
        ({"max_concurrency": 65}, "BN_ORCH_MAX_CONCURRENCY"),
        ({"max_response_bytes": 1024}, "BN_ORCH_MAX_RESPONSE_BYTES"),
        ({"max_message_bytes": 10}, "BN_ORCH_MAX_MESSAGE_BYTES"),
        ({"max_list_items": 0}, "BN_ORCH_MAX_LIST_ITEMS"),
        ({"max_string_chars": 255}, "BN_ORCH_MAX_STRING_CHARS"),
        ({"tool_timeout_s": 0.5}, "between 1 and 3600"),
        ({"tool_timeout_s": 3601}, "between 1 and 3600"),
        ({"tool_timeout_s": True}, "must be a number"),
        ({"tool_timeout_s": math.inf}, "must be a number"),
        ({"tool_timeout_s": "5"}, "must be a number"),
        ({"include_timing": 1}, "must be a boolean"),
        ({"allow_any_path": "yes"}, "must be a boolean"),
        ({"refuse_hard_links": 1}, "must be a boolean"),
        ({"tool_name_style": "camel"}, "BN_ORCH_TOOL_NAME_STYLE"),
        ({"extension_paths": ("",)}, "non-empty"),
        ({"missing_extension_paths": (None,)}, "non-empty"),
        ({"allowed_roots": ("relative",)}, "BN_ORCH_ALLOWED_ROOTS"),
    ],
)
def test_invalid_values(kwargs, fragment):
    with pytest.raises(ConfigError, match=fragment):
        Config(**kwargs)


def test_from_env_reads_every_variable(tmp_path):
    suite = tmp_path / "suite"
    suite.mkdir()
    env = {
        "BN_EXTENSIONS_PATH": str(suite),
        "BN_ORCH_ALLOWED_ROOTS": os.pathsep.join([str(tmp_path), ""]),
        "BN_ORCH_MAX_FILE_BYTES": "1_000_000",
        "BN_ORCH_MAX_DOCUMENT_BYTES": "100000",
        "BN_ORCH_TOOL_TIMEOUT_S": " 30.5 ",
        "BN_ORCH_MAX_CONCURRENCY": "2",
        "BN_ORCH_MAX_RESPONSE_BYTES": "100000",
        "BN_ORCH_MAX_MESSAGE_BYTES": "200000",
        "BN_ORCH_MAX_LIST_ITEMS": "50",
        "BN_ORCH_MAX_STRING_CHARS": "1000",
        "BN_ORCH_TIMING": "off",
        "BN_ORCH_TOOL_NAME_STYLE": "Underscore",
        "BN_ORCH_REFUSE_HARD_LINKS": "yes",
    }
    cfg = Config.from_env(env)
    assert cfg.extension_paths == (str(suite),)
    assert cfg.allowed_roots == (os.path.realpath(str(tmp_path)),)
    assert cfg.max_file_bytes == 1_000_000
    assert cfg.max_document_bytes == 100_000
    assert cfg.tool_timeout_s == 30.5
    assert cfg.max_concurrency == 2
    assert cfg.max_response_bytes == 100_000
    assert cfg.max_message_bytes == 200_000
    assert cfg.max_list_items == 50
    assert cfg.max_string_chars == 1000
    assert cfg.include_timing is False
    assert cfg.tool_name_style == "underscore"
    assert cfg.refuse_hard_links is True and cfg.load_policy().refuse_hard_links is True
    assert cfg.summary()["refuse_hard_links"] is True


def test_from_env_with_nothing_set_is_the_default():
    assert Config.from_env({}) == Config()
    assert Config.from_env({"BN_ORCH_ALLOWED_ROOTS": "  ", "BN_ORCH_TIMING": ""}) == Config()


def test_from_env_uses_os_environ(monkeypatch):
    monkeypatch.setenv("BN_ORCH_ALLOW_ANY_PATH", "yes")
    assert Config.from_env().file_access == FILE_ACCESS_UNRESTRICTED


@pytest.mark.parametrize(
    "env, fragment",
    [
        ({"BN_ORCH_MAX_FILE_BYTES": "12MB"}, "non-negative decimal integer"),
        ({"BN_ORCH_MAX_FILE_BYTES": "-5"}, "non-negative decimal integer"),
        ({"BN_ORCH_MAX_CONCURRENCY": "²"}, "non-negative decimal integer"),  # isdigit, but not for int()
        ({"BN_ORCH_MAX_CONCURRENCY": "9" * 5000}, "non-negative decimal integer"),  # beyond int()'s digit limit
        ({"BN_ORCH_MAX_FILE_BYTES": "0"}, "between 1 and"),
        ({"BN_ORCH_MAX_DOCUMENT_BYTES": "1000"}, "between 65536 and"),
        ({"BN_ORCH_TOOL_TIMEOUT_S": "soon"}, "must be a number"),
        ({"BN_ORCH_TOOL_TIMEOUT_S": "nan"}, "finite number"),
        ({"BN_ORCH_TIMING": "maybe"}, "1/0"),
        ({"BN_ORCH_ALLOW_ANY_PATH": "2"}, "1/0"),
        ({"BN_ORCH_REFUSE_HARD_LINKS": "sometimes"}, "1/0"),
        ({"BN_ORCH_ALLOWED_ROOTS": "relative/dir"}, "not an absolute path"),
        ({"BN_ORCH_TOOL_NAME_STYLE": "kebab"}, "must be one of"),
        ({"BN_EXTENSIONS_PATH": "relative"}, "not an absolute path"),
    ],
)
def test_from_env_rejects(env, fragment):
    with pytest.raises(ConfigError, match=fragment):
        Config.from_env(env)


def test_roots_and_any_path_conflict_from_env(tmp_path):
    with pytest.raises(ConfigError, match="cannot both be set"):
        Config.from_env({"BN_ORCH_ALLOWED_ROOTS": str(tmp_path), "BN_ORCH_ALLOW_ANY_PATH": "1"})


def test_every_documented_variable_is_handled():
    names = {value for key, value in vars(config_module).items() if key.startswith("ENV_")}
    assert names == {
        "BN_ORCH_ALLOWED_ROOTS", "BN_ORCH_ALLOW_ANY_PATH", "BN_ORCH_MAX_FILE_BYTES", "BN_ORCH_MAX_DOCUMENT_BYTES",
        "BN_ORCH_TOOL_TIMEOUT_S", "BN_ORCH_MAX_CONCURRENCY", "BN_ORCH_MAX_RESPONSE_BYTES", "BN_ORCH_MAX_MESSAGE_BYTES",
        "BN_ORCH_MAX_LIST_ITEMS", "BN_ORCH_MAX_STRING_CHARS", "BN_ORCH_TIMING", "BN_ORCH_TOOL_NAME_STYLE",
        "BN_ORCH_REFUSE_HARD_LINKS",
    }
    for name in names:
        assert name in config_module.__doc__


def test_fully_absolute_requires_a_drive_on_windows():
    import ntpath
    import posixpath

    check = config_module._is_fully_absolute
    # root-relative: ntpath.isabs accepts these before Python 3.13, but the drive would come from the cwd
    assert not check(r"\samples", ntpath)
    assert not check("/samples", ntpath)
    assert not check("C:samples", ntpath)
    assert not check("relative", ntpath)
    assert check(r"C:\samples", ntpath)
    assert check(r"\\server\share\samples", ntpath)
    assert check("/samples", posixpath)
    assert not check("samples", posixpath)


@pytest.mark.parametrize("variable", ["BN_ORCH_ALLOWED_ROOTS", "BN_EXTENSIONS_PATH"])
def test_from_env_rejects_a_root_relative_entry(variable):
    with pytest.raises(ConfigError, match="not an absolute path"):
        Config.from_env({variable: r"\samples"})

