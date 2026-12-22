"""constant-use adapter tests (need a constant-use checkout: see conftest.PLUGIN_ROOTS).

Both tools are pure ``none`` tools: decode_string decodes a short string from the bytes at a pointer, and
render_enum names an integer as enumeration members.  The fixtures are tiny synthetic byte strings and
member lists built in the tests, so no binary is needed.
"""

from __future__ import annotations

import json
import os

from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import constant_use as adapter
from bn_orchestrator.adapters.base import NONE, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

DECODE = "constant-use.decode_string"
ENUM = "constant-use.render_enum"

#: Windows access-right flags (as in the plugin's own render tests), supplied as the adapter wants them.
ACCESS = [
    {"name": "GENERIC_READ", "value": "0x80000000"},
    {"name": "GENERIC_WRITE", "value": "0x40000000"},
    {"name": "GENERIC_EXECUTE", "value": "0x20000000"},
    {"name": "GENERIC_ALL", "value": "0x10000000"},
    {"name": "DELETE", "value": "0x10000"},
    {"name": "NONE", "value": 0},
]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


# ---------------------------------------------------------------------------
# the specs and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    names = [spec.name for spec in adapter.TOOLS]
    assert names == [DECODE, ENUM]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "constant-use" and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        assert spec.requirement == NONE
        assert spec.bn_sources == ()
    assert adapter.PLUGIN_ID == "constant-use" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["constant-use"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "constant-use.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "constant-use.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/constant-use", "ref": "1.0.2"}


def test_missing_plugin_still_lists_the_tools():
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(include_timing=False))
    assert registry.get(DECODE) is not None and registry.get(ENUM) is not None
    assert code(registry.dispatch(DECODE, {"data_hex": b"hello\x00".hex()})) == "plugin_unavailable"
    arguments = {"value": "0x1", "members": [{"name": "A", "value": "0x1"}]}
    assert code(registry.dispatch(ENUM, arguments)) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# decode_string (conformance on synthetic byte strings)
# ---------------------------------------------------------------------------


def test_decode_string_ascii_and_utf16(plugin_registry):
    registry = plugin_registry("constant-use")
    ascii_data = ok(registry.dispatch(DECODE, {"data_hex": b"hello\x00junk".hex()}))
    assert ascii_data["decoded"] == {"kind": "ascii", "text": "hello", "terminated": True, "byte_length": 5}
    raw = "\\\\.\\Dir".encode("utf-16-le") + b"\x00\x00rest"
    wide = ok(registry.dispatch(DECODE, {"data_hex": raw.hex()}))["decoded"]
    assert wide["kind"] == "utf-16le" and wide["text"] == "\\\\.\\Dir"
    assert wide["terminated"] is True and wide["byte_length"] == 2 * len("\\\\.\\Dir")
    unicode_text = "caf\u00e9 \u3042"
    utf8 = ok(registry.dispatch(DECODE, {"data_hex": (unicode_text.encode("utf-8") + b"\x00").hex()}))["decoded"]
    assert utf8["kind"] == "utf-8" and utf8["text"] == unicode_text


def test_decode_string_null_when_not_text(plugin_registry):
    registry = plugin_registry("constant-use")
    assert ok(registry.dispatch(DECODE, {"data_hex": b"\xff\xfe\x00".hex()}))["decoded"] is None
    assert ok(registry.dispatch(DECODE, {"data_hex": b"abc".hex()}))["decoded"] is None  # unterminated, < 4 chars


def test_decode_string_min_and_max_chars(plugin_registry):
    registry = plugin_registry("constant-use")
    assert ok(registry.dispatch(DECODE, {"data_hex": b"ab\x00".hex(), "min_chars": 2}))["decoded"]["text"] == "ab"
    assert ok(registry.dispatch(DECODE, {"data_hex": b"a\x00".hex(), "min_chars": 2}))["decoded"] is None
    capped = ok(registry.dispatch(DECODE, {"data_hex": (b"x" * 300).hex(), "max_chars": 50}))["decoded"]
    assert capped["text"] == "x" * 50 and capped["terminated"] is False and capped["byte_length"] == 50


def test_decode_string_input_cap(plugin_registry):
    registry = plugin_registry("constant-use")
    # the schema caps data_hex at MAX_INPUT bytes; a full buffer with no terminator is reported not terminated
    decoded = ok(registry.dispatch(DECODE, {"data_hex": (b"y" * adapter.MAX_INPUT).hex(),
                                            "max_chars": adapter.MAX_INPUT}))["decoded"]
    assert len(decoded["text"]) == adapter.MAX_INPUT and decoded["terminated"] is False
    assert decoded["byte_length"] == adapter.MAX_INPUT
    # one byte over the cap is rejected by the schema, not silently truncated
    over = registry.dispatch(DECODE, {"data_hex": (b"y" * (adapter.MAX_INPUT + 1)).hex()})
    assert code(over) == "invalid_input"


# ---------------------------------------------------------------------------
# render_enum (conformance on synthetic member lists)
# ---------------------------------------------------------------------------


def test_render_enum_exact_and_flags(plugin_registry):
    registry = plugin_registry("constant-use")
    exact = ok(registry.dispatch(ENUM, {"value": "0x80000000", "members": ACCESS, "size": 4}))
    assert exact == {"value": "0x80000000", "size": 4, "text": "GENERIC_READ"}
    combo = ok(registry.dispatch(ENUM, {"value": "0xc0000000", "members": ACCESS, "size": 4}))
    assert combo["text"] == "GENERIC_WRITE | GENERIC_READ"
    zero = ok(registry.dispatch(ENUM, {"value": 0, "members": ACCESS, "size": 4}))
    assert zero["text"] == "NONE" and zero["value"] == "0x0"


def test_render_enum_null_when_no_match(plugin_registry):
    registry = plugin_registry("constant-use")
    # bit 0 is set but no member covers it
    assert ok(registry.dispatch(ENUM, {"value": "0x80000001", "members": ACCESS, "size": 4}))["text"] is None
    assert ok(registry.dispatch(ENUM, {"value": "0x1", "members": []}))["text"] is None


def test_render_enum_default_size_and_masking(plugin_registry):
    registry = plugin_registry("constant-use")
    wide = ok(registry.dispatch(ENUM, {"value": "0x8000000000000000",
                                       "members": [{"name": "TOP", "value": "0x8000000000000000"}]}))
    assert wide == {"value": "0x8000000000000000", "size": 8, "text": "TOP"}
    # size 4 masks the value and the member value to 32 bits before matching
    masked = ok(registry.dispatch(ENUM, {"value": "0x100000001",
                                         "members": [{"name": "ONE", "value": "0x1"}], "size": 4}))
    assert masked == {"value": "0x1", "size": 4, "text": "ONE"}


# ---------------------------------------------------------------------------
# argument validation
# ---------------------------------------------------------------------------


def test_bad_arguments_are_rejected_by_the_schema(plugin_registry):
    registry = plugin_registry("constant-use")
    assert code(registry.dispatch(DECODE, {"data_hex": "abc"})) == "invalid_input"  # odd number of hex digits
    assert code(registry.dispatch(DECODE, {"data_hex": "zz"})) == "invalid_input"  # not hex
    assert code(registry.dispatch(DECODE, {"data_hex": "00", "max_chars": 0})) == "invalid_input"
    assert code(registry.dispatch(ENUM, {"value": "0x1"})) == "invalid_input"  # members missing
    assert code(registry.dispatch(ENUM, {"value": "0x1", "members": [{"name": "A"}]})) == "invalid_input"
    assert code(registry.dispatch(ENUM, {"value": "0x1", "members": [], "size": 9})) == "invalid_input"
    assert code(registry.dispatch(ENUM, {"value": "nope", "members": []})) == "invalid_input"
