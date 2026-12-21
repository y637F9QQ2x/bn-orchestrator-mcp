"""enum-forge adapter tests (need an enum-forge checkout: see the plugin_registry fixture).

The fixtures are built inline from plain data: lists of observed constants (the values a variable is
switched on, compared with, bit-tested against or assigned, with how each was used) and C enum text.  The
core is pure stdlib, so no binary and no Binary Ninja session are needed.  Every conformance run goes
through ``registry.dispatch``, which validates the returned data against each tool's ``data_schema``.
"""

from __future__ import annotations

import json
import os

from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import enum_forge as adapter
from bn_orchestrator.adapters.base import NONE, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

PLAN = "enum-forge.plan_enum"
PARSE = "enum-forge.parse_enum_text"
RENDER = "enum-forge.render_enum"
TOOL_NAMES = [PLAN, PARSE, RENDER]

# A switch over 0, 1, 2, 5 (one also compared, one assigned): sequential values.
SWITCH = [
    {"value": 0, "kind": "case", "size": 4},
    {"value": 1, "kind": "case", "size": 4},
    {"value": 2, "kind": "case", "size": 4},
    {"value": 5, "kind": "case", "size": 4},
    {"value": 2, "kind": "equal", "size": 4},
    {"value": 0, "kind": "assign", "size": 4},
]
# Bit masks, with 0x5 used as a value (a union of 0x1 and 0x4): bit flags.
FLAG_USES = [
    {"value": 1, "kind": "bit_test"},
    {"value": 4, "kind": "bit_test"},
    {"value": 5, "kind": "assign"},
    {"value": 5, "kind": "equal"},
    {"value": "0x30", "kind": "bit_test"},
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
    assert names == TOOL_NAMES
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "enum-forge" and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        assert spec.requirement == NONE and spec.bn_sources == ()
        assert len(spec.title) <= 80 and "\n" not in spec.title
    assert adapter.PLUGIN_ID == "enum-forge" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["enum-forge"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "enum-forge.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "enum-forge.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/enum-forge", "ref": "1.0.4"}


def test_missing_plugin_still_lists_the_tools():
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(include_timing=False))
    arguments = {
        PLAN: {"observations": SWITCH},
        PARSE: {"text": "enum e { A };"},
        RENDER: {"name": "e", "width": 4, "signed": False, "members": [{"name": "A", "value": 0}]},
    }
    for name in TOOL_NAMES:
        assert registry.get(name) is not None
        assert code(registry.dispatch(name, arguments[name])) == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# enum-forge.plan_enum (conformance: the data validates against the data_schema)
# ---------------------------------------------------------------------------


def test_plan_enum_from_a_switch_is_sequential(plugin_registry):
    registry = plugin_registry("enum-forge")
    data = ok(registry.dispatch(PLAN, {"observations": SWITCH,
                                       "options": {"var_name": "arg1", "function_name": "sub_401000",
                                                   "var_width": 4}}))
    assert data["name"] == "sub_401000_arg1_t" and data["prefix"] == "SUB_401000_ARG1"
    assert data["kind"] == "sequential" and data["detected_kind"] == "sequential"
    assert data["width"] == 4 and data["signed"] is False and data["merge"] is None
    assert [(m["name"], m["value"]) for m in data["members"]] == [
        ("SUB_401000_ARG1_0x0", "0x0"), ("SUB_401000_ARG1_0x1", "0x1"),
        ("SUB_401000_ARG1_0x2", "0x2"), ("SUB_401000_ARG1_0x5", "0x5"),
    ]
    assert data["members"][0]["kinds"] == [{"kind": "case", "count": 1}, {"kind": "assign", "count": 1}]
    assert data["observation_count"] == 6 and data["value_count"] == 4
    assert {"kind": "case", "count": 4} in data["kind_counts"]
    assert data["c_text"].startswith("enum sub_401000_arg1_t : uint32_t\n")
    assert data["combinations"] == [] and data["dropped"] == []
    assert any(line.startswith("Kind: sequential") for line in data["summary"])


def test_plan_enum_detects_flags_and_reports_combinations(plugin_registry):
    data = ok(plugin_registry("enum-forge").dispatch(PLAN, {"observations": FLAG_USES,
                                                            "options": {"var_name": "mode"}}))
    assert data["kind"] == "flags" and data["signed"] is False
    assert [m["name"] for m in data["members"]] == ["MODE_FLAG_0", "MODE_FLAG_2", "MODE_MASK_0x30"]
    assert data["combinations"] == [{"value": "0x5", "members": ["MODE_FLAG_0", "MODE_FLAG_2"]}]
    assert any("combinations of flags are not added" in note for note in data["notes"])


def test_plan_enum_forced_kind_differs_from_detected(plugin_registry):
    data = ok(plugin_registry("enum-forge").dispatch(PLAN, {"observations": SWITCH,
                                                            "options": {"var_name": "x", "kind": "flags"}}))
    assert data["kind"] == "flags" and data["detected_kind"] == "sequential"
    assert [m["name"] for m in data["members"]][:2] == ["X_NONE", "X_FLAG_0"]


def test_plan_enum_signed_values(plugin_registry):
    observations = [{"value": 1, "kind": "equal"}, {"value": "-0x1", "kind": "equal"},
                    {"value": -2, "kind": "assign"}]
    data = ok(plugin_registry("enum-forge").dispatch(PLAN, {"observations": observations,
                                                            "options": {"var_name": "status"}}))
    assert data["signed"] is True
    assert [m["value"] for m in data["members"]] == ["-0x2", "-0x1", "0x1"]
    assert data["members"][0]["name"] == "STATUS_NEG_0x2"


def test_plan_enum_merges_into_an_existing_enumeration(plugin_registry):
    existing = {"name": "Foo::Color", "width": 4, "signed": False,
                "members": [{"name": "RED", "value": 0}, {"name": "GREEN", "value": 1}]}
    data = ok(plugin_registry("enum-forge").dispatch(PLAN, {
        "observations": [{"value": 0, "kind": "case"}, {"value": 1, "kind": "case"}, {"value": 2, "kind": "case"}],
        "options": {"var_name": "color", "var_width": 4, "enum_name": "Foo::Color"},
        "existing_enums": [existing],
    }))
    assert data["name"] == "Foo::Color" and data["merge"] is not None
    merge = data["merge"]
    assert merge["name"] == "Foo::Color" and merge["existing_members"] == 2 and merge["additions"] == ["COLOR_0x2"]
    assert {"existing": "RED", "proposed": "COLOR_0x0"} in merge["kept"]
    assert [(m["name"], m["existing"]) for m in data["members"]] == [
        ("RED", True), ("GREEN", True), ("COLOR_0x2", False)]
    assert any("Foo::Color already exists" in note for note in data["notes"])


def test_plan_enum_drops_values_that_do_not_fit_the_width(plugin_registry):
    data = ok(plugin_registry("enum-forge").dispatch(PLAN, {
        "observations": [{"value": 1, "kind": "equal"}, {"value": "0x1ff", "kind": "equal"}],
        "options": {"var_name": "b", "var_width": 1}}))
    assert [m["value"] for m in data["members"]] == ["0x1"] and data["dropped"] == ["0x1ff"]


def test_plan_enum_refuses_a_type_name_that_is_not_an_enumeration(plugin_registry):
    result = plugin_registry("enum-forge").dispatch(PLAN, {
        "observations": SWITCH, "options": {"var_name": "x", "enum_name": "HANDLE"},
        "other_types": ["HANDLE"]})
    assert code(result) == "invalid_input" and "not an enumeration" in result["error"]["message"]


def test_plan_enum_rejects_empty_and_odd_width(plugin_registry):
    registry = plugin_registry("enum-forge")
    assert code(registry.dispatch(PLAN, {"observations": []})) == "invalid_input"
    odd = registry.dispatch(PLAN, {"observations": SWITCH, "options": {"var_width": 3}})
    assert code(odd) == "invalid_input" and "1, 2, 4 or 8" in odd["error"]["message"]
    bad_value = registry.dispatch(PLAN, {"observations": [{"value": "ten", "kind": "case"}]})
    assert code(bad_value) == "invalid_input"


# ---------------------------------------------------------------------------
# enum-forge.parse_enum_text
# ---------------------------------------------------------------------------


def test_parse_enum_text_creates_a_new_enumeration(plugin_registry):
    data = ok(plugin_registry("enum-forge").dispatch(PARSE, {
        "text": "enum renamed_t : int8_t { READY = 1, LATE, FAILED = 0xff };", "var_width": 4}))
    assert data["mode"] == "create" and data["name"] == "renamed_t"
    assert data["width"] == 1 and data["signed"] is True
    assert data["members"] == [{"name": "READY", "value": "0x1"}, {"name": "LATE", "value": "0x2"},
                               {"name": "FAILED", "value": "-0x1"}]
    assert data["notes"] == ["renamed_t is 1 bytes wide and the variable 4"]


def test_parse_enum_text_replaces_a_known_enumeration(plugin_registry):
    data = ok(plugin_registry("enum-forge").dispatch(PARSE, {
        "text": "enum state_t { A, B = -1 };", "existing_enum_names": ["state_t"]}))
    assert data["mode"] == "replace" and data["name"] == "state_t"
    assert data["members"] == [{"name": "A", "value": "0x0"}, {"name": "B", "value": "0xffffffff"}]
    assert data["notes"] == ["state_t already exists; it is replaced by the edited text"]


def test_parse_enum_text_uses_the_fallback_name(plugin_registry):
    data = ok(plugin_registry("enum-forge").dispatch(PARSE, {
        "text": "enum { A = 3 };", "fallback_name": "kept_t", "default_width": 2, "default_signed": True}))
    assert data["name"] == "kept_t" and data["width"] == 2 and data["signed"] is True


def test_parse_enum_text_rejects_bad_input(plugin_registry):
    registry = plugin_registry("enum-forge")
    anon = registry.dispatch(PARSE, {"text": "enum { A };", "fallback_name": "bad name"})
    assert code(anon) == "invalid_input" and "not a valid enumeration name" in anon["error"]["message"]
    other = registry.dispatch(PARSE, {"text": "enum HANDLE { A };", "other_type_names": ["HANDLE"]})
    assert code(other) == "invalid_input" and "not an enumeration" in other["error"]["message"]
    overflow = registry.dispatch(PARSE, {"text": "enum e { A = 0x100 };", "default_width": 1})
    assert code(overflow) == "invalid_input"


# ---------------------------------------------------------------------------
# enum-forge.render_enum
# ---------------------------------------------------------------------------


def test_render_enum(plugin_registry):
    data = ok(plugin_registry("enum-forge").dispatch(RENDER, {
        "name": "color_t", "width": 4, "signed": False,
        "members": [{"name": "RED", "value": 0}, {"name": "BIG", "value": "0xffffffff"}],
        "header": "forged from arg1"}))
    text = data["c_text"]
    assert text.startswith("/* forged from arg1 */\nenum color_t : uint32_t\n{\n")
    assert "RED = 0x0," in text and "BIG = 0xffffffff," in text and text.endswith("};\n")


def test_render_enum_signed_values(plugin_registry):
    data = ok(plugin_registry("enum-forge").dispatch(RENDER, {
        "name": "rc_t", "width": 1, "signed": True, "members": [{"name": "FAIL", "value": "-0x1"}]}))
    assert "enum rc_t : int8_t" in data["c_text"] and "FAIL = -0x1," in data["c_text"]


def test_render_enum_rejects_a_value_out_of_range(plugin_registry):
    # 2**64 (20 decimal digits): the schema pattern accepts it, but it is one past the 64-bit range.
    result = plugin_registry("enum-forge").dispatch(RENDER, {
        "name": "e", "width": 4, "signed": False,
        "members": [{"name": "A", "value": "18446744073709551616"}]})
    assert code(result) == "invalid_input" and "64-bit" in result["error"]["message"]
