"""vtable-hunter adapter tests (need a vtable-hunter checkout: see conftest.PLUGIN_ROOTS).

The ``analysis`` fixture below is a small synthetic MSVC ``/GR-`` layout (Base with 3 slots including a
pure-virtual one, and Derived with 4 slots, laid out back to back, with their constructors' and
destructors' vptr stores and base-class calls).  It was generated from the plugin's own test builder
(``tests/vtfixtures.py`` ``msvc_pair()``) and serialized to this adapter's ``analysis`` JSON shape, then
zlib-compressed and base64-encoded.  No compiled binary is bundled.
"""

from __future__ import annotations

import base64
import json
import os
import time
import zlib
from types import SimpleNamespace

import pytest
from conftest import PLUGIN_ROOTS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import vtable_hunter as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, NONE, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

FIND = "vtable-hunter.find_tables"
PARSE = "vtable-hunter.parse_vtable_symbol"

# A Base (3 slots, one pure) and Derived (4 slots) MSVC pair with their ctor/dtor facts (see the module docstring).
PACKED = (
    "eNrtV9GO2yAQ/JWI51MFlhtF/ZUostZmk1q1IQJ8vTTKvxcwTgPGudyp6kuDdNKxC7uzY2AnZ1K3hwoFb0GQb6s9dBpfVqSRHHs"
    "4WsuZQNceRI/C2BmzPnzDplIgDqitZbsl9I2VlFJm/4j1T9NiQ8lu5zcYVMIvdtP9IBrTSlHpI4j7IWhhQ7ystpHh1r9O/evYD6"
    "kfYj+mfoz8LM3P4vwszc/i/CzNz+L8jKd+HlPIEr8z3PrL1F/mP8Efzg0o40m/x3lCccJoQmDCV0JPwkZSfFLrvDRyHBTO4DqH+"
    "T709XRkL+7MGqmqBrrOl3cmNWi30270gd20OoKC3hqpW2+XYlgRAZzIilwjWLnfazQhgFQcVfhftyYOxTfEgvoMikBEDkX4vFkUL"
    "IOi+ErJZbqCwsyvoIAeA13AuUKtb7eHk+EWOXPlvoXDO8bssZfqFLg+GR+HNM/xHM/xHP/pIEEgDQbqzr2aRg1OUCkEHlte3YObe"
    "W1/qnbaO7W2m/eVJqPw+8pxux/xfJ3M0/XwznqcxY/HrN5JQb5XMFsu2Ld9o3T7y9k2Pth+oUv5MBsSJGvlGmBYme3iY4OfNWsI"
    "zTrbc1l2T8E2YxvkYKDSclANXvvrQZrI5IPnoI966SHoPA/dCrBl6GUeevkR6M6oGxA3kv9M7A+GqI7Sf4If7WhupNDGZ8Yrpi/K"
    "ZfNGJ0HTczCmOfW17K5QXu0hsIJVKryj6Kaco6bKKaw7B+FxOQe+wOmcRmdvUeZ9Ehr/mMZjowSfQyvo34YWrsLDrLk78o9Yu6e"
    "M6cIdWGRtd/kNTUKTxg=="
)
ANALYSIS = json.loads(zlib.decompress(base64.b64decode(PACKED)))
BASE = "0x140101008"
DERIVED = "0x140101020"


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def vt_registry(plugin_registry):
    """A registry over the real vtable-hunter checkout (skips without one, fails on CI)."""
    return plugin_registry("vtable-hunter")


def find(registry, **overrides):
    arguments = {"analysis": ANALYSIS, "abi": "msvc"}
    arguments.update(overrides)
    return registry.dispatch(FIND, arguments)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


def stand_in_hunt(monkeypatch, hunt_func):
    """Replace core.hunt.hunt (the rest of the core stays real) to reach the cancellation branch."""
    real_import = plugins.import_core
    real = real_import("vtable-hunter", "vtable_hunter", "hunt")

    def fake(plugin_id, pkg, module=""):
        if module == "hunt":
            return SimpleNamespace(hunt=hunt_func)
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", fake)
    return real


# ---------------------------------------------------------------------------
# the specs and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    names = [spec.name for spec in adapter.TOOLS]
    assert names == [FIND, PARSE]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "vtable-hunter" and len(spec.name) <= 63
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["type"] == "object" and spec.input_schema["additionalProperties"] is False
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        expected = BN_ANALYSIS if spec.name == FIND else NONE
        assert spec.requirement == expected
        assert bool(spec.bn_sources) is (expected == BN_ANALYSIS)
    assert adapter.PLUGIN_ID == "vtable-hunter" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["vtable-hunter"]


def test_find_tables_requires_a_documented_analysis_object():
    (spec,) = [s for s in adapter.TOOLS if s.name == FIND]
    analysis = spec.input_schema["properties"]["analysis"]
    assert analysis["type"] == "object" and analysis["additionalProperties"] is False
    assert set(analysis["required"]) == {"memory", "codemap", "scan_ranges", "symbols", "refs"}
    for field in analysis["properties"].values():
        assert field["description"].strip()
    assert 1 <= len(spec.bn_sources) <= 16


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "vtable-hunter.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "vtable-hunter.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/vtable-hunter", "ref": "1.0.2"}


def test_missing_plugin_still_lists_the_tools(registry):
    assert registry.get(FIND) is not None and registry.get(PARSE) is not None
    assert code(registry.dispatch(FIND, {"analysis": ANALYSIS})) == "plugin_unavailable"
    assert code(registry.dispatch(PARSE, {"name": "??_7Foo@@6B@"})) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# find_tables conformance
# ---------------------------------------------------------------------------


def test_find_tables_plans_the_pair(vt_registry):
    result = find(vt_registry)
    data = ok(result)
    assert result["meta"]["analysis_source"] == "caller_supplied"
    page = data["tables"]
    assert page["total"] == 2 and page["returned"] == 2
    plans = {item["address"]: item for item in page["items"]}
    assert set(plans) == {BASE, DERIVED}
    assert all(item["status"] == "apply" for item in plans.values())
    base = plans[BASE]
    assert len(base["slots"]) == 3 and base["kind"] == "const" and base["existing"] == "none"
    assert base["member_names"] == ["vfunc_0", "vfunc_1", "vfunc_2"] and base["comment"]
    assert "pure" in {slot["kind"] for slot in base["slots"]}
    derived = plans[DERIVED]
    assert derived["primary"] == DERIVED and derived["vptr_offset"] == 0
    assert derived["bases"] == [{"base": base["class_name"], "offset": 0,
                                 "evidence": "constructor/destructor call, 2 functions"}]
    assert data["edges"] == [{"derived": DERIVED, "base": BASE, "offset": 0,
                              "evidence": "constructor/destructor call", "strength": 3, "support": 2}]
    assert {tuple(c["name"]) for c in data["classes"]} == {tuple(base["class_name"]), tuple(derived["class_name"])}
    assert all(c["define"] is True and c["size"] == 8 for c in data["classes"])
    named = {f["address"]: f["name"] for f in data["function_names"]}
    assert named and all(name.endswith(("vfunc_0", "vfunc_1", "vfunc_2", "vfunc_3")) for name in named.values())
    assert data["ptrsize"] == 8 and data["abi"] == "msvc"
    assert data["functions_to_create"] == [] and data["thumb_targets"] == []
    assert data["stats"]["runs"] == 1 and data["stats"]["status_apply"] == 2
    assert result["meta"]["truncated"] is False


def test_find_tables_pages_the_candidate_tables(vt_registry):
    result = find(vt_registry, limit=1)
    page = ok(result)["tables"]
    assert page["returned"] == 1 and page["next_offset"] == 1 and page["total"] == 2
    assert result["meta"]["truncated"] is True
    second = ok(find(vt_registry, offset=1, limit=1))["tables"]
    assert second["returned"] == 1 and second["items"][0]["address"] == DERIVED


def test_itanium_abi_without_stores_still_runs(vt_registry):
    # the default abi differs from this MSVC fixture: the search just finds no confirmed tables, no crash
    data = ok(find(vt_registry, abi="itanium"))
    assert data["abi"] == "itanium" and isinstance(data["tables"]["total"], int)


def test_explicit_start_types_one_table(vt_registry):
    data = ok(find(vt_registry, explicit_start=BASE))
    assert data["tables"]["total"] == 1 and data["tables"]["items"][0]["address"] == BASE
    assert data["tables"]["items"][0]["status"] in ("apply", "fill")


def test_explicit_start_without_a_table_is_invalid_input(vt_registry):
    # 0x140101000 is the zero word in front of Base: no code pointer starts there
    result = find(vt_registry, explicit_start="0x140101000")
    assert code(result) == "invalid_input" and "no virtual table" in result["error"]["message"]


def test_extents_existing_and_type_states_are_accepted(vt_registry):
    augmented = dict(ANALYSIS)
    augmented["extents"] = [{"start": "0x140200000", "end": "0x140201000", "readable": True, "executable": True}]
    augmented["existing_types"] = [{"address": BASE, "state": "empty", "type_name": ["Base", "VTable"], "members": 0}]
    augmented["type_states"] = [{"name": ["Base", "VTable"], "state": "empty"}]
    data = ok(find(vt_registry, analysis=augmented))
    base = next(item for item in data["tables"]["items"] if item["address"] == BASE)
    assert base["status"] == "fill" and base["type_name"] == ["Base", "VTable"]
    assert base["class_name"] == ["Base"] and base["existing"] == "empty"


def test_no_functions_is_an_honest_warning(vt_registry):
    augmented = dict(ANALYSIS)
    augmented["codemap"] = {}
    result = find(vt_registry, analysis=augmented)
    data = ok(result)
    assert data["tables"]["total"] == 0 and data["stats"]["functions"] == 0
    assert any("no functions" in warning for warning in result["warnings"])


def test_inconsistent_scan_range_is_invalid_input(vt_registry):
    augmented = dict(ANALYSIS)
    augmented["scan_ranges"] = [{"start": "0x4000", "end": "0x3000", "kind": "const"}]
    result = find(vt_registry, analysis=augmented)
    assert code(result) == "invalid_input" and "ends" in result["error"]["message"]


def test_bad_arguments_are_rejected_by_the_schema(vt_registry):
    assert code(vt_registry.dispatch(FIND, {"analysis": ANALYSIS, "min_confidence": 101})) == "invalid_input"
    assert code(vt_registry.dispatch(FIND, {"analysis": ANALYSIS, "abi": "gcc"})) == "invalid_input"
    bad = dict(ANALYSIS, ptrsize=5)
    assert code(vt_registry.dispatch(FIND, {"analysis": bad})) == "invalid_input"
    extra = {"analysis": dict(ANALYSIS, unknown_field=[])}
    assert code(vt_registry.dispatch(FIND, extra)) == "invalid_input"


def test_core_cancellation_becomes_a_timeout(vt_registry, monkeypatch):
    errors = plugins.import_core("vtable-hunter", "vtable_hunter", "errors")

    def hunt(image, codemap, ranges, symbols, options, *, should_cancel=None, **kwargs):
        while should_cancel is None or not should_cancel():
            time.sleep(0.01)
        raise errors.AnalysisCancelled("cancelled")

    stand_in_hunt(monkeypatch, hunt)
    result = vt_registry.dispatch(FIND, {"analysis": ANALYSIS, "abi": "msvc"}, deadline=time.monotonic() + 0.3)
    assert code(result) == "timeout"


# ---------------------------------------------------------------------------
# parse_vtable_symbol conformance
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name, components, scheme, delta",
    [
        ("??_7Base@@6B@", ["Base"], "msvc", 0),
        ("geo::Circle::`vftable'", ["geo", "Circle"], "msvc", 0),
        ("_ZTV3Foo", ["Foo"], "itanium", 2),
        ("vtable for ns::Bar", ["ns", "Bar"], "itanium", 2),
        ("_vtable_for_Baz", ["Baz"], "bn", 0),
    ],
)
def test_parse_vtable_symbol(vt_registry, name, components, scheme, delta):
    data = ok(vt_registry.dispatch(PARSE, {"name": name}))
    assert data["name"] == name
    assert data["parsed"] == {"components": components, "scheme": scheme, "for_base": [], "delta_pointers": delta}


def test_parse_vtable_symbol_for_base(vt_registry):
    data = ok(vt_registry.dispatch(PARSE, {"name": "??_7Derived@@6BBase@@@"}))
    assert data["parsed"]["components"] == ["Derived"] and data["parsed"]["for_base"] == ["Base"]


def test_parse_vtable_symbol_rejects_a_non_symbol(vt_registry):
    data = ok(vt_registry.dispatch(PARSE, {"name": "not a vtable symbol"}))
    assert data["parsed"] is None and data["name"] == "not a vtable symbol"
