"""map-import adapter tests (need a map-import checkout: see the map_registry fixture below).

The fixtures are tiny synthetic maps written as plain UTF-8 text (map files are text, so they are inlined
rather than bundled as a compressed base64 constant). They are not copied from any real map: each lays out a
few symbols the way the respective tool prints them, so the readers run against known answers.

* ``NM``: a GNU nm / System.map style list (dialect ``list``) with a size column, two names at one address
  (an alias) and one symbol outside the view.
* ``SPLAT``: a splat ``symbol_addrs.txt`` (dialect ``splat``) with a typed data symbol and two functions of
  different overlays at one address (an overlay conflict).
* ``WATCOM``: an Open Watcom map, a format this importer recognizes and declines.
"""

from __future__ import annotations

import json
import os

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import map_import as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

DETECT = "map-import.detect"
PLAN = "map-import.plan"

NM = (
    "0000000000001140 000000000000002a T main\n"
    "0000000000001140 0000000000000000 T main_alias\n"
    "0000000000001170 000000000000001f T compute\n"
    "0000000000004010 0000000000000004 D counter\n"
    "0000000000004020 0000000000000010 B zeroed\n"
    "0000000000009000 0000000000000004 D outside_sym\n"
).encode("utf-8")

SPLAT = (
    "osSendMesg = 0x80001234; // type:func\n"
    "gCounter = 0x80012340; // type:s32 size:0x4\n"
    "func_ovl_a = 0x80400000; // type:func segment:ovl_a\n"
    "func_ovl_b = 0x80400000; // type:func segment:ovl_b\n"
).encode("utf-8")

WATCOM = (
    "Open Watcom Linker Version 2.0 beta Oct 15 2023 01:52:14 (64-bit)\n"
    "Copyright (c) 2002-2023 The Open Watcom Contributors. All Rights Reserved.\n"
    "Created on:       23/10/15 12:00:00\n"
    "Executable Image: app.exe\n"
).encode("utf-8")

#: A PE-like view the NM symbols fall into: .text at 0x1000 (code), .data at 0x4000 (writable); 0x9000 outside.
NM_LAYOUT = {
    "start": "0x1000", "end": "0x5000", "image_base": "0x1000", "address_size": 8, "thumb_capable": False,
    "regions": [{"start": "0x1000", "end": "0x2000", "x": True}, {"start": "0x4000", "end": "0x5000", "w": True}],
    "sections": [{"name": ".text", "start": "0x1000", "end": "0x2000", "semantics": "code"},
                 {"name": ".data", "start": "0x4000", "end": "0x5000", "semantics": "rwdata"}],
}
#: A raw image mapped at 0x80000000 covering the splat addresses.
RAW_LAYOUT = {
    "start": "0x80000000", "end": "0x80800000", "image_base": "0x80000000", "address_size": 4,
    "thumb_capable": False, "regions": [{"start": "0x80000000", "end": "0x80800000", "r": True, "w": True, "x": True}],
}


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def map_registry(tmp_path):
    """A registry of exactly the map-import tools over the real plugin checkout (skips without one, fails on CI).

    Built from ``adapter.TOOLS`` directly, like the gold-standard go-recover test's ``go_registry``, so the
    scoped run does not depend on every other adapter importing cleanly (``Registry.discover`` would).
    """

    def build(**overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir("map-import") is None:
            message = "plugin checkout not found: map-import (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)),
                        include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(adapter.TOOLS, config)

    return build


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


def spec_for(name: str) -> ToolSpec:
    return next(spec for spec in adapter.TOOLS if spec.name == name)


def conforms(result, name: str):
    """The data of a successful call, re-validated against the tool's own data_schema (the registry already does)."""
    data = ok(result)
    StrictValidator(spec_for(name).data_schema).validate(data)
    return data


# ---------------------------------------------------------------------------
# the specs and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    names = [spec.name for spec in adapter.TOOLS]
    assert names == [DETECT, PLAN]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "map-import" and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False and "path" in spec.input_schema["required"]
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        expected = BN_ANALYSIS if spec.name == PLAN else RAW_BYTES
        assert spec.requirement == expected
        assert bool(spec.bn_sources) is (expected == BN_ANALYSIS)
    assert adapter.PLUGIN_ID == "map-import" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["map-import"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "map-import.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "map-import.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/map-import", "ref": "1.0.2"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "nm.txt", NM)
    assert registry.get(DETECT) is not None and registry.get(PLAN) is not None
    assert code(registry.dispatch(DETECT, {"path": path})) == "plugin_unavailable"
    plan = registry.dispatch(PLAN, {"path": path, "analysis": {"layout": NM_LAYOUT}})
    assert code(plan) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# detect
# ---------------------------------------------------------------------------


def test_detect_a_symbol_list(map_registry, tmp_path):
    registry = map_registry()
    data = conforms(registry.dispatch(DETECT, {"path": write(tmp_path, "nm.txt", NM)}), DETECT)
    assert data["recognized"] is True and data["dialect"] == "list"
    assert data["title"] and data["score"] > 0 and data["evidence"]
    assert data["declined"] is None and data["message"] is None and data["pointer"] is None


def test_detect_declines_a_known_format(map_registry, tmp_path):
    registry = map_registry()
    result = registry.dispatch(DETECT, {"path": write(tmp_path, "linker.map", WATCOM)})
    data = conforms(result, DETECT)
    assert data["recognized"] is False and data["dialect"] is None and data["score"] == 0.0
    assert data["declined"] == "watcom" and data["pointer"] and "Watcom" in data["message"]


def test_detect_rejects_non_maps(map_registry, tmp_path):
    registry = map_registry()
    junk = registry.dispatch(DETECT, {"path": write(tmp_path, "junk.txt", b"just some words\nand more prose\n")})
    assert code(junk) == "unsupported_binary" and "not a map or symbol list" in junk["error"]["message"]
    empty = registry.dispatch(DETECT, {"path": write(tmp_path, "empty.txt", b"")})
    assert code(empty) == "unsupported_binary" and "is empty" in empty["error"]["message"]


# ---------------------------------------------------------------------------
# plan
# ---------------------------------------------------------------------------


def test_plan_maps_a_symbol_list(map_registry, tmp_path):
    registry = map_registry()
    result = registry.dispatch(PLAN, {"path": write(tmp_path, "nm.txt", NM), "analysis": {"layout": NM_LAYOUT}})
    data = conforms(result, PLAN)
    assert data["detection"]["dialect"] == "list" and data["parsed"]["symbol_count"] == 6
    assert data["certain"] is True and data["mapping"]["strategy"] == "none" and data["mapping"]["delta"] == "0x0"
    assert len(data["candidates"]) == 1 and data["candidates"][0]["strategy"] == "none"
    plan = data["plan"]
    assert plan["items"]["total"] == 4
    by = {item["name"]: item for item in plan["items"]["items"]}
    assert by["main"]["kind"] == "function" and by["main"]["binding"] == "global" and by["main"]["aliases"] == ["main_alias"]
    assert by["counter"]["kind"] == "data" and by["counter"]["var_size"] == 4
    assert plan["aliases_total"] == 1 and plan["outside"] == 1
    assert plan["outside_examples"] == [{"name": "outside_sym", "address": "0x9000"}]
    assert plan["alias_examples"] == [{"address": "0x1140", "name": "main", "aliases": ["main_alias"]}]
    assert result["meta"]["analysis_source"] == "caller_supplied"
    assert data["sha256"] and len(data["sha256"]) == 64


def test_plan_recovers_overlays_and_typed_data(map_registry, tmp_path):
    registry = map_registry()
    result = registry.dispatch(PLAN, {"path": write(tmp_path, "sym.txt", SPLAT), "analysis": {"layout": RAW_LAYOUT}})
    data = conforms(result, PLAN)
    assert data["detection"]["dialect"] == "splat" and data["certain"] is True
    plan = data["plan"]
    assert plan["overlay_conflicts"] == 1
    assert plan["overlay_examples"] == [{"address": "0x80400000", "names": ["func_ovl_a", "func_ovl_b"]}]
    by = {item["name"]: item for item in plan["items"]["items"]}
    assert by["gCounter"]["kind"] == "data" and by["gCounter"]["data_type"] == "s32" and by["gCounter"]["var_size"] == 4
    assert "func_ovl_a" not in by and "func_ovl_b" not in by


def test_plan_pages_the_symbols(map_registry, tmp_path):
    registry = map_registry()
    result = registry.dispatch(PLAN, {"path": write(tmp_path, "nm.txt", NM), "analysis": {"layout": NM_LAYOUT},
                                      "limit": 1})
    page = conforms(result, PLAN)["plan"]["items"]
    assert page["returned"] == 1 and page["total"] == 4 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True
    second = ok(registry.dispatch(PLAN, {"path": write(tmp_path, "nm2.txt", NM), "analysis": {"layout": NM_LAYOUT},
                                         "offset": 1, "limit": 1}))["plan"]["items"]
    assert second["offset"] == 1 and second["returned"] == 1


def test_plan_mapping_requests(map_registry, tmp_path):
    registry = map_registry()
    listed = conforms(registry.dispatch(PLAN, {"path": write(tmp_path, "a.txt", NM), "analysis": {"layout": NM_LAYOUT},
                                               "mapping": "as-listed"}), PLAN)
    assert listed["mapping"]["strategy"] == "none" and listed["certain"] is True
    manual = conforms(registry.dispatch(PLAN, {"path": write(tmp_path, "b.txt", NM), "analysis": {"layout": NM_LAYOUT},
                                               "mapping": "0x1000"}), PLAN)
    assert manual["mapping"]["strategy"] == "manual" and manual["mapping"]["delta"] == "0x1000"
    assert manual["certain"] is True


def test_plan_uncertain_mapping_warns(map_registry, tmp_path):
    # the NM addresses do not fit a view at an unrelated base, and no mapping places half of them inside
    layout = dict(NM_LAYOUT, start="0x600000", end="0x601000", image_base="0x600000",
                  regions=[{"start": "0x600000", "end": "0x601000", "x": True}], sections=[])
    registry = map_registry()
    result = registry.dispatch(PLAN, {"path": write(tmp_path, "nm.txt", NM), "analysis": {"layout": layout}})
    data = conforms(result, PLAN)
    assert data["certain"] is False and data["plan"]["items"]["total"] == 0
    assert any("no address mapping fits well enough" in warning for warning in result["warnings"])


def test_plan_forced_format(map_registry, tmp_path):
    registry = map_registry()
    forced = conforms(registry.dispatch(PLAN, {"path": write(tmp_path, "nm.txt", NM), "analysis": {"layout": NM_LAYOUT},
                                               "forced_format": "list"}), PLAN)
    assert forced["detection"]["score"] == 0.0 and forced["detection"]["evidence"] == ["chosen in the Format setting"]
    wrong = registry.dispatch(PLAN, {"path": write(tmp_path, "nm2.txt", NM), "analysis": {"layout": NM_LAYOUT},
                                     "forced_format": "msvc"})
    assert code(wrong) == "invalid_input" and "could not be read as msvc" in wrong["error"]["message"]


def test_plan_rejects_bad_analysis(map_registry, tmp_path):
    registry = map_registry()
    path = write(tmp_path, "nm.txt", NM)
    no_layout = registry.dispatch(PLAN, {"path": path, "analysis": {}})
    assert code(no_layout) == "invalid_input"
    missing = registry.dispatch(PLAN, {"path": path, "analysis": {"layout": {k: v for k, v in NM_LAYOUT.items()
                                                                            if k != "end"}}})
    assert code(missing) == "invalid_input"
    extra = registry.dispatch(PLAN, {"path": path, "analysis": {"layout": dict(NM_LAYOUT, bogus=1)}})
    assert code(extra) == "invalid_input"
    bad_size = registry.dispatch(PLAN, {"path": path, "analysis": {"layout": dict(NM_LAYOUT, address_size=3)}})
    assert code(bad_size) == "invalid_input"
    huge = registry.dispatch(PLAN, {"path": path, "analysis": {"layout": dict(NM_LAYOUT, start="99999999999999999999")}})
    assert code(huge) == "invalid_input"


def test_plan_rejects_non_maps(map_registry, tmp_path):
    registry = map_registry()
    junk = registry.dispatch(PLAN, {"path": write(tmp_path, "junk.txt", b"nothing here\nat all\n"),
                                    "analysis": {"layout": NM_LAYOUT}})
    assert code(junk) == "unsupported_binary"
    empty = registry.dispatch(PLAN, {"path": write(tmp_path, "empty.txt", b""), "analysis": {"layout": NM_LAYOUT}})
    assert code(empty) == "unsupported_binary" and "is empty" in empty["error"]["message"]
    declined = registry.dispatch(PLAN, {"path": write(tmp_path, "w.map", WATCOM), "analysis": {"layout": NM_LAYOUT}})
    assert code(declined) == "unsupported_binary" and "declines" in declined["error"]["message"]
