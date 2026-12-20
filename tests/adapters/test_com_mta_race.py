"""com-mta-race adapter tests (need a com-mta-race checkout: see the plugin_registry fixture in tests/conftest.py).

The registry is built from this adapter only, so the tests do not depend on which other adapters exist. Every
input is a synthetic coclass payload built here, shaped like the per-method member data a Binary Ninja MCP
server's High Level IL yields. Both tools read no file; find_races is bn_analysis and classify_model is none.
"""

from __future__ import annotations

import json
import os
import time
import types

import pytest

from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REPO_ROOT, REQUIRE_PLUGINS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import com_mta_race
from bn_orchestrator.adapters.base import StrictValidator, TOOL_NAME_PATTERN
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

FIND = "com-mta-race.find_races"
CLASSIFY = "com-mta-race.classify_model"


# ---------------------------------------------------------------------------
# fixtures and builders
# ---------------------------------------------------------------------------

def _registry(extension_paths, allowed_roots):
    plugins.configure(extension_paths)
    config = Config(extension_paths=extension_paths, allowed_roots=allowed_roots, include_timing=False)
    return Registry(list(com_mta_race.TOOLS), config)


@pytest.fixture
def reg(tmp_path):
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    if manager.package_dir("com-mta-race") is None:
        message = "plugin checkout not found: com-mta-race (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    return _registry(PLUGIN_ROOTS, (FIXTURES_DIR, str(tmp_path)))


def member(offset, op, **extra):
    item = {"offset": offset, "op": op}
    item.update(extra)
    return item


def method(name, members):
    return {"name": name, "members": members}


def counter(threading_model="Both"):
    """A counter object: Increment reads then writes this+8 unsynchronised; Reset writes it unsynchronised."""
    return {
        "coclass": "CCounter",
        "threading_model": threading_model,
        "methods": [
            method("Increment", [member(8, "load", seq=0), member(8, "store", seq=1)]),
            method("Reset", [member(8, "store", seq=0)]),
        ],
    }


def ok(result):
    assert result["ok"] is True, result["error"]
    assert result["meta"]["bytes_read"] == 0
    return result["data"]


def err(result, code="invalid_input"):
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == code, result["error"]
    return result["error"]["message"]


def stand_in(monkeypatch, module, **overrides):
    """Replace attributes of one real core module (reaches defensive branches deterministically)."""
    real_import = plugins.import_core

    def fake(plugin_id, pkg, name=""):
        real = real_import(plugin_id, pkg, name)
        if name != module:
            return real
        namespace = types.SimpleNamespace(**{k: getattr(real, k) for k in dir(real) if not k.startswith("__")})
        for key, value in overrides.items():
            setattr(namespace, key, value)
        return namespace

    monkeypatch.setattr(plugins, "import_core", fake)
    return real_import


# ---------------------------------------------------------------------------
# tool specs and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    names = [spec.name for spec in com_mta_race.TOOLS]
    assert names == [FIND, CLASSIFY]
    by_name = {spec.name: spec for spec in com_mta_race.TOOLS}
    assert by_name[FIND].requirement == "bn_analysis"
    assert by_name[FIND].bn_sources == com_mta_race.BN_SOURCES
    assert by_name[CLASSIFY].requirement == "none" and by_name[CLASSIFY].bn_sources == ()
    for spec in com_mta_race.TOOLS:
        assert TOOL_NAME_PATTERN.match(spec.name) and len(spec.name) <= 40
        assert spec.plugin == "com-mta-race"
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        assert "path" not in spec.input_schema["properties"]
    assert by_name[FIND].input_schema["properties"]["analysis"]["additionalProperties"] is False
    assert "analysis" not in by_name[CLASSIFY].input_schema["properties"]
    assert com_mta_race.PLUGIN_ID == "com-mta-race" and com_mta_race.PACKAGE == "com_mta_race"
    assert plugins.KNOWN_PLUGINS[com_mta_race.PLUGIN_ID] == com_mta_race.PACKAGE


def test_manifest_matches_the_tools():
    path = os.path.join(REPO_ROOT, "bn_orchestrator", "manifest", "com-mta-race.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    document = validate_fragment(json.loads(raw.decode("utf-8")), "com-mta-race.json")
    expected = [{"name": t.name, "requirement": t.requirement, "bn_sources": list(t.bn_sources)}
                for t in com_mta_race.TOOLS]
    assert document["tools"] == expected
    assert document["source"] == {"repo": "y637F9QQ2x/com-mta-race", "ref": "main"}
    assert "local-only, unpublished" in document["note"]


def test_missing_plugin_still_lists_the_tools(tmp_path):
    registry = _registry((), (str(tmp_path),))
    for name in (FIND, CLASSIFY):
        assert registry.get(name) is not None
    assert registry.dispatch(FIND, {"analysis": counter()})["error"]["code"] == "plugin_unavailable"
    assert registry.dispatch(CLASSIFY, {"model": "Both"})["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# find_races
# ---------------------------------------------------------------------------

def test_find_races_on_a_concurrent_counter(reg):
    result = reg.dispatch(FIND, {"analysis": counter()})
    data = ok(result)
    assert result["meta"]["analysis_source"] == "caller_supplied"
    assert data["coclass"] == "CCounter"
    assert data["apartment"] == {"model": "Both", "normalized": "both", "concurrent": True,
                                 "recognized": True, "rationale": data["apartment"]["rationale"]}
    assert "concurrently" in data["apartment"]["rationale"]
    assert data["method_count"] == 2 and data["member_count"] == 3
    pairs = data["pairs"]["items"]
    assert data["race_count"] == len(pairs) and data["race_count"] >= 3
    assert all(p["severity"] == "high" for p in pairs) and data["high_severity"] == data["race_count"]
    assert all(p["offset"] == "0x8" for p in pairs)
    # Increment racing itself is a read-modify-write; Increment/Reset is a write-write pair.
    reflexive = [p for p in pairs if p["reflexive"]]
    assert any(p["method_a"] == "Increment" and p["read_modify_write"] for p in reflexive)
    assert any(not p["reflexive"] and {p["method_a"], p["method_b"]} == {"Increment", "Reset"} for p in pairs)
    rmw = data["read_modify_writes"]
    assert rmw == [{"method": "Increment", "offset": "0x8", "load_seq": 0, "store_seq": 1}]
    assert data["summary"].startswith("CCounter:")
    assert result["meta"]["truncated"] is False


def test_find_races_accepts_hex_offsets_and_copies_optional_member_fields(reg):
    analysis = {
        "coclass": "CWidget",
        "threading_model": "Free",
        "methods": [
            method("Touch", [member("0x10", "write", dominated_by_lock=True, lock="EnterCriticalSection",
                                    atomic=False, seq=0)]),
            method("Poke", [member("0x10", "set")]),
        ],
    }
    data = ok(reg.dispatch(FIND, {"analysis": analysis}))
    # Touch's only write is lock-dominated, so it is not an unprotected writer; Poke's is. Poke races itself.
    pairs = data["pairs"]["items"]
    assert all(p["offset"] == "0x10" for p in pairs)
    assert any(p["reflexive"] and p["method_a"] == "Poke" for p in pairs)
    assert data["read_modify_writes"] == []


def test_find_races_paginates_pairs(reg):
    result = reg.dispatch(FIND, {"analysis": counter(), "limit": 1})
    page = result["data"]["pairs"]
    assert page["returned"] == 1 and page["next_offset"] == 1 and page["total"] >= 3
    assert result["meta"]["truncated"] is True


def test_find_races_caps_the_rmw_list(reg, monkeypatch):
    monkeypatch.setattr(com_mta_race, "MAX_RMW_LISTED", 0)
    result = reg.dispatch(FIND, {"analysis": counter()})
    data = ok(result)
    assert data["read_modify_writes"] == []
    assert result["meta"]["truncated"] is True
    assert any("at least 1 unsynchronised read-modify-write" in w for w in result["warnings"])


def test_find_races_serialised_object_has_no_mta_race(reg):
    result = reg.dispatch(FIND, {"analysis": counter("Apartment")})
    data = ok(result)
    assert data["apartment"]["concurrent"] is False and data["apartment"]["recognized"] is True
    assert data["pairs"]["items"] == [] and data["race_count"] == 0
    # the read-modify-write is still noted, as informational
    assert data["read_modify_writes"] == [{"method": "Increment", "offset": "0x8", "load_seq": 0, "store_seq": 1}]
    assert "not MTA-concurrent" in data["summary"]
    assert any("serialises this object" in w for w in result["warnings"])


def test_find_races_concurrent_but_no_race(reg):
    analysis = {"coclass": "CReader", "threading_model": "Both",
                "methods": [method("Get", [member(8, "load", seq=0)]),
                            method("Peek", [member(8, "read", seq=0)])]}
    result = reg.dispatch(FIND, {"analysis": analysis})
    data = ok(result)
    assert data["apartment"]["concurrent"] is True
    assert data["pairs"]["items"] == [] and data["read_modify_writes"] == []
    assert any("no racing method pairs were found" in w for w in result["warnings"])


def test_find_races_bad_op_is_an_input_error(reg):
    analysis = {"threading_model": "Both", "methods": [method("M", [member(8, "frobnicate", seq=0)])]}
    message = err(reg.dispatch(FIND, {"analysis": analysis}))
    assert message.startswith("$.analysis.methods[0].members[0]:") and "op must name" in message


def test_find_races_malformed_payload_from_core(reg, monkeypatch):
    errors = plugins.import_core("com-mta-race", "com_mta_race", "errors")

    def raising(payload):
        raise errors.ParseError("methods must be a list of method objects")

    stand_in(monkeypatch, "report", analyze=raising)
    assert "the supplied coclass data is malformed" in err(reg.dispatch(FIND, {"analysis": counter()}))


@pytest.mark.parametrize("arguments, fragment", [
    ({}, "$"),
    ({"analysis": "garbage"}, "$.analysis"),
    ({"analysis": {"methods": "nope"}}, "$.analysis.methods"),
    ({"analysis": {"methods": [{"members": []}]}}, "$.analysis.methods[0]"),
    ({"analysis": {"methods": [method("M", [{"op": "load"}])]}}, "$.analysis.methods[0].members[0]"),
    ({"analysis": {"methods": [method("M", [member(-1, "load")])]}}, "$.analysis.methods[0].members[0]"),
    ({"analysis": {"methods": []}, "offset": 1 << 70}, "$.offset"),
])
def test_find_races_garbage_is_rejected_by_the_schema(reg, arguments, fragment):
    assert fragment in err(reg.dispatch(FIND, arguments))


def test_find_races_timeout_before_the_core_runs(reg):
    result = reg.dispatch(FIND, {"analysis": counter()}, deadline=time.monotonic() - 1)
    assert result["error"]["code"] == "timeout"


def test_find_races_refuses_a_path(reg, tmp_path):
    noise = tmp_path / "x.bin"
    noise.write_bytes(os.urandom(64))
    result = reg.dispatch(FIND, {"analysis": counter(), "path": str(noise)})
    assert result["error"]["code"] == "invalid_input"
    assert result["meta"]["bytes_read"] == 0


# ---------------------------------------------------------------------------
# classify_model
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("model, concurrent, recognized, normalized", [
    ("Both", True, True, "both"),
    ("Free", True, True, "free"),
    ("Neutral", True, True, "neutral"),
    ("Apartment", False, True, "apartment"),
    ("Single", False, True, "single"),
    ("STA", False, True, "sta"),
    ("", False, True, ""),
    ("Weird", True, False, "weird"),
])
def test_classify_model(reg, model, concurrent, recognized, normalized):
    result = reg.dispatch(CLASSIFY, {"model": model})
    data = ok(result)
    assert result["meta"].get("analysis_source") is None
    assert data["concurrent"] is concurrent and data["recognized"] is recognized
    assert data["normalized"] == normalized and data["model"] == model.strip()
    assert isinstance(data["rationale"], str) and data["rationale"]


def test_classify_model_strips_whitespace(reg):
    data = ok(reg.dispatch(CLASSIFY, {"model": "  Both  "}))
    assert data["model"] == "Both" and data["normalized"] == "both" and data["concurrent"] is True


def test_classify_model_rejects_a_missing_argument(reg):
    assert "$" in err(reg.dispatch(CLASSIFY, {}))
