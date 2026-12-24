"""rpc-opnum-range-gap adapter tests (need a rpc-opnum-range-gap checkout: see the plugin_registry fixture).

The registry is built from this adapter only, so the tests do not depend on which other adapters exist.
Every input is a synthetic interface description built here, shaped like the structured guard facts a
caller extracts from Binary Ninja for the ProcNum operand (bn_guards / bn_possible_values). The single tool is
bn_analysis and reads no file; the test that a path is refused needs no plugin checkout.
"""

from __future__ import annotations

import json
import os
import time

import pytest

from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REPO_ROOT, REQUIRE_PLUGINS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import rpc_opnum_range_gap
from bn_orchestrator.adapters.base import StrictValidator, TOOL_NAME_PATTERN
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

FIND = "rpc-opnum-range-gap.find_gaps"


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------

def _registry(extension_paths, allowed_roots):
    plugins.configure(extension_paths)
    config = Config(extension_paths=extension_paths, allowed_roots=allowed_roots, include_timing=False)
    return Registry(list(rpc_opnum_range_gap.TOOLS), config)


@pytest.fixture
def reg(tmp_path):
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    if manager.package_dir("rpc-opnum-range-gap") is None:
        message = "plugin checkout not found: rpc-opnum-range-gap (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    return _registry(PLUGIN_ROOTS, (FIXTURES_DIR, str(tmp_path)))


def call(reg, opnum_count=None, guards=None, analysis=None, **extra):
    if analysis is None:
        analysis = {"opnum_count": opnum_count}
        if guards is not None:
            analysis["callback_guards"] = guards
    return reg.dispatch(FIND, dict(extra, analysis=analysis))


def ok(result):
    assert result["ok"] is True, result["error"]
    assert result["meta"]["analysis_source"] == "caller_supplied"
    assert result["meta"]["bytes_read"] == 0
    return result["data"]


def err(result, code="invalid_input"):
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == code, result["error"]
    return result["error"]["message"]


# ---------------------------------------------------------------------------
# tool spec and manifest
# ---------------------------------------------------------------------------

def test_tool_spec_is_valid():
    assert [spec.name for spec in rpc_opnum_range_gap.TOOLS] == [FIND]
    spec = rpc_opnum_range_gap.TOOLS[0]
    assert TOOL_NAME_PATTERN.match(spec.name) and len(spec.name) <= 40
    assert spec.requirement == "bn_analysis" and spec.plugin == "rpc-opnum-range-gap"
    assert spec.bn_sources == rpc_opnum_range_gap.BN_SOURCES
    StrictValidator.check_schema(spec.input_schema)
    StrictValidator.check_schema(spec.data_schema)
    assert spec.data_schema["type"] == "object"
    assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
    assert spec.input_schema["properties"]["analysis"]["additionalProperties"] is False
    assert "path" not in spec.input_schema["properties"]
    assert rpc_opnum_range_gap.PLUGIN_ID == "rpc-opnum-range-gap"
    assert rpc_opnum_range_gap.PACKAGE == "rpc_opnum_range_gap"
    assert plugins.KNOWN_PLUGINS[rpc_opnum_range_gap.PLUGIN_ID] == rpc_opnum_range_gap.PACKAGE


def test_manifest_matches_the_tools():
    path = os.path.join(REPO_ROOT, "bn_orchestrator", "manifest", "rpc-opnum-range-gap.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    document = validate_fragment(json.loads(raw.decode("utf-8")), "rpc-opnum-range-gap.json")
    expected = [{"name": t.name, "requirement": t.requirement, "bn_sources": list(t.bn_sources)}
                for t in rpc_opnum_range_gap.TOOLS]
    assert document["tools"] == expected
    assert document["source"] == {"repo": "y637F9QQ2x/rpc-opnum-range-gap", "ref": "1.0.1"}
    assert "the 1.0.1 release tag" in document["note"]


def test_missing_plugin_still_lists_the_tool(tmp_path):
    registry = _registry((), (str(tmp_path),))
    assert registry.get(FIND) is not None
    result = registry.dispatch(FIND, {"analysis": {"opnum_count": 4}})
    assert result["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# find_gaps
# ---------------------------------------------------------------------------

def test_find_gaps_union_range_leaves_a_gap(reg):
    result = call(reg, 10, [{"relation": "range", "lo": 0, "hi": 4}])
    data = ok(result)
    assert data["opnum_count"] == 10 and data["combine"] == "union" and data["guard_count"] == 1
    assert data["fully_covered"] is False
    assert data["enforced"] == {"count": 5, "intervals": [[0, 4]]}
    assert data["uncovered"]["count"] == 5 and data["uncovered"]["intervals"] == [[5, 9]]
    assert data["uncovered"]["opnums"]["items"] == [5, 6, 7, 8, 9]
    assert data["uncovered"]["opnums"]["total"] == 5
    assert data["skipped_guards"] == []
    assert result["meta"]["truncated"] is False


def test_find_gaps_equality_guards_union(reg):
    data = ok(call(reg, 5, [{"relation": "==", "lo": 3}]))
    assert data["enforced"]["intervals"] == [[3, 3]]
    assert data["uncovered"]["intervals"] == [[0, 2], [4, 4]]
    assert data["uncovered"]["opnums"]["items"] == [0, 1, 2, 4]


def test_find_gaps_fully_covered(reg):
    result = call(reg, 3, [{"relation": "<=", "hi": 2}])
    data = ok(result)
    assert data["fully_covered"] is True
    assert data["uncovered"] == {"count": 0, "intervals": [], "opnums": data["uncovered"]["opnums"]}
    assert data["uncovered"]["opnums"]["items"] == [] and data["uncovered"]["opnums"]["total"] == 0


def test_find_gaps_intersection_window(reg):
    data = ok(call(reg, 10, [{"relation": ">=", "lo": 2}, {"relation": "<=", "hi": 6}], combine="intersection"))
    assert data["combine"] == "intersection"
    assert data["enforced"]["intervals"] == [[2, 6]]
    assert data["uncovered"]["intervals"] == [[0, 1], [7, 9]]


def test_find_gaps_without_guards_warns(reg):
    result = call(reg, 8)
    data = ok(result)
    assert data["guard_count"] == 0 and data["fully_covered"] is False
    assert data["enforced"] == {"count": 0, "intervals": []}
    assert data["uncovered"]["count"] == 8 and data["uncovered"]["intervals"] == [[0, 7]]
    assert any("no callback guards" in w for w in result["warnings"])


def test_find_gaps_skips_non_opnum_guard(reg):
    result = call(reg, 4, [{"operand": "flags", "relation": "range", "lo": 0, "hi": 1}])
    data = ok(result)
    assert data["guard_count"] == 1
    assert data["skipped_guards"] == [{"index": 0, "operand": "flags", "reason": "not an opnum operand"}]
    assert data["uncovered"]["intervals"] == [[0, 3]]
    assert any("does not constrain the opnum" in w for w in result["warnings"])
    assert not any("no callback guards" in w for w in result["warnings"])


def test_find_gaps_pages_uncovered_opnums(reg):
    result = call(reg, 100, limit=10)
    data = ok(result)
    page = data["uncovered"]["opnums"]
    assert page["returned"] == 10 and page["total"] == 100 and page["next_offset"] == 10
    assert page["items"] == list(range(10))
    assert result["meta"]["truncated"] is True
    tail = ok(call(reg, 100, offset=95, limit=10))["uncovered"]["opnums"]
    assert tail["items"] == [95, 96, 97, 98, 99] and tail["next_offset"] is None


def test_find_gaps_invalid_guard_is_input_error(reg):
    message = err(call(reg, 10, [{"relation": "range", "lo": 2}]))
    assert "the interface description is invalid" in message
    assert "range guard needs both" in message


@pytest.mark.parametrize("arguments, fragment", [
    ({"analysis": {"opnum_count": 0}}, "$.analysis.opnum_count"),
    ({"analysis": {"opnum_count": (1 << 16) + 1}}, "$.analysis.opnum_count"),
    ({"analysis": {"opnum_count": 10, "callback_guards": [{"relation": "nope"}]}},
     "$.analysis.callback_guards[0].relation"),
    ({"analysis": {"opnum_count": 10}, "combine": "nope"}, "$.combine"),
    ({"analysis": {"opnum_count": 10}, "path": "x"}, "$"),
    ({}, "$"),
])
def test_schema_rejects_bad_arguments(reg, arguments, fragment):
    assert fragment in err(reg.dispatch(FIND, arguments))


def test_find_gaps_refuses_a_path(reg, tmp_path):
    """The bn_analysis tool declares no path argument, so a path is refused by the schema."""
    noise = tmp_path / "noise.bin"
    noise.write_bytes(os.urandom(64))
    result = reg.dispatch(FIND, {"analysis": {"opnum_count": 4}, "path": str(noise)})
    assert result["error"]["code"] == "invalid_input"
    assert result["meta"]["bytes_read"] == 0


def test_a_timeout_before_the_core_runs(reg):
    result = reg.dispatch(FIND, {"analysis": {"opnum_count": 4}}, deadline=time.monotonic() - 1)
    assert result["error"]["code"] == "timeout"
