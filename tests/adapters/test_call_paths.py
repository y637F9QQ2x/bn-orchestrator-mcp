"""call-paths adapter tests (need a call-paths checkout: see the ``cp`` fixture).

Every input is synthetic and built here: call graphs shaped like the Binary Ninja MCP server's
``bn_functions`` / ``bn_callees`` / ``list_imports`` answers, and minimal PE, ELF and Mach-O headers.
Tests that read real system binaries are gated behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import json
import os
import struct
import sys
import time
import types

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REPO_ROOT, REQUIRE_PLUGINS, TINY_PE
from fixtures.builders import build_tiny_pe
from realbin import requires_real_binaries, system_binaries

from bn_orchestrator import plugins
from bn_orchestrator.adapters import call_paths
from bn_orchestrator.adapters.base import TOOL_NAME_PATTERN, StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry

TOOL_NAMES = [
    "call-paths.find_paths",
    "call-paths.find_sinks",
    "call-paths.find_connections",
    "call-paths.find_recursive_groups",
    "call-paths.classify_image",
]

# main -> parse -> copy_it -> __imp_strcpy, main -> copy_it, parse <-> helper (mutual recursion),
# rec -> rec (direct recursion), main -> recv (an input API).
GRAPH = {
    "edges": [
        {"caller": "0x1000", "callee": "0x2000"},
        {"caller": "0x2000", "callee": "0x3000"},
        {"caller": "0x1000", "callee": "0x3000"},
        {"caller": "0x3000", "callee": 16384},
        {"caller": "0x2000", "callee": "0x5000"},
        {"caller": "0x5000", "callee": "0x2000"},
        {"caller": "0x6000", "callee": "0x6000"},
        {"caller": "4096", "callee": "0x7000"},
    ],
    "functions": [
        {"address": "0x1000", "name": "main"},
        {"address": "0x2000", "name": "parse"},
        {"address": "0x3000", "name": "copy_it"},
        {"address": "0x4000", "name": "__imp_strcpy", "aliases": ["strcpy"]},
        {"address": "0x5000", "name": "helper"},
        {"address": "0x6000", "name": "rec"},
        {"address": "0x7000", "name": "recv"},
    ],
}


@pytest.fixture
def cp(tmp_path):
    """Factory: a registry holding exactly the call-paths tools, with the plugin roots of the test run.

    A missing call-paths checkout skips the test -- or fails it when BN_ORCH_REQUIRE_PLUGINS is set (CI).
    It builds the registry from this adapter's TOOLS (rather than discovering every adapter) so that these
    tests depend on nothing but this adapter; dispatch runs exactly as in the server.
    """

    def build(**overrides) -> Registry:
        if plugins.PluginManager(PLUGIN_ROOTS).package_dir("call-paths") is None:
            message = "plugin checkout not found: call-paths (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(call_paths.TOOLS, config)

    return build


def call(cp, verb, **arguments):
    return cp().dispatch(f"call-paths.{verb}", arguments)


def addresses(nodes):
    return [node["address"] for node in nodes]


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def error_code(result):
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


# ---------------------------------------------------------------------------
# specs and manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid():
    assert [spec.name for spec in call_paths.TOOLS] == TOOL_NAMES
    for spec in call_paths.TOOLS:
        assert TOOL_NAME_PATTERN.match(spec.name) and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert spec.input_schema["additionalProperties"] is False
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        if spec.requirement == "bn_analysis":
            assert spec.bn_sources and "analysis" in spec.input_schema["required"]
            analysis = spec.input_schema["properties"]["analysis"]
            assert analysis["additionalProperties"] is False
            assert analysis["properties"]["edges"]["maxItems"] == call_paths.MAX_EDGES
        else:
            assert spec.requirement == "raw_bytes" and spec.bn_sources == ()
            assert spec.input_schema["required"] == ["path"]


def test_manifest_lists_exactly_the_tools():
    path = os.path.join(REPO_ROOT, "bn_orchestrator", "manifest", "call-paths.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    document = json.loads(raw.decode("utf-8"))
    assert document["plugin_id"] == call_paths.PLUGIN_ID and document["package"] == call_paths.PACKAGE
    listed = [(item["name"], item["requirement"], tuple(item["bn_sources"])) for item in document["tools"]]
    assert listed == [(spec.name, spec.requirement, spec.bn_sources) for spec in call_paths.TOOLS]


def test_tools_answer_plugin_unavailable_without_the_plugin(tiny_pe):
    plugins.configure(())
    registry = Registry(call_paths.TOOLS, Config(allowed_roots=(FIXTURES_DIR,), include_timing=False))
    arguments = {
        "call-paths.find_paths": {"analysis": GRAPH, "source": "0x1000", "target": "0x4000"},
        "call-paths.find_sinks": {"analysis": GRAPH, "source": "0x1000", "sinks": {"preset": "dangerous_sinks"}},
        "call-paths.find_connections": {"analysis": GRAPH, "sources": {"preset": "input_apis"},
                                        "sinks": {"preset": "dangerous_sinks"}},
        "call-paths.find_recursive_groups": {"analysis": GRAPH},
        "call-paths.classify_image": {"path": tiny_pe},
    }
    for name in TOOL_NAMES:
        assert error_code(registry.dispatch(name, arguments[name])) == "plugin_unavailable", name


def test_adapter_module_does_not_import_the_core_at_import_time():
    assert not [name for name in sys.modules if name.endswith("call_paths.core")
                and not name.startswith("_bn_orchestrator_plugins_")]


# ---------------------------------------------------------------------------
# find_paths
# ---------------------------------------------------------------------------


def test_find_paths(cp):
    result = call(cp, "find_paths", analysis=GRAPH, source="0x1000", target="0x4000")
    data = ok(result)
    assert data["mode"] == "k_shortest" and data["exhaustive"] is True
    assert [addresses(path["nodes"]) for path in data["paths"]] == [
        ["0x1000", "0x3000", "0x4000"],
        ["0x1000", "0x2000", "0x3000", "0x4000"],
    ]
    assert [path["length"] for path in data["paths"]] == [2, 3]
    assert data["paths"][0]["nodes"][0] == {"address": "0x1000", "name": "main"}
    assert data["target"] == {"address": "0x4000", "name": "__imp_strcpy"}
    assert data["shortest"] == {"length": 2, "count": 1, "count_is_lower_bound": False}
    assert data["reach"] is None and data["via"] == [] and data["max_depth"] == 32
    assert data["graph"] == {"nodes": 7, "edges": 8, "named_nodes": 7}
    assert result["meta"] == {"bytes_read": 0, "truncated": False, "analysis_source": "caller_supplied"}
    assert result["warnings"] == []


def test_find_paths_counts_equally_short_paths(cp):
    diamond = {"edges": [{"caller": 1, "callee": 2}, {"caller": 1, "callee": 3},
                         {"caller": 2, "callee": 4}, {"caller": 3, "callee": 4}]}
    data = ok(call(cp, "find_paths", analysis=diamond, source=1, target=4))
    assert data["shortest"]["count"] == 2 and len(data["paths"]) == 2
    assert data["paths"][0]["nodes"][1] == {"address": "0x2", "name": None}  # no functions: unnamed nodes


def test_find_paths_more_than_k_is_truncated(cp):
    result = call(cp, "find_paths", analysis=GRAPH, source="0x1000", target="0x4000", k=1)
    data = ok(result)
    assert len(data["paths"]) == 1 and data["exhaustive"] is False
    assert result["meta"]["truncated"] is True
    assert any("raise k" in item for item in result["warnings"])


def test_find_paths_through_a_waypoint(cp):
    data = ok(call(cp, "find_paths", analysis=GRAPH, source="0x1000", target="0x4000", via=["0x2000"]))
    assert data["mode"] == "constrained" and data["shortest"] is None
    assert data["via"] == [{"address": "0x2000", "name": "parse"}]
    assert [addresses(path["nodes"]) for path in data["paths"]] == [["0x1000", "0x2000", "0x3000", "0x4000"]]


def test_find_paths_cycles(cp):
    data = ok(call(cp, "find_paths", analysis=GRAPH, source="0x2000", target="0x2000"))
    assert data["mode"] == "cycles"
    assert [addresses(path["nodes"]) for path in data["paths"]] == [["0x2000", "0x5000", "0x2000"]]


def test_find_paths_avoid(cp):
    result = call(cp, "find_paths", analysis=GRAPH, source="0x1000", target="0x4000",
                  avoid=["0x2000", "0x9999", "0x1000"])
    data = ok(result)
    assert [addresses(path["nodes"]) for path in data["paths"]] == [["0x1000", "0x3000", "0x4000"]]
    assert any("not in the supplied graph" in item and "0x9999" in item for item in result["warnings"])
    assert any("cannot be avoided" in item for item in result["warnings"])


def test_find_paths_no_path_is_an_honest_empty_answer(cp):
    result = call(cp, "find_paths", analysis=GRAPH, source="0x4000", target="0x1000")
    data = ok(result)
    assert data["paths"] == [] and data["shortest"] is None and data["exhaustive"] is True
    assert data["reach"] == {"from_source": 0, "to_target": 0}
    assert any("can hide real paths" in item for item in result["warnings"])
    cycles = call(cp, "find_paths", analysis=GRAPH, source="0x1000", target="0x1000")
    assert ok(cycles)["paths"] == [] and any("cycle through the source" in item for item in cycles["warnings"])


def test_find_paths_reach_counts_when_depth_is_too_short(cp):
    data = ok(call(cp, "find_paths", analysis=GRAPH, source="0x1000", target="0x4000", max_depth=1))
    assert data["paths"] == []
    assert data["reach"] == {"from_source": 3, "to_target": 1}


def test_find_paths_input_errors(cp):
    unknown = call(cp, "find_paths", analysis=GRAPH, source="0x1000", target="0x9999")
    assert error_code(unknown) == "invalid_input"
    assert "neither a supplied function nor a node" in unknown["error"]["message"]
    waypoint = call(cp, "find_paths", analysis=GRAPH, source="0x1000", target="0x4000", via=["0x9999"])
    assert error_code(waypoint) == "invalid_input" and "waypoint 0x9999" in waypoint["error"]["message"]
    rejected = call(cp, "find_paths", analysis=GRAPH, source="0x1000", target="0x4000", via=["0x2000", "0x2000"])
    assert error_code(rejected) == "invalid_input"
    assert "call-paths core rejected the input: a waypoint may appear only once" in rejected["error"]["message"]


def test_isolated_functions_are_nodes(cp):
    lonely = {"edges": [], "functions": [{"address": "0x10", "name": "a"}, {"address": "0x20", "name": ""}]}
    result = call(cp, "find_paths", analysis=lonely, source="0x10", target="0x20")
    data = ok(result)
    assert data["paths"] == [] and data["graph"] == {"nodes": 2, "edges": 0, "named_nodes": 1}
    assert data["target"]["name"] is None  # an empty name means unnamed
    assert any("no edges" in item for item in result["warnings"])


def test_empty_analysis(cp):
    result = call(cp, "find_paths", analysis={"edges": []}, source="0x10", target="0x20")
    assert error_code(result) == "invalid_input"
    assert any("no edges" in item for item in result["warnings"])


def test_edges_to_unlisted_functions_are_reported(cp):
    analysis = {"edges": [{"caller": "0x10", "callee": "0x20"}], "functions": [{"address": "0x10", "name": "a"}]}
    result = call(cp, "find_paths", analysis=analysis, source="0x10", target="0x20")
    assert ok(result)["paths"][0]["nodes"] == [{"address": "0x10", "name": "a"}, {"address": "0x20", "name": None}]
    assert any("1 call target(s)" in item for item in result["warnings"])


def test_conflicting_function_names_are_rejected(cp):
    analysis = {"edges": [], "functions": [{"address": "0x10", "name": "a"}, {"address": "16", "name": "b"}]}
    result = call(cp, "find_paths", analysis=analysis, source="0x10", target="0x10")
    assert error_code(result) == "invalid_input" and "analysis.functions[1]" in result["error"]["message"]
    repeated = {"edges": [], "functions": [{"address": "0x10", "name": "a", "aliases": ["?a@@YAXXZ"]},
                                           {"address": "0x10", "name": "a", "aliases": ["a_full", "a"]}]}
    assert ok(call(cp, "find_paths", analysis=repeated, source="0x10", target="0x10"))["source"]["name"] == "a"


@pytest.mark.parametrize(
    "analysis, fragment",
    [
        ({"edges": [{"caller": "0x1000"}]}, "$.analysis.edges[0]"),  # a truncated edge
        ({"edges": [{"caller": "0x1000", "callee": "zz"}]}, "$.analysis.edges[0].callee"),  # garbage address
        ({"edges": [{"caller": -1, "callee": 1}]}, "$.analysis.edges[0].caller"),
        ({"edges": "0x1000->0x2000"}, "$.analysis.edges"),  # wrong shape
        ({"edges": [], "calls": []}, "$.analysis"),  # undeclared data
        ([], "$.analysis"),
    ],
)
def test_malformed_analysis_is_rejected_by_the_schema(cp, analysis, fragment):
    result = call(cp, "find_paths", analysis=analysis, source="0x1000", target="0x2000")
    assert error_code(result) == "invalid_input" and fragment in result["error"]["message"]


def test_missing_arguments_are_rejected(cp):
    assert error_code(call(cp, "find_paths", analysis=GRAPH, source="0x1000")) == "invalid_input"
    assert error_code(call(cp, "find_paths", analysis=GRAPH, source="0x1000", target="0x4000", k=0)) == "invalid_input"


# ---------------------------------------------------------------------------
# find_sinks
# ---------------------------------------------------------------------------

DANGEROUS = {"preset": "dangerous_sinks"}


def test_find_sinks(cp):
    result = call(cp, "find_sinks", analysis=GRAPH, source="0x1000", sinks=DANGEROUS)
    data = ok(result)
    assert data["sinks"]["matched"] == 1 and data["sinks"]["searched"] == 1
    assert data["sinks"]["definition"].startswith("preset dangerous_sinks: ")
    page = data["reachable"]
    assert page["total"] == 1 and page["items"][0]["length"] == 2
    assert page["items"][0]["sink"] == {"address": "0x4000", "name": "__imp_strcpy"}
    assert addresses(page["items"][0]["path"]) == ["0x1000", "0x3000", "0x4000"]
    assert data["redundant"] == {"count": 0, "items": []} and data["stop_at_first"] is False
    assert result["warnings"] == [] and result["meta"]["truncated"] is False


def wrapper_graph(count):
    """source 0x1 calls ``count`` wrappers named strcpy; each calls its own strcpy import."""
    edges, functions = [], [{"address": 1, "name": "main"}]
    for index in range(count):
        wrapper, target = 0x100 + index, 0x10000 + index
        edges += [{"caller": 1, "callee": wrapper}, {"caller": wrapper, "callee": target}]
        functions += [{"address": wrapper, "name": "strcpy"}, {"address": target, "name": "__imp_strcpy"}]
    return {"edges": edges, "functions": functions}


def test_find_sinks_reports_wrappers_of_the_same_api_separately(cp):
    result = call(cp, "find_sinks", analysis=wrapper_graph(2), source=1, sinks=DANGEROUS)
    data = ok(result)
    assert addresses(item["sink"] for item in data["reachable"]["items"]) == ["0x100", "0x101"]
    assert data["redundant"]["count"] == 2 and addresses(data["redundant"]["items"]) == ["0x10000", "0x10001"]
    assert any("wrapper or thunk" in item for item in result["warnings"])
    stopped = ok(call(cp, "find_sinks", analysis=wrapper_graph(2), source=1, sinks=DANGEROUS, stop_at_first=True))
    assert stopped["redundant"]["count"] == 0 and stopped["reachable"]["total"] == 2


def test_find_sinks_caps_the_redundant_list(cp):
    result = call(cp, "find_sinks", analysis=wrapper_graph(call_paths.MAX_REDUNDANT_SHOWN + 1), source=1,
                  sinks=DANGEROUS, limit=1)
    data = ok(result)
    assert data["redundant"]["count"] == 101 and len(data["redundant"]["items"]) == 100
    assert data["reachable"]["returned"] == 1 and data["reachable"]["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_find_sinks_honest_empty_answers(cp):
    nothing = call(cp, "find_sinks", analysis=GRAPH, source="0x1000", sinks={"names": ["system"]})
    assert ok(nothing)["reachable"]["total"] == 0
    assert any("no supplied function matches the sink definition; imports" in item for item in nothing["warnings"])
    avoided = call(cp, "find_sinks", analysis=GRAPH, source="0x1000", sinks=DANGEROUS, avoid=["0x4000"])
    assert ok(avoided)["sinks"] == {"definition": avoided["data"]["sinks"]["definition"], "matched": 1, "avoided": 1,
                                    "searched": 0}
    assert any("is avoided" in item for item in avoided["warnings"])
    far = call(cp, "find_sinks", analysis=GRAPH, source="0x1000", sinks=DANGEROUS, max_depth=1)
    assert ok(far)["reachable"]["total"] == 0 and any("is reachable within 1 calls" in item for item in far["warnings"])
    unnamed = {"edges": GRAPH["edges"], "functions": [{"address": "0x1000", "name": ""}]}
    blank = call(cp, "find_sinks", analysis=unnamed, source="0x1000", sinks=DANGEROUS)
    assert any("no supplied function has a name" in item for item in blank["warnings"])


def test_find_sinks_matcher_forms(cp):
    by_pattern = ok(call(cp, "find_sinks", analysis=GRAPH, source="0x1000", sinks={"pattern": "copy_.*|recv"}))
    assert addresses(item["sink"] for item in by_pattern["reachable"]["items"]) == ["0x3000", "0x7000"]
    by_name = ok(call(cp, "find_sinks", analysis=GRAPH, source="0x1000",
                      sinks={"names": ["HELPER"], "ignore_case": True}))
    assert addresses(item["sink"] for item in by_name["reachable"]["items"]) == ["0x5000"]
    combined = ok(call(cp, "find_sinks", analysis=GRAPH, source="0x1000",
                       sinks={"preset": "dangerous_sinks", "categories": ["string_copy"], "names": ["helper"]}))
    assert combined["sinks"]["matched"] == 2
    assert combined["sinks"]["definition"].startswith("preset dangerous_sinks (string_copy): ")
    assert "1 listed names" in combined["sinks"]["definition"]
    network = ok(call(cp, "find_sinks", analysis=GRAPH, source="0x1000",
                      sinks={"preset": "input_apis", "categories": ["network"], "ignore_case": True}))
    assert network["sinks"]["matched"] == 1 and network["sinks"]["definition"].endswith("(ignoring case)")


@pytest.mark.parametrize(
    "sinks, fragment",
    [
        ({}, "sinks needs a preset, a pattern or names"),
        ({"categories": ["network"]}, "sinks.categories needs sinks.preset"),
        ({"preset": "input_apis", "categories": ["string_copy"]}, "'string_copy' is not a category of input_apis"),
        ({"pattern": "(a+)+"}, "sinks.pattern is refused"),
        ({"pattern": "[unclosed"}, "sinks.pattern is refused: invalid regular expression"),
        ({"preset": "everything"}, "$.sinks.preset"),
    ],
)
def test_find_sinks_rejects_bad_definitions(cp, sinks, fragment):
    result = call(cp, "find_sinks", analysis=GRAPH, source="0x1000", sinks=sinks)
    assert error_code(result) == "invalid_input" and fragment in result["error"]["message"]


def test_find_sinks_needs_function_names(cp):
    result = call(cp, "find_sinks", analysis={"edges": GRAPH["edges"]}, source="0x1000", sinks=DANGEROUS)
    assert error_code(result) == "invalid_input" and "functions" in result["error"]["message"]


# ---------------------------------------------------------------------------
# find_connections
# ---------------------------------------------------------------------------

INPUTS = {"preset": "input_apis"}


def test_find_connections(cp):
    result = call(cp, "find_connections", analysis=GRAPH, sources=INPUTS, sinks=DANGEROUS)
    data = ok(result)
    assert data["group_by"] == "sink" and data["max_depth"] == 16
    assert data["sources"]["matched"] == 1 and data["sinks"]["matched"] == 1
    items = data["connections"]["items"]
    assert len(items) == 1
    item = items[0]
    assert item["connector"] == {"address": "0x1000", "name": "main"}
    assert item["source"]["name"] == "recv" and item["sink"]["name"] == "__imp_strcpy" and item["cost"] == 3
    assert addresses(item["source_path"]) == ["0x1000", "0x7000"]
    assert addresses(item["sink_path"]) == ["0x1000", "0x3000", "0x4000"]
    assert result["warnings"] == []


def test_find_connections_by_source_and_paging(cp):
    analysis = {
        "edges": GRAPH["edges"] + [{"caller": "0x1000", "callee": "0x8000"}],
        "functions": GRAPH["functions"] + [{"address": "0x8000", "name": "fgets"}],
    }
    result = call(cp, "find_connections", analysis=analysis, sources=INPUTS, sinks=DANGEROUS, group_by="source",
                  limit=1)
    data = ok(result)
    assert data["group_by"] == "source" and data["connections"]["total"] == 2
    assert data["connections"]["returned"] == 1 and result["meta"]["truncated"] is True


def test_find_connections_drops_wrapper_extensions(cp):
    analysis = wrapper_graph(1)
    analysis["edges"].append({"caller": 1, "callee": 0x9000})
    analysis["functions"].append({"address": 0x9000, "name": "recv"})
    data = ok(call(cp, "find_connections", analysis=analysis, sources=INPUTS, sinks=DANGEROUS))
    assert addresses(item["sink"] for item in data["connections"]["items"]) == ["0x100"]
    assert data["redundant"] == {"count": 1, "items": [{"address": "0x10000", "name": "__imp_strcpy"}]}
    grouped = ok(call(cp, "find_connections", analysis=analysis, sources={"names": ["recv", "strcpy"]},
                      sinks={"names": ["main"]}, group_by="source", max_depth=4))
    assert grouped["sources"]["matched"] == 3 and grouped["sinks"]["matched"] == 1  # recv, strcpy, __imp_strcpy
    assert addresses(item["source"] for item in grouped["connections"]["items"]) == ["0x100", "0x9000"]
    assert grouped["connections"]["items"][0]["connector"] == {"address": "0x1", "name": "main"}
    assert addresses(grouped["redundant"]["items"]) == ["0x10000"]


def test_find_connections_honest_empty_answers(cp):
    none = call(cp, "find_connections", analysis=GRAPH, sources={"names": ["nothing"]}, sinks={"names": ["none"]})
    assert ok(none)["connections"]["total"] == 0
    assert any("source definition" in item for item in none["warnings"])
    assert any("sink definition" in item for item in none["warnings"])
    apart = call(cp, "find_connections", analysis=GRAPH, sources={"names": ["rec"]}, sinks=DANGEROUS)
    assert ok(apart)["connections"]["total"] == 0
    assert any("no function reaches both" in item for item in apart["warnings"])
    avoided = ok(call(cp, "find_connections", analysis=GRAPH, sources=INPUTS, sinks=DANGEROUS, avoid=["0x7000"]))
    assert avoided["sources"]["avoided"] == 1 and avoided["connections"]["total"] == 0


def test_find_connections_rejects_a_bad_source_pattern(cp):
    result = call(cp, "find_connections", analysis=GRAPH, sources={"pattern": "(x|y)*z\\1"}, sinks=DANGEROUS)
    assert error_code(result) == "invalid_input" and "sources.pattern is refused" in result["error"]["message"]


# ---------------------------------------------------------------------------
# find_recursive_groups
# ---------------------------------------------------------------------------


def test_find_recursive_groups(cp):
    result = call(cp, "find_recursive_groups", analysis=GRAPH)
    data = ok(result)
    groups = data["groups"]["items"]
    assert [group["kind"] for group in groups] == ["mutual", "direct"]
    assert groups[0]["functions"] == [{"address": "0x2000", "name": "parse"}, {"address": "0x5000", "name": "helper"}]
    assert groups[0]["internal_calls"] == 2 and groups[1]["internal_calls"] == 1
    assert data["functions_in_groups"] == 3 and result["meta"]["truncated"] is False


def test_find_recursive_groups_none(cp):
    result = call(cp, "find_recursive_groups", analysis={"edges": [{"caller": 1, "callee": 2}]})
    assert ok(result)["groups"]["total"] == 0 and any("no recursion" in item for item in result["warnings"])


def test_find_recursive_groups_clips_huge_groups(cp):
    size = call_paths.MAX_GROUP_MEMBERS + 44
    ring = {"edges": [{"caller": index, "callee": (index + 1) % size} for index in range(size)]
            + [{"caller": 5000, "callee": 5000}]}
    result = call(cp, "find_recursive_groups", analysis=ring, limit=1)
    data = ok(result)
    group = data["groups"]["items"][0]
    assert group["size"] == size and len(group["functions"]) == call_paths.MAX_GROUP_MEMBERS
    assert group["functions_truncated"] is True and group["internal_calls"] == size
    assert data["groups"]["total"] == 2 and data["functions_in_groups"] == size + 1
    assert result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# bounds: paging, response size, scale
# ---------------------------------------------------------------------------

SMALL_RESPONSE = 64 * 1024  # the smallest BN_ORCH_MAX_RESPONSE_BYTES; the adapter lists into half of it


def long_named(address, prefix):
    return {"address": address, "name": f"{prefix}{address:x}_" + "n" * 1000}


def test_offset_beyond_safe_integers_is_rejected(cp):
    for verb, extra in (("find_recursive_groups", {}),
                        ("find_sinks", {"source": "0x1000", "sinks": DANGEROUS}),
                        ("find_connections", {"sources": INPUTS, "sinks": DANGEROUS})):
        result = call(cp, verb, analysis=GRAPH, offset=1 << 60, **extra)
        assert error_code(result) == "invalid_input" and "$.offset" in result["error"]["message"], verb
    far = ok(call(cp, "find_recursive_groups", analysis=GRAPH, offset=(1 << 53) - 1))
    assert far["groups"]["returned"] == 0 and far["groups"]["total"] == 2


def test_find_sinks_page_is_cut_to_the_response_limit(cp):
    chain = [long_named(index, "f") for index in range(1, 13)]  # 11 calls: within max_depth 16
    sinks = [{"address": 0x1000 + index, "name": "sink"} for index in range(40)]
    edges = [{"caller": index, "callee": index + 1} for index in range(1, 12)]
    edges += [{"caller": 12, "callee": item["address"]} for item in sinks]
    registry = cp(max_response_bytes=SMALL_RESPONSE)
    result = registry.dispatch("call-paths.find_sinks", {"analysis": {"edges": edges, "functions": chain + sinks},
                                                         "source": 1, "sinks": {"names": ["sink"]}, "limit": 40})
    data = ok(result)
    page = data["reachable"]
    assert 1 <= page["returned"] < 40 and len(page["items"]) == page["returned"] and page["total"] == 40
    assert page["truncated"] is True and page["next_offset"] == page["returned"]
    assert result["meta"]["truncated"] is True
    assert any("fit the response size limit; continue with offset=" in item for item in result["warnings"])
    following = registry.dispatch("call-paths.find_sinks", {"analysis": {"edges": edges, "functions": chain + sinks},
                                                            "source": 1, "sinks": {"names": ["sink"]},
                                                            "offset": page["next_offset"], "limit": 1})
    assert ok(following)["reachable"]["items"][0]["sink"]["address"] == hex(0x1000 + page["returned"])


def test_find_connections_page_is_cut_to_the_response_limit(cp):
    chain = [long_named(index, "f") for index in range(1, 13)]  # 11 calls: within max_depth 16
    functions = chain + [{"address": 0x900, "name": "recv"}]
    functions += [{"address": 0x1000 + index, "name": "strcpy"} for index in range(40)]
    edges = [{"caller": index, "callee": index + 1} for index in range(1, 12)] + [{"caller": 1, "callee": 0x900}]
    edges += [{"caller": 12, "callee": 0x1000 + index} for index in range(40)]
    result = cp(max_response_bytes=SMALL_RESPONSE).dispatch(
        "call-paths.find_connections",
        {"analysis": {"edges": edges, "functions": functions}, "sources": INPUTS, "sinks": DANGEROUS, "limit": 40},
    )
    page = ok(result)["connections"]
    assert page["total"] == 40 and 1 <= page["returned"] < 40 and page["next_offset"] == page["returned"]
    assert result["meta"]["truncated"] is True


def test_find_recursive_groups_page_is_cut_to_the_response_limit(cp):
    functions = [long_named(0x100 + index, "g") for index in range(60)]
    edges = [{"caller": item["address"], "callee": item["address"]} for item in functions]
    result = cp(max_response_bytes=SMALL_RESPONSE).dispatch(
        "call-paths.find_recursive_groups", {"analysis": {"edges": edges, "functions": functions}, "limit": 60}
    )
    page = ok(result)["groups"]
    assert page["total"] == 60 and 1 <= page["returned"] < 60 and page["truncated"] is True
    assert ok(result)["functions_in_groups"] == 60


def test_find_paths_are_cut_to_the_response_limit(cp):
    functions = [{"address": 1, "name": "s"}, {"address": 2, "name": "t"}]
    edges = []
    for lane in range(10):
        previous = 1
        for step in range(5):
            node = 0x1000 * (lane + 1) + step
            functions.append(long_named(node, "p"))
            edges.append({"caller": previous, "callee": node})
            previous = node
        edges.append({"caller": previous, "callee": 2})
    result = cp(max_response_bytes=SMALL_RESPONSE).dispatch(
        "call-paths.find_paths", {"analysis": {"edges": edges, "functions": functions}, "source": 1, "target": 2,
                                  "k": 10})
    data = ok(result)
    assert 1 <= len(data["paths"]) < 10 and data["exhaustive"] is True
    assert result["meta"]["truncated"] is True and any("lower k to" in item for item in result["warnings"])


def long_chain(count):
    """Functions 1..count, each calling the next, with names near the schema maximum."""
    functions = [long_named(index, "c") for index in range(1, count + 1)]
    edges = [{"caller": index, "callee": index + 1} for index in range(1, count)]
    return {"edges": edges, "functions": functions}


def test_find_paths_with_one_oversized_path_is_truncated_not_failed(cp):
    """A single path larger than the listing budget is left out instead of failing the call (limit_exceeded)."""
    analysis = long_chain(70)  # one path of 70 nodes with ~1 KiB names: more than the whole 64 KiB response
    result = cp(max_response_bytes=SMALL_RESPONSE).dispatch(
        "call-paths.find_paths", {"analysis": analysis, "source": 1, "target": 70, "max_depth": 80})
    data = ok(result)
    assert data["paths"] == [] and data["shortest"]["length"] == 69 and data["reach"] is None
    assert result["meta"]["truncated"] is True
    assert any("alone does not fit the response size limit" in item for item in result["warnings"])
    assert ok(cp().dispatch("call-paths.find_paths", {"analysis": analysis, "source": 1, "target": 70,
                                                      "max_depth": 80}))["paths"][0]["length"] == 69


def test_find_sinks_page_entry_that_alone_does_not_fit_is_left_out(cp):
    analysis = long_chain(70)
    arguments = {"analysis": analysis, "source": 1, "sinks": {"names": [analysis["functions"][-1]["name"]]},
                 "max_depth": 80}
    result = cp(max_response_bytes=SMALL_RESPONSE).dispatch("call-paths.find_sinks", arguments)
    page = ok(result)["reachable"]
    assert page["total"] == 1 and page["returned"] == 0 and page["items"] == []
    assert page["truncated"] is True and page["next_offset"] == 0
    assert any("at offset=0 alone does not fit" in item for item in result["warnings"])


def test_redundant_list_is_cut_to_the_response_limit(cp):
    """100 same-name wrapper sinks with long names: the redundant list is fitted instead of failing the call."""
    name = "w" * 1000
    edges, functions = [], [{"address": 1, "name": "main"}]
    for index in range(call_paths.MAX_REDUNDANT_SHOWN):
        wrapper, target = 0x100 + index, 0x10000 + index
        edges += [{"caller": 1, "callee": wrapper}, {"caller": wrapper, "callee": target}]
        functions += [{"address": wrapper, "name": name}, {"address": target, "name": name}]
    analysis = {"edges": edges, "functions": functions}
    arguments = {"analysis": analysis, "source": 1, "sinks": {"names": [name]}}
    full = ok(cp().dispatch("call-paths.find_sinks", arguments))
    assert full["redundant"]["count"] == 100 and len(full["redundant"]["items"]) == 100
    result = cp(max_response_bytes=SMALL_RESPONSE).dispatch("call-paths.find_sinks", arguments)
    data = ok(result)
    assert data["redundant"]["count"] == 100 and 1 <= len(data["redundant"]["items"]) < 100
    shown = addresses(data["redundant"]["items"])
    assert shown == addresses(full["redundant"]["items"])[:len(shown)]
    assert 1 <= data["reachable"]["returned"] and result["meta"]["truncated"] is True
    assert any(f"redundant lists the first {len(data['redundant']['items'])} of 100" in item
               for item in result["warnings"])
    connections = cp(max_response_bytes=SMALL_RESPONSE).dispatch(
        "call-paths.find_connections",
        {"analysis": {"edges": edges + [{"caller": 1, "callee": 0x9000}],
                      "functions": functions + [{"address": 0x9000, "name": "recv"}]},
         "sources": INPUTS, "sinks": {"names": [name]}},
    )
    assert ok(connections)["redundant"]["count"] == 100
    assert len(connections["data"]["redundant"]["items"]) < 100


def test_only_the_requested_page_is_rendered(cp, monkeypatch):
    rendered = []
    original = call_paths._Graph.nodes

    def counting(self, path):
        rendered.append(1)
        return original(self, path)

    monkeypatch.setattr(call_paths._Graph, "nodes", counting)
    edges = [{"caller": 1, "callee": 0x100 + index} for index in range(500)]
    functions = [{"address": 1, "name": "main"}] + [{"address": 0x100 + index, "name": "sink"} for index in range(500)]
    data = ok(call(cp, "find_sinks", analysis={"edges": edges, "functions": functions}, source=1,
                   sinks={"names": ["sink"]}, limit=3))
    assert data["reachable"]["total"] == 500 and data["reachable"]["returned"] == 3
    assert len(rendered) <= 3 + 1  # the page, plus the (empty) redundant list


def test_wrapper_detection_stays_linear(cp, monkeypatch):
    """The core's earlier_same_name copies its ``matched`` argument; the adapter passes only the chain's matches."""
    registry = cp()
    sizes = []

    def recording(chain, matched, names, aliases=None):
        sizes.append(len(set(matched)))
        return real.earlier_same_name(chain, matched, names, aliases)

    real = stand_in(monkeypatch, earlier_same_name=recording)
    analysis = wrapper_graph(600)  # 1201 functions: more than one deadline-check interval
    data = ok(registry.dispatch("call-paths.find_sinks", {"analysis": analysis, "source": 1, "sinks": DANGEROUS}))
    assert data["redundant"]["count"] == 600 and data["reachable"]["total"] == 600
    analysis["edges"].append({"caller": 1, "callee": 0x9000})
    analysis["functions"].append({"address": 0x9000, "name": "recv"})
    connections = ok(registry.dispatch("call-paths.find_connections",
                                       {"analysis": analysis, "sources": INPUTS, "sinks": DANGEROUS}))
    assert connections["connections"]["total"] == 600 and connections["redundant"]["count"] == 600
    assert sizes and max(sizes) <= 2


def test_aliases_of_unnamed_functions_are_matched(cp):
    analysis = {"edges": [{"caller": 1, "callee": 2}],
                "functions": [{"address": 1, "name": "main"}, {"address": 2, "name": "", "aliases": ["strcpy"]}]}
    data = ok(call(cp, "find_sinks", analysis=analysis, source=1, sinks=DANGEROUS))
    assert data["sinks"]["matched"] == 1
    assert data["reachable"]["items"][0]["sink"] == {"address": "0x2", "name": None}
    assert data["graph"]["named_nodes"] == 1


# ---------------------------------------------------------------------------
# core error translation (stand-in core: branches the real core cannot reach with schema-valid input)
# ---------------------------------------------------------------------------


def stand_in(monkeypatch, **replacements):
    real = plugins.import_core("call-paths", "call_paths")
    attributes = {name: value for name, value in vars(real).items() if not name.startswith("__")}
    attributes.update(replacements)
    fake = types.SimpleNamespace(**attributes)
    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": fake)
    return real


def test_core_cancellation_becomes_a_timeout(cp, monkeypatch):
    registry = cp()

    def search(*args, should_stop, **kwargs):
        while not should_stop():
            time.sleep(0.01)
        raise real.SearchCancelled("stopped")

    real = stand_in(monkeypatch, search_k_shortest=search)
    arguments = {"analysis": GRAPH, "source": "0x1000", "target": "0x4000"}
    result = registry.dispatch("call-paths.find_paths", arguments, deadline=time.monotonic() + 0.2)
    assert error_code(result) == "timeout"


def test_unrequested_core_cancellation_is_a_defect(cp, monkeypatch):
    registry = cp()

    def search(*args, **kwargs):
        raise real.SearchCancelled("stopped on its own")

    real = stand_in(monkeypatch, recursive_components=search)
    assert error_code(registry.dispatch("call-paths.find_recursive_groups", {"analysis": GRAPH})) == "internal_error"


def test_core_limit_errors_become_limit_exceeded(cp, monkeypatch):
    registry = cp()

    def graph(*args, **kwargs):
        raise real.LimitError("the graph is limited to 4000000 nodes")

    real = stand_in(monkeypatch, CallGraph=graph)
    result = registry.dispatch("call-paths.find_recursive_groups", {"analysis": GRAPH})
    assert error_code(result) == "limit_exceeded" and "4000000 nodes" in result["error"]["message"]


def test_core_search_budget_is_reported(cp, monkeypatch):
    registry = cp()
    cut = lambda *args, **kwargs: real.SearchResult(paths=(), truncated=True, reason="max_steps", steps=10)
    real = stand_in(monkeypatch, search_k_shortest=cut)
    result = registry.dispatch("call-paths.find_paths", {"analysis": GRAPH, "source": "0x1000", "target": "0x4000"})
    data = ok(result)
    assert data["exhaustive"] is False and data["paths"] == [] and data["reach"] is not None
    assert result["meta"]["truncated"] is True
    assert any("work budget (max_steps)" in item for item in result["warnings"])
    assert not any("can hide real paths" in item for item in result["warnings"])


def test_saturated_shortest_path_counts(cp, monkeypatch):
    registry = cp()
    real = stand_in(monkeypatch, shortest_path_with_count=lambda *args, **kwargs: ([0x1000, 0x3000, 0x4000], 10**18))
    data = ok(registry.dispatch("call-paths.find_paths", {"analysis": GRAPH, "source": "0x1000", "target": "0x4000"}))
    assert data["shortest"] == {"length": 2, "count": (1 << 53) - 1, "count_is_lower_bound": True}
    assert real is not None


# ---------------------------------------------------------------------------
# classify_image (raw_bytes)
# ---------------------------------------------------------------------------


def elf(e_type=2, *, ident_class=2, phdrs=(), length=None):
    """A little-endian ELF64 header with optional program headers right after it."""
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4], header[5], header[6] = ident_class, 1, 1
    struct.pack_into("<HHI", header, 16, e_type, 0x3E, 1)
    if phdrs:
        struct.pack_into("<Q", header, 32, 64)  # e_phoff
        struct.pack_into("<HH", header, 54, 56, len(phdrs))  # e_phentsize, e_phnum
    body = b"".join(struct.pack("<IIQQQQQQ", p_type, 4, 0, 0, 0, 0, 0, 0) for p_type in phdrs)
    data = bytes(header) + body
    return data if length is None else data[:length]


def macho(filetype):
    return b"\xcf\xfa\xed\xfe" + struct.pack("<iiIIII", 0x01000007, 3, filetype, 0, 0, 0) + bytes(4)


def fat(slice_offset, payload):
    header = b"\xca\xfe\xba\xbe" + struct.pack(">I", 1) + struct.pack(">iiIII", 0x01000007, 3, slice_offset, 32, 0)
    return header.ljust(slice_offset, b"\0") + payload


def pe_dll():
    data = bytearray(build_tiny_pe())
    struct.pack_into("<H", data, 0x40 + 22, 0x2022)  # Characteristics | IMAGE_FILE_DLL
    return bytes(data)


def classify(cp, tmp_path, content, name="sample.bin"):
    path = tmp_path / name
    path.write_bytes(content)
    return call(cp, "classify_image", path=str(path))


def test_classify_the_bundled_pe(cp):
    result = call(cp, "classify_image", path=TINY_PE)
    data = ok(result)
    assert data["image"] == {"format": "pe", "kind": "executable", "known": True,
                             "reason": "no IMAGE_FILE_DLL flag", "description": "PE executable"}
    assert data["global_symbols_are_exports"] is True
    assert data["file"]["name"] == "tiny_pe.bin" and data["file"]["size"] == 1024 and data["file"]["format"] == "pe"
    assert data["file"]["format_details"]["bits"] == 64
    assert result["meta"]["bytes_read"] == 1024 and result["warnings"] == []


@pytest.mark.parametrize(
    "content, image_format, kind, exports",
    [
        (pe_dll(), "pe", "library", True),
        (elf(2), "elf", "executable", False),
        (elf(1), "elf", "object", True),
        (elf(3), "elf", "library", True),
        (elf(3, phdrs=(3,)), "elf", "executable", False),  # ET_DYN with PT_INTERP and no soname: a PIE
        (elf(2, ident_class=1), "elf", "executable", False),
        (macho(2), "macho", "executable", False),
        (macho(6), "macho", "library", True),
        (fat(0x40, macho(2)), "macho", "executable", False),
    ],
)
def test_classify_synthetic_images(cp, tmp_path, content, image_format, kind, exports):
    data = ok(classify(cp, tmp_path, content))
    assert data["image"]["format"] == image_format and data["image"]["kind"] == kind
    assert data["image"]["known"] is True and data["global_symbols_are_exports"] is exports


def test_classify_an_image_of_unknown_kind(cp, tmp_path):
    result = classify(cp, tmp_path, elf(4))  # ET_CORE
    data = ok(result)
    assert data["image"] == {"format": "elf", "kind": None, "known": False, "reason": "ELF type 4",
                             "description": "ELF file of unknown type"}
    assert any("could not be decided (ELF type 4)" in item for item in result["warnings"])


@pytest.mark.parametrize(
    "content, fragment",
    [
        (elf(2, length=8), "the file ends"),  # truncated ELF header
        (macho(2)[:10], "the file ends"),  # truncated Mach-O header
        (elf(2, ident_class=9), "unsupported class 9"),
        (elf(3, phdrs=(3,), length=80), "ELF program headers"),  # program headers cut off
        (fat(0x40, b"garbage!" * 4), "no Mach-O header"),
    ],
)
def test_classify_damaged_headers(cp, tmp_path, content, fragment):
    result = classify(cp, tmp_path, content)
    assert error_code(result) == "analysis_failed" and fragment in result["error"]["message"]


@pytest.mark.parametrize(
    "content",
    [b"", b"MZ" + bytes(62), bytes(range(256)) * 4, b"#!/bin/sh\necho hi\n"],
    ids=["empty", "dos", "garbage", "script"],
)
def test_classify_refuses_other_formats(cp, tmp_path, content):
    result = classify(cp, tmp_path, content)
    assert error_code(result) == "unsupported_binary"


def test_classify_missing_file(cp, tmp_path):
    assert error_code(call(cp, "classify_image", path=str(tmp_path / "absent.exe"))) == "file_not_found"


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------


@requires_real_binaries
@pytest.mark.real_binaries
def test_classify_real_system_binaries(cp):
    found = system_binaries()
    if not found:
        pytest.skip("no system binaries on this platform")
    registry = cp(allowed_roots=tuple(sorted({os.path.dirname(path) for path in found})))
    for path in found:
        data = ok(registry.dispatch("call-paths.classify_image", {"path": path}))
        assert data["image"]["known"] is True, path
        expected = {"win32": "pe", "darwin": "macho"}.get(sys.platform, "elf")
        assert data["image"]["format"] == expected, path


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="Windows system binaries")
def test_classify_windows_binaries(cp):
    system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    registry = cp(allowed_roots=(system32,))
    for name, kind in (("notepad.exe", "executable"), ("cmd.exe", "executable"), ("kernel32.dll", "library")):
        path = os.path.join(system32, name)
        if not os.path.isfile(path):
            continue
        data = ok(registry.dispatch("call-paths.classify_image", {"path": path}))
        assert data["image"]["format"] == "pe" and data["image"]["kind"] == kind, name
        assert data["file"]["format_details"]["dll"] is (kind == "library"), name
