"""double-fetch-userbuffer adapter tests (need a double-fetch-userbuffer checkout: see the plugin_registry fixture).

The analysis facts below are synthetic records in the shape the plugin's bn_adapter builds from Binary Ninja
(SSA def/use, memory base+offset reads, guard dominance, sink classification, base-pointer origin); they are
built in code, so no binary is involved.
"""

from __future__ import annotations

import copy
import json
import os
import types

from jsonschema import Draft202012Validator

from bn_orchestrator import plugins
from bn_orchestrator.adapters import double_fetch_userbuffer as adapter

SCAN = "double-fetch-userbuffer.scan"
CLASSIFY = "double-fetch-userbuffer.classify_carriers"
LIST = "double-fetch-userbuffer.list_carriers"

MANIFEST = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "bn_orchestrator", "manifest", "double-fetch-userbuffer.json",
)

# Two independent validate-then-reopen triples:
#   ubuf: v1 validated (guard on v1 dominates v2), v2 re-read feeds an open sink; user origin, Type3 carrier.
#   kbuf: k1 validated (guard on k1 dominates k2), k2 re-read feeds a length sink; kernel origin.
PROGRAM = {
    "mem_accesses": [
        {"node": "v1", "base": "ubuf", "offset": 0},
        {"node": "v2", "base": "ubuf", "offset": 0},
        {"node": "k1", "base": "kbuf", "offset": 0},
        {"node": "k2", "base": "kbuf", "offset": 0},
    ],
    "guards": [
        {"on_node": "v1", "dominates": ["v2"]},
        {"on_node": "k1", "dominates": ["k2"]},
    ],
    "sinks": [
        {"node": "v2", "kind": "open"},
        {"node": "k2", "kind": "length"},
    ],
    "base_origins": [
        {"base": "ubuf", "origin": "user", "carrier": "type3"},
        {"base": "kbuf", "origin": "kernel"},
    ],
}


def scan(plugin_registry, analysis=None, **arguments):
    arguments["analysis"] = copy.deepcopy(PROGRAM if analysis is None else analysis)
    return plugin_registry("double-fetch-userbuffer").dispatch(SCAN, arguments)


def error_of(result):
    assert result["ok"] is False and result["data"] is None
    return result["error"]


# ---------------------------------------------------------------- tool specs / manifest


def test_tool_specs_are_valid_and_match_the_manifest():
    names = {tool.name: tool for tool in adapter.TOOLS}
    assert set(names) == {SCAN, CLASSIFY, LIST}
    for tool in adapter.TOOLS:
        Draft202012Validator.check_schema(tool.input_schema)
        Draft202012Validator.check_schema(tool.data_schema)
        assert tool.data_schema["type"] == "object"
        assert tool.input_schema["additionalProperties"] is False
    assert names[SCAN].requirement == "bn_analysis" and "get_il" in names[SCAN].bn_sources
    assert "path" not in names[SCAN].input_schema["properties"]  # never reads the file
    assert names[CLASSIFY].requirement == "none" and names[CLASSIFY].bn_sources == ()
    assert names[LIST].requirement == "none" and names[LIST].bn_sources == ()
    # The fragment is read directly (it is a local-only, unpublished plugin, so source.ref is empty).
    with open(MANIFEST, encoding="utf-8") as handle:
        fragment = json.load(handle)
    assert fragment["plugin_id"] == "double-fetch-userbuffer" and fragment["package"] == "double_fetch_userbuffer"
    assert fragment["source"] == {"repo": "y637F9QQ2x/double-fetch-userbuffer", "ref": "main"}
    assert "local-only" in fragment["note"]
    assert {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]} == {
        (tool.name, tool.requirement, tool.bn_sources) for tool in adapter.TOOLS
    }


def test_missing_plugin_still_lists_the_tools(registry):
    for name, arguments in ((SCAN, {"analysis": PROGRAM}), (CLASSIFY, {"tags": ["type3"]}), (LIST, {})):
        assert registry.get(name) is not None
        assert error_of(registry.dispatch(name, arguments))["code"] == "plugin_unavailable"


# ---------------------------------------------------------------- scan: happy path


def test_scan_finds_and_ranks_the_triples(plugin_registry):
    result = scan(plugin_registry)
    assert result["ok"] is True, result["error"]
    assert result["warnings"] == []
    assert result["meta"]["analysis_source"] == "caller_supplied"
    assert result["meta"]["bytes_read"] == 0 and result["meta"]["truncated"] is False
    data = result["data"]
    assert data["function"] == {"name": None, "address": None}
    assert data["address_classes"] == 2 and data["truncated"] is False and data["notes"] == []
    findings = data["findings"]["items"]
    assert [(f["base"], f["origin"], f["rank"], f["user_mapped"]) for f in findings] == [
        ("ubuf", "user", 3, True),
        ("kbuf", "kernel", 0, False),
    ]
    user = findings[0]
    assert user["offset"] == 0 and user["validate_node"] == "v1" and user["use_node"] == "v2"
    assert user["guard_on_node"] == "v1" and user["sink_node"] == "v2" and user["sink_kind"] == "open"
    assert user["rank_label"] == "user buffer, user-mutable carrier"
    assert user["carrier"] == {"tag": "type3", "name": "type3-input-buffer",
                               "description": "Type3InputBuffer (METHOD_NEITHER user pointer)", "user_mutable": True}
    kernel = findings[1]
    assert kernel["carrier"]["name"] == "unknown" and kernel["carrier"]["user_mutable"] is None
    assert kernel["rank_label"] == "non-user base (likely safe)"


def test_scan_pages_the_findings(plugin_registry):
    result = scan(plugin_registry, limit=1)
    page = result["data"]["findings"]
    assert page["returned"] == 1 and page["total"] == 2 and page["next_offset"] == 1
    assert page["items"][0]["base"] == "ubuf" and result["meta"]["truncated"] is True
    second = scan(plugin_registry, offset=1, limit=1)["data"]["findings"]
    assert second["items"][0]["base"] == "kbuf" and second["next_offset"] is None


def test_scan_echoes_the_function_label(plugin_registry):
    analysis = copy.deepcopy(PROGRAM)
    analysis["function"] = {"name": "HsmpOpCreatePlaceholders", "address": "0x1400010a0"}
    data = scan(plugin_registry, analysis)["data"]
    assert data["function"] == {"name": "HsmpOpCreatePlaceholders", "address": "0x1400010a0"}


def test_scan_takes_the_carrier_from_the_carriers_list(plugin_registry):
    analysis = copy.deepcopy(PROGRAM)
    analysis["base_origins"] = [{"base": "ubuf", "origin": "user"}, {"base": "kbuf", "origin": "kernel"}]
    analysis["carriers"] = [{"base": "ubuf", "carrier": "mmmaplockedpages"}]
    findings = scan(plugin_registry, analysis)["data"]["findings"]["items"]
    user = next(f for f in findings if f["base"] == "ubuf")
    assert user["carrier"]["name"] == "mdl-mapped" and user["carrier"]["user_mutable"] is True and user["rank"] == 3


# ---------------------------------------------------------------- scan: honest empty answers


def test_scan_without_memory_accesses_is_honest(plugin_registry):
    result = scan(plugin_registry, {"mem_accesses": []})
    assert result["ok"] is True, result["error"]
    assert result["data"]["findings"]["items"] == [] and result["data"]["address_classes"] == 0
    assert any("nothing was analysed" in item for item in result["warnings"])


def test_scan_with_a_single_read_warns_no_double_read(plugin_registry):
    result = scan(plugin_registry, {"mem_accesses": [{"node": "a", "base": "b", "offset": 0}]})
    assert result["ok"] is True and result["data"]["findings"]["items"] == []
    assert any("no address was read twice" in item for item in result["warnings"])


def test_scan_with_two_reads_but_no_triple_warns(plugin_registry):
    analysis = {"mem_accesses": [{"node": "r1", "base": "p", "offset": 8}, {"node": "r2", "base": "p", "offset": 8}]}
    result = scan(plugin_registry, analysis)
    assert result["ok"] is True and result["data"]["findings"]["items"] == []
    assert result["data"]["address_classes"] == 1
    assert any("no validate-then-reopen triple was found" in item for item in result["warnings"])


def test_scan_reports_a_work_cap_as_truncated(plugin_registry):
    # More than the core's per-class pair cap (4096): 65 distinct reads of one address make 65*64 = 4160 pairs.
    analysis = {"mem_accesses": [{"node": f"n{i}", "base": "u", "offset": 0} for i in range(65)]}
    result = scan(plugin_registry, analysis)
    assert result["ok"] is True, result["error"]
    assert result["data"]["truncated"] is True and result["meta"]["truncated"] is True
    assert any("read pairs" in note for note in result["data"]["notes"])
    assert any("work or output cap" in item for item in result["warnings"])


# ---------------------------------------------------------------- scan: bad input


def test_duplicate_base_origin_is_invalid_input(plugin_registry):
    analysis = copy.deepcopy(PROGRAM)
    analysis["base_origins"] = [{"base": "ubuf", "origin": "user"}, {"base": "ubuf", "origin": "kernel"}]
    error = error_of(scan(plugin_registry, analysis))
    assert error["code"] == "invalid_input" and "base_origins[1]" in error["message"]


def test_duplicate_carrier_is_invalid_input(plugin_registry):
    analysis = copy.deepcopy(PROGRAM)
    analysis["carriers"] = [{"base": "ubuf", "carrier": "type3"}, {"base": "ubuf", "carrier": "mdl"}]
    error = error_of(scan(plugin_registry, analysis))
    assert error["code"] == "invalid_input" and "carriers[1]" in error["message"]


def test_garbage_shapes_are_rejected_by_the_schema(plugin_registry):
    registry = plugin_registry("double-fetch-userbuffer")
    for analysis in (
        {"mem_accesses": [{"node": "a"}]},  # a memory access needs a base
        {"mem_accesses": [{"node": "a", "base": "b", "offset": "x"}]},  # offset must be an integer
        {"mem_accesses": [{"node": "a", "base": "b"}], "base_origins": [{"base": "b", "origin": "guest"}]},
        {"guards": [{"on_node": "x"}]},  # mem_accesses is required
    ):
        assert error_of(registry.dispatch(SCAN, {"analysis": analysis}))["code"] == "invalid_input", analysis


def test_offset_is_bounded(plugin_registry):
    error = error_of(scan(plugin_registry, {"mem_accesses": []}, offset=10 ** 18))
    assert error["code"] == "invalid_input" and "offset" in error["message"]


# ---------------------------------------------------------------- scan: defensive branch (stand-in core)


def test_core_parse_error_becomes_input_error(plugin_registry, monkeypatch):
    registry = plugin_registry("double-fetch-userbuffer")
    real = plugins.import_core("double-fetch-userbuffer", "double_fetch_userbuffer")

    def analyze_function(_record):
        raise real.ParseError("offset out of range", "mem_accesses[0].offset")

    stand_in = types.SimpleNamespace(analyze_function=analyze_function, ParseError=real.ParseError)
    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": stand_in)
    error = error_of(registry.dispatch(SCAN, {"analysis": PROGRAM}))
    assert error == {"code": "invalid_input",
                     "message": "the supplied analysis is inconsistent: mem_accesses[0].offset: offset out of range"}


# ---------------------------------------------------------------- classify_carriers


def test_classify_carriers(plugin_registry):
    result = plugin_registry("double-fetch-userbuffer").dispatch(
        CLASSIFY, {"tags": ["type3", "mmmaplockedpages", "systembuffer", "nosuch", ""]}
    )
    assert result["ok"] is True, result["error"]
    by_input = {item["input"]: item for item in result["data"]["carriers"]}
    assert by_input["type3"]["name"] == "type3-input-buffer" and by_input["type3"]["user_mutable"] is True
    assert by_input["type3"]["recognized"] is True
    assert by_input["mmmaplockedpages"]["name"] == "mdl-mapped" and by_input["mmmaplockedpages"]["user_mutable"] is True
    assert by_input["systembuffer"]["name"] == "system-buffer" and by_input["systembuffer"]["user_mutable"] is False
    assert by_input["nosuch"]["name"] == "unknown" and by_input["nosuch"]["recognized"] is False
    assert by_input["nosuch"]["user_mutable"] is None
    assert by_input[""]["name"] == "unknown" and by_input[""]["recognized"] is False


def test_classify_carriers_requires_a_tag(plugin_registry):
    error = error_of(plugin_registry("double-fetch-userbuffer").dispatch(CLASSIFY, {"tags": []}))
    assert error["code"] == "invalid_input"


# ---------------------------------------------------------------- list_carriers


def test_list_carriers(plugin_registry):
    result = plugin_registry("double-fetch-userbuffer").dispatch(LIST, {})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    by_name = {item["name"]: item for item in data["carriers"]}
    assert {"type3-input-buffer", "irp-user-buffer", "alpc-view", "mdl-mapped", "minifilter-name-info",
            "system-buffer", "private-copy"} <= set(by_name)
    assert by_name["type3-input-buffer"]["user_mutable"] is True and "type3" in by_name["type3-input-buffer"]["aliases"]
    assert by_name["system-buffer"]["user_mutable"] is False
    assert by_name["private-copy"]["user_mutable"] is False
    assert [band["rank"] for band in data["ranks"]] == [3, 2, 1, 0]
    assert data["ranks"][0]["label"] == "user buffer, user-mutable carrier"
