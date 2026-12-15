"""dataflow-labels adapter tests (need a dataflow-labels checkout: see the plugin_registry fixture).

The program models below are synthetic MLIL SSA models in the shape the plugin's own extractor builds
inside Binary Ninja; they are built in code, so no binary is involved.
"""

from __future__ import annotations

import copy
import dataclasses
import os
import time
import types

from jsonschema import Draft202012Validator
from realbin import requires_real_binaries, system_binaries

from bn_orchestrator import plugins
from bn_orchestrator.adapters import dataflow_labels as adapter
from bn_orchestrator.manifest import load_fragments

SCAN = "dataflow-labels.scan"
RULES = "dataflow-labels.parse_rules"
MAIN, HELPER = "0x401000", "0x401100"

# main: n = recv(fd, buf, 0x100, 0); r = helper(n); system(buf); printf(r)    helper(x): y = x * 2; return y
PROGRAM = {
    "functions": [{"address": MAIN, "name": "main"}, {"address": HELPER, "name": "helper", "returns": ["y#1"]}],
    "defs": [
        {"function": MAIN, "var": "n#1", "kind": "call", "operands": ["fd#0", "buf#1"], "callee": "0x9000",
         "address": "0x401004"},
        {"function": MAIN, "var": "r#1", "kind": "call", "operands": ["n#1"], "callee": HELPER, "address": "0x40100c"},
        {"function": HELPER, "var": "x#0", "kind": "param", "index": 0},
        {"function": HELPER, "var": "y#1", "kind": "assign", "operands": ["x#0"], "address": "0x401104"},
    ],
    "call_sites": [
        {"function": MAIN, "address": "0x401004", "callee": "0x9000", "callee_name": "recv",
         "args": [["fd#0"], ["buf#1"], [], []], "outputs": ["n#1"]},
        {"function": MAIN, "address": "0x401008", "callee": "0x9008", "callee_name": "system", "args": [["buf#1"]]},
        {"function": MAIN, "address": "0x40100c", "callee": HELPER, "callee_name": "helper", "args": [["n#1"]],
         "outputs": ["r#1"]},
        {"function": MAIN, "address": "0x401010", "callee": "0x9010", "callee_name": "printf", "args": [["r#1"]]},
    ],
}

CUSTOM_RULES = {
    "version": 1,
    "labels": [{"name": "user", "color": "#00ff80"}],
    "sources": [{"function": "read_input", "label": "user"}],
    "sanitizers": [{"function": "escape"}],
    "sinks": [{"function": "exec_cmd", "params": [0], "severity": "critical", "name": "command"}],
}

# a = read_input(); b = escape(a); exec_cmd(b); exec_cmd(a)
CUSTOM_PROGRAM = {
    "functions": [{"address": "0x1000", "name": "worker"}],
    "defs": [
        {"function": "0x1000", "var": "a#1", "kind": "call", "address": "0x1004"},
        {"function": "0x1000", "var": "b#1", "kind": "call", "operands": ["a#1"], "address": "0x1008"},
    ],
    "call_sites": [
        {"function": "0x1000", "address": "0x1004", "callee_name": "read_input", "outputs": ["a#1"]},
        {"function": "0x1000", "address": "0x1008", "callee_name": "escape", "args": [["a#1"]], "outputs": ["b#1"]},
        {"function": "0x1000", "address": "0x100c", "callee_name": "exec_cmd", "args": [["b#1"]]},
        {"function": "0x1000", "address": "0x1010", "callee_name": "exec_cmd", "args": [["a#1"]]},
    ],
}


def scan(plugin_registry, analysis=None, **arguments):
    arguments["analysis"] = copy.deepcopy(PROGRAM if analysis is None else analysis)
    return plugin_registry("dataflow-labels").dispatch(SCAN, arguments)


def error_of(result):
    assert result["ok"] is False and result["data"] is None
    return result["error"]


# ---------------------------------------------------------------- tool specs


def test_tool_specs_are_valid_and_match_the_manifest():
    names = {tool.name: tool for tool in adapter.TOOLS}
    assert set(names) == {SCAN, RULES}
    for tool in adapter.TOOLS:
        Draft202012Validator.check_schema(tool.input_schema)
        Draft202012Validator.check_schema(tool.data_schema)
        assert tool.data_schema["type"] == "object"
        assert tool.input_schema["additionalProperties"] is False
    assert names[SCAN].requirement == "bn_analysis" and "get_il" in names[SCAN].bn_sources
    assert "path" not in names[SCAN].input_schema["properties"]  # never reads the file
    assert names[RULES].requirement == "none" and names[RULES].bn_sources == ()
    fragment = next(item for item in load_fragments() if item["plugin_id"] == "dataflow-labels")
    assert {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]} == {
        (tool.name, tool.requirement, tool.bn_sources) for tool in adapter.TOOLS
    }


def test_missing_plugin_still_lists_the_tools(registry):
    for name, arguments in ((SCAN, {"analysis": PROGRAM}), (RULES, {})):
        assert registry.get(name) is not None
        assert error_of(registry.dispatch(name, arguments))["code"] == "plugin_unavailable"


# ---------------------------------------------------------------- scan: happy path


def test_scan_finds_the_sinks_with_traces(plugin_registry):
    result = scan(plugin_registry)
    assert result["ok"] is True, result["error"]
    assert result["warnings"] == []
    assert result["meta"]["analysis_source"] == "caller_supplied"
    assert result["meta"]["bytes_read"] == 0 and result["meta"]["truncated"] is False
    data = result["data"]
    assert data["rules"]["origin"] == "built_in" and data["rules"]["sinks"] > 0
    assert {"name": "network", "color": "red"} in data["rules"]["labels"]
    assert data["program"] == {"functions": 2, "defs": 4, "call_sites": 4, "contents": 0}
    alerts = data["alerts"]["items"]
    assert [(a["address"], a["callee_name"], a["severity"], a["rule"]["name"]) for a in alerts] == [
        ("0x401008", "system", "critical", "command execution"),
        ("0x401010", "printf", "high", "format string"),
    ]
    system, printf = alerts
    assert system["function"] == MAIN and system["function_name"] == "main" and system["kind"] == "call"
    assert system["callee"] == "0x9008" and system["rule"]["manual"] is False and "system" in system["rule"]["pattern"]
    assert system["arguments"] == [{"position": 0, "labels": ["network"]}] and system["labels"] == ["network"]
    assert system["traces"][0]["steps"][0] == {"function": MAIN, "address": "0x401004", "text": "recv argument 1 (source rule)"}
    assert system["comment"].startswith("Dataflow Labels: critical sink system (command execution): arg 0 <- network")
    steps = [step["text"] for step in printf["traces"][0]["steps"]]
    assert steps == ["recv result (source rule)", "n#1", "parameter x#0", "y#1", "returned r#1", "printf argument 0"]
    assert printf["traces"][0]["steps"][2]["function"] == HELPER  # the trace crosses into the analysed callee
    assert data["severity_counts"] == {"info": 0, "low": 0, "medium": 0, "high": 1, "critical": 1}
    variables = data["labeled_variables"]
    assert variables["total"] == 5 and variables["listed"] == 5 and variables["truncated"] is False
    assert {"function": MAIN, "variable": "n#1", "address": "0x401004", "labels": ["network"]} in variables["items"]
    assert {"function": MAIN, "variable": "buf#1", "address": None, "labels": ["network"]} in variables["items"]
    stats = data["stats"]
    assert stats["complete"] is True and stats["reason"] is None and stats["functions"] == 2
    assert stats["skipped_functions"] == [] and stats["flows_truncated"] is False
    assert data["diagnostics"] == {"unmatched_manual_sources": [], "unknown_manual_labels": []}


def test_scan_pages_the_alerts(plugin_registry):
    result = scan(plugin_registry, limit=1)
    page = result["data"]["alerts"]
    assert page["returned"] == 1 and page["total"] == 2 and page["next_offset"] == 1
    assert page["items"][0]["callee_name"] == "system" and result["meta"]["truncated"] is True
    second = scan(plugin_registry, offset=1, limit=1)["data"]["alerts"]
    assert second["items"][0]["callee_name"] == "printf" and second["next_offset"] is None


def test_scan_without_traces_and_with_unknown_calls_dropped(plugin_registry):
    result = scan(plugin_registry, traces=False, unknown_calls="drop")
    alerts = result["data"]["alerts"]["items"]
    # recv's result no longer reaches printf through the unknown-call default, but recv's buffer reaches system
    assert [alert["callee_name"] for alert in alerts] == ["system", "printf"]
    assert all(alert["traces"] == [] for alert in alerts)
    assert "[from" not in alerts[0]["comment"]


def test_custom_rules_sanitizer_and_custom_colors(plugin_registry):
    result = scan(plugin_registry, CUSTOM_PROGRAM, rules=CUSTOM_RULES)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["rules"] == {"origin": "supplied", "labels": [{"name": "user", "color": "#00ff80"}], "sources": 1,
                             "propagators": 0, "sanitizers": 1, "sinks": 1}
    alerts = data["alerts"]["items"]
    assert [alert["address"] for alert in alerts] == ["0x1010"]  # the escaped value at 0x100c is clean
    assert alerts[0]["rule"] == {"name": "command", "pattern": "exec_cmd", "manual": False}
    assert alerts[0]["callee"] is None


def test_manual_sources_and_sinks(plugin_registry):
    rules = {"version": 1, "labels": [{"name": "user"}], "sinks": []}
    result = scan(
        plugin_registry,
        CUSTOM_PROGRAM,
        rules=rules,
        manual_sources=[
            {"address": "0x1004", "label": "user"},
            {"address": "0x9999", "label": "user", "target": "arg", "index": 0},
            {"address": "0x1004", "label": "nosuch"},
        ],
        manual_sinks=[{"address": "0x1010", "params": [0], "severity": "low", "name": "checked call"},
                      {"address": "0x100c"}],
    )
    assert result["ok"] is True, result["error"]
    data = result["data"]
    alerts = data["alerts"]["items"]
    assert [(alert["address"], alert["severity"], alert["rule"]["name"], alert["rule"]["manual"]) for alert in alerts] == [
        ("0x100c", "high", "manual sink", True),
        ("0x1010", "low", "checked call", True),
    ]
    assert alerts[0]["rule"]["pattern"] is None
    assert data["diagnostics"] == {
        "unmatched_manual_sources": [{"address": "0x9999", "label": "user", "target": "arg", "index": 0}],
        "unknown_manual_labels": ["nosuch"],
    }
    assert any("matched no variable" in item for item in result["warnings"])
    assert any("labels the rules do not define" in item for item in result["warnings"])


def test_pseudo_sites_and_the_full_model(plugin_registry):
    analysis = {
        "functions": [
            {"address": "0x2000", "name": "dispatch"},
            {"address": "0x3000", "name": "fill", "varargs": 3, "returns": ["r#1"],
             "param_writes": [{"index": 0, "vars": ["<mem>#2"]}], "memory_writes": ["<mem>#2"],
             "param_contents": [{"index": 0, "var": "<content arg0>#0"}]},
        ],
        "defs": [
            {"function": "0x2000", "var": "t#1", "kind": "call", "args": [["s#0"], ["p#0"]], "callee": "0x3000",
             "index": 0, "address": "0x2004"},
            {"function": "0x2000", "var": "<mem>#1", "kind": "store", "operands": ["t#1"], "address": "0x2008"},
            {"function": "0x2000", "var": "k#1", "kind": "const", "address": "0x2010"},
            {"function": "0x2000", "var": "q#1", "kind": "phi", "operands": ["k#1", "t#1"]},
            {"function": "0x2000", "var": "v#1", "kind": "load", "operands": ["q#1", "<mem>#1"], "address": "0x2014"},
            {"function": "0x3000", "var": "a#0", "kind": "param", "index": 0},
            {"function": "0x3000", "var": "<content arg0>#0", "kind": "param", "index": 0},
            {"function": "0x3000", "var": "r#1", "kind": "assign", "operands": ["a#0"], "address": "0x3004"},
            {"function": "0x3000", "var": "<mem>#2", "kind": "store", "operands": ["a#0"], "address": "0x3008"},
        ],
        "call_sites": [
            {"function": "0x2000", "address": "0x2004", "callee": "0x3000", "callee_name": "fill",
             "args": [["s#0", "<content s>#0"], ["p#0"]], "outputs": ["t#1"], "memory_out": "<mem>#9",
             "writes": [["<w s>#1"], []]},
            {"function": "0x2000", "address": "0x2018", "kind": "indirect-call", "args": [["v#1"]]},
            {"function": "0x2000", "address": "0x201c", "kind": "store-address", "args": [["q#1"]]},
        ],
        "contents": [{"function": "0x2000", "var": "<content s>#0"}],
    }
    result = scan(plugin_registry, analysis, manual_sources=[{"address": "0x2000", "label": "argv", "target": "param"},
                                                              {"address": "0x2010", "label": "network"}])
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["program"] == {"functions": 2, "defs": 9, "call_sites": 3, "contents": 1}
    kinds = {(alert["kind"], alert["callee_name"], alert["rule"]["pattern"]) for alert in data["alerts"]["items"]}
    assert ("indirect_call", None, None) in kinds and ("store_address", None, None) in kinds
    assert data["diagnostics"]["unmatched_manual_sources"] == [
        {"address": "0x2000", "label": "argv", "target": "param", "index": None}
    ]


def test_labeled_variables_are_capped(plugin_registry):
    capped = scan(plugin_registry, max_labeled_variables=2)
    variables = capped["data"]["labeled_variables"]
    assert variables["listed"] == 2 and variables["total"] == 5 and variables["truncated"] is True
    assert capped["meta"]["truncated"] is True
    assert any("only 2 of 5 labeled variables" in item for item in capped["warnings"])
    none = scan(plugin_registry, max_labeled_variables=0)
    assert none["data"]["labeled_variables"] == {"items": [], "total": 5, "listed": 0, "truncated": False}
    assert none["meta"]["truncated"] is False


def test_unlisted_functions_are_reported(plugin_registry):
    analysis = copy.deepcopy(PROGRAM)
    analysis["functions"] = analysis["functions"][:1]  # helper's definitions remain
    result = scan(plugin_registry, analysis)
    assert result["ok"] is True
    assert any("missing from analysis.functions (0x401100)" in item for item in result["warnings"])
    assert [alert["callee_name"] for alert in result["data"]["alerts"]["items"]] == ["system", "printf"]


def test_many_unlisted_functions_are_summarized(plugin_registry):
    analysis = {
        "functions": [{"address": "0x10"}],
        "defs": [{"function": hex(0x100 + n), "var": "x#1", "kind": "const"} for n in range(7)],
    }
    result = scan(plugin_registry, analysis)
    assert any("and 2 more" in item for item in result["warnings"])


# Win32 wmain as the plugin's extractor models it: buffers filled by calls are synthetic "<x after addr>" variables.
WMAIN = "0x140001000"
ENV_BUF, DST_BUF, FILE_BUF = "<buf after 0x140001010>#0", "<dst after 0x140001030>#0", "<fbuf after 0x140001050>#0"
WIN32_PROGRAM = {
    "functions": [{"address": WMAIN, "name": "wmain"}],
    "defs": [
        {"function": WMAIN, "var": "argc#0", "kind": "param", "index": 0},
        {"function": WMAIN, "var": "argv#0", "kind": "param", "index": 1},
        {"function": WMAIN, "var": "rax#1", "kind": "call", "address": "0x140001010", "callee": "0x140003000"},
        {"function": WMAIN, "var": ENV_BUF, "kind": "call", "address": "0x140001010", "callee": "0x140003000", "index": 1},
        {"function": WMAIN, "var": DST_BUF, "kind": "call", "address": "0x140001030", "callee": "0x140003010"},
        {"function": WMAIN, "var": "h#1", "kind": "call", "address": "0x140001040", "callee": "0x140003020"},
        {"function": WMAIN, "var": FILE_BUF, "kind": "call", "address": "0x140001050", "callee": "0x140003028"},
    ],
    "call_sites": [
        {"function": WMAIN, "address": "0x140001010", "callee": "0x140003000", "callee_name": "GetEnvironmentVariableW",
         "args": [[], ["rcx_buf#0"], []], "outputs": ["rax#1"], "writes": [[], [ENV_BUF], []]},
        {"function": WMAIN, "address": "0x140001020", "callee": "0x140003008", "callee_name": "CreateProcessW",
         "args": [[], [ENV_BUF]] + [[] for _ in range(8)]},
        {"function": WMAIN, "address": "0x140001030", "callee": "0x140003010", "callee_name": "memcpy",
         "args": [["rcx_dst#0"], [ENV_BUF], []], "writes": [[DST_BUF], [], []]},
        {"function": WMAIN, "address": "0x140001038", "callee": "0x140003018", "callee_name": "WinExec", "args": [[DST_BUF], []]},
        {"function": WMAIN, "address": "0x140001040", "callee": "0x140003020", "callee_name": "CreateFileW",
         "args": [["argv#0"]] + [[] for _ in range(6)], "outputs": ["h#1"]},
        {"function": WMAIN, "address": "0x140001050", "callee": "0x140003028", "callee_name": "ReadFile",
         "args": [["h#1"], ["fb#0"], [], [], []], "writes": [[], [FILE_BUF], [], [], []]},
        {"function": WMAIN, "address": "0x140001060", "callee": "0x140003030", "callee_name": "wsprintfW",
         "args": [["out#0"], [FILE_BUF]]},
        {"function": WMAIN, "address": "0x140001070", "callee": "0x140003008", "callee_name": "CreateProcessW",
         "args": [[], ["k#0"]] + [[] for _ in range(8)]},
    ],
}


def test_realistic_win32_model_with_the_built_in_rules(plugin_registry):
    result = scan(plugin_registry, WIN32_PROGRAM)
    assert result["ok"] is True, result["error"]
    alerts = result["data"]["alerts"]["items"]
    assert [(a["address"], a["callee_name"], a["severity"], a["rule"]["name"], a["arguments"]) for a in alerts] == [
        ("0x140001020", "CreateProcessW", "critical", "command execution", [{"position": 1, "labels": ["environment"]}]),
        ("0x140001038", "WinExec", "critical", "command execution", [{"position": 0, "labels": ["environment"]}]),
        ("0x140001060", "wsprintfW", "high", "format string", [{"position": 1, "labels": ["file"]}]),
        ("0x140001040", "CreateFileW", "medium", "file path", [{"position": 0, "labels": ["argv"]}]),
    ]  # the CreateProcessW at 0x140001070 only sees clean data
    winexec = [step["text"] for step in alerts[1]["traces"][0]["steps"]]
    assert winexec == ["GetEnvironmentVariableW argument 1 (source rule)", "<buf after 0x140001010>",
                       "<dst after 0x140001030>", "WinExec argument 0"]  # through memcpy's propagator rule
    assert alerts[3]["traces"][0]["steps"][0]["text"].startswith("parameter 1 of wmain (source rule")
    assert result["data"]["severity_counts"] == {"info": 0, "low": 0, "medium": 1, "high": 1, "critical": 2}


def long_chain(length, sinks, name_length):
    """getenv -> v#0 -> ... -> v#(length-1) -> system() at ``sinks`` call sites, with long variable names."""
    name = "v" * name_length
    defs = [{"function": "0x1000", "var": f"{name}#0", "kind": "call", "address": "0x1004"}]
    defs += [{"function": "0x1000", "var": f"{name}#{n}", "kind": "assign", "operands": [f"{name}#{n - 1}"],
              "address": hex(0x2000 + n)} for n in range(1, length)]
    sites = [{"function": "0x1000", "address": "0x1004", "callee_name": "getenv", "outputs": [f"{name}#0"]}]
    sites += [{"function": "0x1000", "address": hex(0x100000 + n), "callee_name": "system",
               "args": [[f"{name}#{length - 1}"]]} for n in range(sinks)]
    return {"functions": [{"address": "0x1000", "name": "main"}], "defs": defs, "call_sites": sites}


def test_pages_are_shortened_to_the_response_size_limit(plugin_registry):
    registry = plugin_registry("dataflow-labels", max_response_bytes=256 * 1024)
    analysis = long_chain(70, 40, 300)
    result = registry.dispatch(SCAN, {"analysis": analysis, "limit": 500, "max_labeled_variables": 0})
    assert result["ok"] is True, result["error"]
    page = result["data"]["alerts"]
    assert page["total"] == 40 and 1 <= page["returned"] < 40 and page["truncated"] is True
    assert page["next_offset"] == page["returned"] and result["meta"]["truncated"] is True
    assert any("alert page was shortened" in item for item in result["warnings"])
    following = registry.dispatch(SCAN, {"analysis": analysis, "limit": 500, "max_labeled_variables": 0,
                                         "offset": page["next_offset"]})
    assert following["ok"] is True and following["data"]["alerts"]["offset"] == page["returned"]
    variables = registry.dispatch(SCAN, {"analysis": long_chain(1200, 1, 1000), "max_labeled_variables": 1000})
    assert variables["ok"] is True, variables["error"]
    listed = variables["data"]["labeled_variables"]
    assert 1 <= listed["listed"] < 1000 and listed["total"] == 1200 and listed["truncated"] is True
    assert len(listed["items"]) == listed["listed"]
    assert any("to stay within the server's response size limit" in item for item in variables["warnings"])


def test_a_lone_alert_larger_than_the_response_limit_is_shortened(plugin_registry):
    """One alert whose arguments alone exceed the smallest response limit still answers with data."""
    registry = plugin_registry("dataflow-labels", max_response_bytes=64 * 1024)
    labels = [f"label {n:02d} " + "x" * 52 for n in range(16)]
    rules = {"version": 1, "labels": [{"name": name} for name in labels], "sinks": []}
    analysis = {
        "functions": [{"address": "0x1000", "name": "main"}],
        "defs": [{"function": "0x1000", "var": "x#1", "kind": "const", "address": "0x1004"}],
        "call_sites": [{"function": "0x1000", "address": "0x1008", "callee_name": "sink", "args": [["x#1"]] * 96}],
    }
    result = registry.dispatch(SCAN, {
        "analysis": analysis,
        "rules": rules,
        "manual_sources": [{"address": "0x1004", "label": name} for name in labels],
        "manual_sinks": [{"address": "0x1008"}],
        "max_labeled_variables": 0,
    })
    assert result["ok"] is True, result["error"]
    page = result["data"]["alerts"]
    assert page["total"] == 1 and page["returned"] == 1
    alert = page["items"][0]
    assert alert["address"] == "0x1008" and alert["rule"]["manual"] is True
    assert 1 <= len(alert["arguments"]) < 96 and alert["traces"] == []
    assert result["meta"]["truncated"] is True
    assert any("0x1008 alone exceeds the server's response size limit" in item for item in result["warnings"])


def test_diagnostics_are_bounded_by_the_response_limit(plugin_registry):
    """A thousand unmatched manual sources no longer push a small response over its limit."""
    registry = plugin_registry("dataflow-labels", max_response_bytes=64 * 1024)
    labels = [f"{n}" + "y" * 63 for n in range(4)]
    rules = {"version": 1, "labels": [{"name": name} for name in labels], "sinks": []}
    sources = [{"address": hex(0x900000 + n), "label": labels[n % 4]} for n in range(adapter.MAX_MANUAL)]
    result = registry.dispatch(SCAN, {"analysis": PROGRAM, "rules": rules, "manual_sources": sources})
    assert result["ok"] is True, result["error"]
    unmatched = result["data"]["diagnostics"]["unmatched_manual_sources"]
    assert 1 <= len(unmatched) < adapter.MAX_MANUAL
    assert unmatched[0] == {"address": "0x900000", "label": labels[0], "target": "defs", "index": None}
    assert result["meta"]["truncated"] is True
    assert any(f"{adapter.MAX_MANUAL} manual source(s) matched no variable" in item for item in result["warnings"])
    assert any(f"only {len(unmatched)} of {adapter.MAX_MANUAL} unmatched manual sources" in item
               for item in result["warnings"])


def test_building_the_model_checks_for_cancellation_per_variable(plugin_registry):
    """Variables carried by few items (here the returns of three functions) still reach a cancellation check."""
    from bn_orchestrator.adapters.base import CallContext
    from bn_orchestrator.errors import CallCancelledError

    plugin_registry("dataflow-labels")  # skips without a dataflow-labels checkout
    core = {name: plugins.import_core("dataflow-labels", "dataflow_labels", name) for name in ("errors", "models")}
    analysis = {
        "functions": [{"address": hex(0x1000 * (n + 1)), "returns": [f"r{index}#1" for index in range(adapter.MAX_OPERANDS)]}
                      for n in range(3)],
        "defs": [],
    }
    ctx = CallContext(SCAN, "bn_analysis")
    adapter._build_program(core, analysis, ctx)  # not cancelled: the model builds
    ctx.cancel_event.set()
    try:
        adapter._build_program(core, analysis, ctx)
    except CallCancelledError:
        pass
    else:
        raise AssertionError("building 12288 variables never checked for cancellation")


def test_offset_is_bounded(plugin_registry):
    error = error_of(scan(plugin_registry, offset=10**18))
    assert error["code"] == "invalid_input" and "offset" in error["message"]
    result = scan(plugin_registry, offset=adapter.MAX_OFFSET)
    assert result["ok"] is True and result["data"]["alerts"]["items"] == []


# ---------------------------------------------------------------- scan: empty and truncated input


def test_empty_input(plugin_registry):
    assert error_of(scan(plugin_registry, {"functions": [], "defs": []}))["code"] == "invalid_input"
    result = scan(plugin_registry, {"functions": [{"address": MAIN, "name": "main"}], "defs": []})
    assert result["ok"] is True, result["error"]
    assert result["data"]["alerts"]["total"] == 0 and result["data"]["labeled_variables"]["total"] == 0
    assert any("no source labeled anything" in item for item in result["warnings"])
    assert any("no labeled data reaches a sink in the supplied data" in item for item in result["warnings"])


def test_truncated_input(plugin_registry):
    analysis = {"functions": PROGRAM["functions"]}  # the defs were cut off
    error = error_of(scan(plugin_registry, analysis))
    assert error["code"] == "invalid_input" and "defs" in error["message"]
    partial = copy.deepcopy(PROGRAM)
    partial["call_sites"] = partial["call_sites"][:2]  # the program model stops after system()
    result = scan(plugin_registry, partial)
    assert [alert["callee_name"] for alert in result["data"]["alerts"]["items"]] == ["system"]


def test_budget_cut_marks_the_result_truncated(plugin_registry):
    result = scan(plugin_registry, max_iterations=1, max_contexts=1, max_variables=1000)
    assert result["ok"] is True
    assert result["data"]["stats"]["complete"] is False and result["data"]["stats"]["reason"] == "max_iterations"
    assert result["meta"]["truncated"] is True
    assert any("stopped early (max_iterations)" in item for item in result["warnings"])


# ---------------------------------------------------------------- scan: garbage input


def test_garbage_shapes_are_rejected_by_the_schema(plugin_registry):
    for analysis in (
        {"functions": [{"address": "main"}], "defs": []},
        {"functions": [{"address": MAIN}], "defs": [{"function": MAIN, "var": "novers", "kind": "assign"}]},
        {"functions": [{"address": MAIN}], "defs": [{"function": MAIN, "var": "x#1", "kind": "jump"}]},
        {"functions": [{"address": MAIN}], "defs": [], "il": "garbage"},
        "MZ\x90\x00garbage",
    ):
        error = error_of(scan(plugin_registry, analysis))
        assert error["code"] == "invalid_input", analysis
    error = error_of(scan(plugin_registry, path="C:/Windows/System32/notepad.exe"))
    assert error["code"] == "invalid_input"


def bad_model(plugin_registry, **changes):
    analysis = copy.deepcopy(PROGRAM)
    for key, value in changes.items():
        analysis[key] = value
    return error_of(scan(plugin_registry, analysis))


def test_inconsistent_models_are_invalid_input_with_a_path(plugin_registry):
    cases = [
        ({"defs": [{"function": MAIN, "var": "x#1", "kind": "param"}]},
         "$.analysis.defs[0]: param definition of x#1 needs its parameter index"),
        ({"defs": [{"function": MAIN, "var": "x#1", "kind": "const", "operands": ["y#0"]}]},
         "$.analysis.defs[0]: const definition of x#1 cannot have operands"),
        ({"defs": [{"function": MAIN, "var": "x#1", "kind": "assign"}, {"function": MAIN, "var": "x#1", "kind": "phi"}]},
         "$.analysis.defs[1]: x#1 of function 0x401000 is defined twice"),
        ({"defs": [{"function": MAIN, "var": "x\u0001#1", "kind": "assign"}]}, "$.analysis.defs[0].var"),
        ({"defs": [{"function": MAIN, "var": "x#99999999999999999999", "kind": "assign"}]}, "$.analysis.defs[0].var"),
        ({"defs": [{"function": MAIN, "var": "x#1\n", "kind": "assign"}]},  # passes the schema pattern's $
         "$.analysis.defs[0].var: 'x#1\\n' is not an SSA variable"),
        ({"functions": [{"address": MAIN}, {"address": "4198400"}]},
         "$.analysis.functions[1]: the function 0x401000 is listed twice"),
        ({"call_sites": [{"function": MAIN, "address": "0x1", "kind": "indirect-jump", "outputs": ["x#1"]}]},
         "$.analysis.call_sites[0]: an indirect-jump site has no callee"),
        ({"call_sites": [{"function": MAIN, "address": "0x1", "args": [["a#0"]], "writes": [[], []]}]},
         "$.analysis.call_sites[0]: the call at 0x1 has 1 arguments but 2 written-memory entries"),
        ({"call_sites": [{"function": MAIN, "address": "0x1", "callee_name": "bad\nname"}]},
         "$.analysis.call_sites[0]: CallSite.callee_name contains control characters"),
        ({"functions": [{"address": MAIN, "param_contents": [{"index": 0, "var": "a#0"}, {"index": 0, "var": "b#0"}]}]},
         "$.analysis.functions[0]: parameter 0 of function 0x401000 has a bad content variable"),
        ({"contents": [{"function": MAIN, "var": "\u0007#0"}]}, "$.analysis.contents[0].var"),
    ]
    for changes, expected in cases:
        error = bad_model(plugin_registry, **changes)
        assert error["code"] == "invalid_input" and expected in error["message"], (changes, error)


def test_invalid_rules_and_manual_entries(plugin_registry):
    cases = [
        ({"rules": {"labels": []}}, "the rules document is invalid: $.rules: missing key 'version'"),
        ({"rules": {"version": 1.0}}, "$.rules.version: expected an integer"),
        ({"rules": {"version": 1, "sources": [{"function": "f", "label": "undefined"}]}}, "undefined label"),
        ({"rules": {"version": 1, "sinks": [{"function": "f", "severity": "apocalyptic"}]}}, "unknown severity"),
        ({"manual_sources": [{"address": "0x1", "label": "network", "target": "arg"}]},
         "$.manual_sources[0]: an 'arg' manual source needs the argument index"),
        ({"manual_sources": [{"address": "0x1", "label": "-bad-"}]}, "$.manual_sources[0]: manual source label"),
        ({"manual_sinks": [{"address": "0x1", "name": "a\u0002"}]}, "$.manual_sinks[0]: manual sink name"),
    ]
    for arguments, expected in cases:
        error = error_of(scan(plugin_registry, **arguments))
        assert error["code"] == "invalid_input" and expected in error["message"], (arguments, error)


# ---------------------------------------------------------------- scan: defensive branches (stand-in core)


def with_stand_in(monkeypatch, analyze):
    real_import = plugins.import_core
    real = real_import("dataflow-labels", "dataflow_labels", "analysis")
    stand_in = types.SimpleNamespace(
        analyze=lambda *args, **kwargs: analyze(real, *args, **kwargs),
        comment_for_alerts=real.comment_for_alerts,
        labeled_variables=real.labeled_variables,
    )

    def import_core(plugin_id, pkg, module=""):
        return stand_in if module == "analysis" else real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", import_core)


def test_core_cancellation_becomes_a_timeout(plugin_registry, monkeypatch):
    registry = plugin_registry("dataflow-labels")

    def analyze(real, *args, cancel, **kwargs):
        while not cancel():
            time.sleep(0.01)
        return real.analyze(*args, cancel=cancel, **kwargs)

    with_stand_in(monkeypatch, analyze)
    result = registry.dispatch(SCAN, {"analysis": PROGRAM}, deadline=time.monotonic() + 0.5)
    assert error_of(result)["code"] == "timeout"


def test_a_spurious_cancellation_is_an_internal_error(plugin_registry, monkeypatch):
    registry = plugin_registry("dataflow-labels")
    with_stand_in(monkeypatch, lambda real, *args, cancel, **kwargs: real.analyze(*args, cancel=lambda: True, **kwargs))
    assert error_of(registry.dispatch(SCAN, {"analysis": PROGRAM}))["code"] == "internal_error"


def test_core_rejections_during_propagation_become_input_errors(plugin_registry, monkeypatch):
    registry = plugin_registry("dataflow-labels")
    errors = plugins.import_core("dataflow-labels", "dataflow_labels", "errors")

    def analyze(real, *args, **kwargs):
        raise errors.ModelError("too many labels")

    with_stand_in(monkeypatch, analyze)
    error = error_of(registry.dispatch(SCAN, {"analysis": PROGRAM}))
    assert error == {"code": "invalid_input", "message": "the supplied analysis cannot be propagated: too many labels"}


def test_core_limits_are_surfaced(plugin_registry, monkeypatch):
    registry = plugin_registry("dataflow-labels")

    def analyze(real, *args, **kwargs):
        result = real.analyze(*args, **kwargs)
        seeds = dataclasses.replace(result.seeds, flows_truncated=True)
        stats = dataclasses.replace(result.stats, skipped_functions=tuple(range(0x1000, 0x1000 + 150)))
        return dataclasses.replace(result, seeds=seeds, stats=stats, alerts=result.alerts * 2501)

    with_stand_in(monkeypatch, analyze)
    result = registry.dispatch(SCAN, {"analysis": PROGRAM, "limit": 2})
    assert result["ok"] is True, result["error"]
    assert result["data"]["alerts"]["total"] == 5002
    assert len(result["data"]["stats"]["skipped_functions"]) == 100
    assert result["data"]["stats"]["flows_truncated"] is True and result["meta"]["truncated"] is True
    warnings = " ".join(result["warnings"])
    assert "more flow edges" in warnings and "150 functions were skipped" in warnings
    assert "only the first 5000 alerts" in warnings


# ---------------------------------------------------------------- parse_rules


def test_parse_rules_returns_the_built_in_rules(plugin_registry):
    result = plugin_registry("dataflow-labels").dispatch(RULES, {})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["origin"] == "built_in" and data["counts"]["labels"] == 5 and data["counts"]["sinks"] > 20
    assert data["document"]["format"] == "dataflow-labels-rules" and data["document"]["version"] == 1
    assert any(sink["name"] == "command execution" for sink in data["document"]["sinks"])
    assert result["meta"]["truncated"] is False and "analysis_source" not in result["meta"]


def test_parse_rules_round_trips_into_scan(plugin_registry):
    registry = plugin_registry("dataflow-labels")
    parsed = registry.dispatch(RULES, {"rules": CUSTOM_RULES})
    assert parsed["data"]["origin"] == "supplied"
    assert parsed["data"]["counts"] == {"labels": 1, "sources": 1, "propagators": 0, "sanitizers": 1, "sinks": 1}
    document = parsed["data"]["document"]
    assert document["sanitizers"] == [{"function": "escape", "labels": [], "return": True, "args": []}]
    again = registry.dispatch(RULES, {"rules": document})
    assert again["data"]["document"] == document
    result = registry.dispatch(SCAN, {"analysis": CUSTOM_PROGRAM, "rules": document})
    assert [alert["address"] for alert in result["data"]["alerts"]["items"]] == ["0x1010"]


def test_parse_rules_rejects_garbage(plugin_registry):
    registry = plugin_registry("dataflow-labels")
    for rules in ({}, {"version": 2}, {"version": 1, "format": "something-else"}, {"version": 1, "labels": "x"}):
        error = error_of(registry.dispatch(RULES, {"rules": rules}))
        assert error["code"] == "invalid_input" and "the rules document is invalid" in error["message"], rules
    assert error_of(registry.dispatch(RULES, {"rules": "not an object"}))["code"] == "invalid_input"


# ---------------------------------------------------------------- real binaries (opt-in)


@requires_real_binaries
def test_a_real_binary_is_never_read_or_turned_into_il(plugin_registry):
    """Handing the bn_analysis tool a real executable is refused before anything is read."""
    for path in system_binaries():
        registry = plugin_registry("dataflow-labels", allowed_roots=(os.path.dirname(path),))
        result = registry.dispatch(SCAN, {"analysis": PROGRAM, "path": path})
        assert result["error"]["code"] == "invalid_input" and result["meta"]["bytes_read"] == 0
