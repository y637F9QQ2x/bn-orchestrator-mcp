"""boilerplate-hider adapter tests (need a boilerplate-hider checkout: see the plugin_registry fixture).

Every input is a bundled synthetic fixture built in this file: HLIL statements in the notation Binary Ninja
uses (the plugin's own known-answer vectors use the same spellings) and HLIL text in the exact layout the
Binary Ninja MCP server's bn_decompile (il=hlil, render=ast) returns -- address column, four-space
indentation, blank separator lines, wrapped lines, out-dented labels.
"""

from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

import realbin
from bn_orchestrator import plugins
from bn_orchestrator.adapters import base
from bn_orchestrator.adapters import boilerplate_hider as adapter
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.manifest import load_fragments

FIND = "boilerplate-hider.find_boilerplate"
SCAN = "boilerplate-hider.scan"
PATTERNS = "boilerplate-hider.list_patterns"

#: GCC -fstack-protector on Linux x86-64, value-returning function: the canary check is folded.
#: (The plugin's synthetic vector "linux x86-64, value-returning function": hidden {0, 1, 3, 5, 6}, unwrapped {3}.)
GCC_STATEMENTS = [
    {"depth": 0, "kind": "HLIL_VAR_DECLARE", "text": "void* fsbase"},
    {"depth": 0, "kind": "HLIL_VAR_INIT", "text": "int64_t rax = *(fsbase + 0x28)", "address": "0x401126"},
    {"depth": 0, "kind": "HLIL_VAR_INIT", "text": "int32_t result = strcmp(arg1, &data_402010)",
     "refs": ["strcmp", "data_402010"], "address": 4198700},
    {"depth": 0, "kind": "HLIL_IF", "text": "if (rax == *(fsbase + 0x28))", "address": "4198720"},
    {"depth": 1, "kind": "HLIL_RET", "text": "return result"},
    {"depth": 0, "kind": "HLIL_CALL", "text": "__stack_chk_fail()", "refs": ["__stack_chk_fail"]},
    {"depth": 0, "kind": "HLIL_NORET", "text": "noreturn"},
]

#: MSVC /GS on Windows x64, as bn_decompile renders it: a call wrapped one level deeper, a condition wrapped
#: two levels deeper, a do/while loop, an else, and a label Binary Ninja draws one level out of its block.
MSVC_HLIL_TEXT = "\n".join(
    [
        "140001010  void var_38",
        "140001010  int64_t rax_1 = __security_cookie ^ &var_38",
        "140001024  int32_t result",
        "140001024  ",
        "14000102a  if (arg1 == 0)",
        "14000102c      result = 0x57",
        "14000102a  else",
        "140001031      int64_t i = -1",
        "140001031      ",
        "140001040      do",
        "140001038          i += 1",
        "140001040      while (*(arg1 + i) != 0)",
        "140001040      ",
        "140001048      if (i u> 0x100",
        "140001048              || CheckName(arg1) == 0)",
        "14000104e          goto label_140001070",
        "140001050      result = CopyName(",
        "140001050          arg1, i)",
        "140001058      if (result s< 0)",
        "140001070      label_140001070:",
        "140001070          result = 0x57",
        "140001070  ",
        "14000107a  __security_check_cookie(rax_1 ^ &var_38)",
        "140001085  return result",
    ]
)


def find(registry, analysis, **arguments):
    return registry.dispatch(FIND, dict(arguments, analysis=analysis))


@pytest.fixture
def hider(plugin_registry):
    return plugin_registry("boilerplate-hider")


@pytest.fixture
def core(hider):
    """The real core modules (the registry above configured the plugin roots)."""
    names = ("models", "engine", "recognizers", "report", "names", "errors")
    return {name: plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, name) for name in names}


# ---------------------------------------------------------------------------
# ToolSpecs, manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    specs = {spec.name: spec for spec in adapter.TOOLS}
    assert sorted(specs) == sorted([FIND, SCAN, PATTERNS])
    for spec in adapter.TOOLS:
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.input_schema["additionalProperties"] is False
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        assert len(spec.name) <= 40
    assert specs[FIND].requirement == specs[SCAN].requirement == base.BN_ANALYSIS
    assert specs[PATTERNS].requirement == base.NONE
    assert specs[FIND].bn_sources == ("bn_decompile", "get_il", "bn_functions", "bn_binary_info")
    analysis = specs[FIND].input_schema["properties"]["analysis"]
    assert set(analysis["properties"]) == {"function", "platform", "view_type", "statements", "hlil_text"}
    assert adapter.ALL_PATTERNS[:4] == adapter.DEFAULT_PATTERNS


def test_manifest_lists_exactly_the_tools():
    fragment = {item["plugin_id"]: item for item in load_fragments()}["boilerplate-hider"]
    assert fragment["package"] == adapter.PACKAGE
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}


def test_pattern_constants_match_the_core(core):
    recognizers = core["recognizers"]
    assert adapter.ALL_PATTERNS == recognizers.ALL_PATTERNS
    assert adapter.DEFAULT_PATTERNS == recognizers.BUILTIN_PATTERNS
    assert adapter.MAX_NOTES == core["engine"].MAX_NOTES
    assert adapter.MAX_DEPTH == core["models"].MAX_DEPTH
    assert adapter.MAX_TARGET_CHARS == core["names"].MAX_TARGET_CHARS


def test_missing_plugin_still_lists_the_tools(registry):
    assert all(registry.get(spec.name) is not None for spec in adapter.TOOLS)
    calls = [
        (FIND, {"analysis": {"statements": GCC_STATEMENTS}}),
        (SCAN, {"analysis": {"functions": [{"address": 1, "statements": GCC_STATEMENTS}]}}),
        (PATTERNS, {}),
    ]
    for name, arguments in calls:
        assert registry.dispatch(name, arguments)["error"]["code"] == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# list_patterns
# ---------------------------------------------------------------------------

def test_list_patterns(hider):
    result = hider.dispatch(PATTERNS, {})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert [item["name"] for item in data["patterns"]] == list(adapter.ALL_PATTERNS)
    assert data["default_patterns"] == list(adapter.DEFAULT_PATTERNS)
    cfg = data["patterns"][2]
    assert cfg["title"] == "MSVC Control Flow Guard" and cfg["kept_reason"] == "it performs the program's real indirect call"
    assert result["requirement"] == "none" and result["meta"]["bytes_read"] == 0


# ---------------------------------------------------------------------------
# find_boilerplate: happy paths
# ---------------------------------------------------------------------------

def test_find_gcc_canary_in_structured_statements(hider):
    analysis = {"statements": GCC_STATEMENTS, "platform": "linux-x86_64", "view_type": "ELF",
                "function": {"name": "check_password", "address": "0x401120"}}
    result = find(hider, analysis, include_listing=True)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["function"] == {"name": "check_password", "address": "0x401120"}
    assert data["target"] == {"platform": "linux-x86_64", "view_type": "ELF", "tls_canaries": True}
    assert data["input_form"] == "statements" and data["statements"] == 7
    assert data["patterns"] == list(adapter.DEFAULT_PATTERNS)
    assert data["hidden_count"] == 5 and data["hidden_per_pattern"] == {"GCC_STACK_PROTECTOR": 5}
    assert data["kept_count"] == 0 and data["folded_guards"] == 1 and data["skipped"] is None
    items = data["items"]["items"]
    assert [item["index"] for item in items] == [0, 1, 3, 5, 6]
    assert {item["role"] for item in items} >= {"canary load", "canary check", "failure call"}
    assert items[1]["address"] == "0x401126" and items[2]["address"] == "0x401140" and items[0]["address"] is None
    assert all(item["hidden"] and item["reason"] is None for item in items)
    assert data["listing"] == (
        "// Boilerplate Hider: 5 of 7 statements hidden (GCC_STACK_PROTECTOR: 5)\n"
        "int32_t result = strcmp(arg1, &data_402010)\n"
        "return result\n"  # the folded canary check: its branch moves up one level
    )
    assert data["listing_truncated"] is False and data["hint"] is None and data["notes"] == []
    assert result["warnings"] == []
    assert result["meta"] == {"bytes_read": 0, "truncated": False, "analysis_source": "caller_supplied"}


def test_find_msvc_cookie_in_bn_decompile_text(hider):
    analysis = {"hlil_text": MSVC_HLIL_TEXT, "platform": "windows-x86_64", "view_type": "PE",
                "function": {"name": "CopyChecked", "address": "0x140001000"}}
    result = find(hider, analysis, include_listing=True)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["input_form"] == "hlil_text" and data["statements"] == 18
    assert data["target"]["tls_canaries"] is False
    hidden = [item for item in data["items"]["items"] if item["hidden"]]
    assert [(item["index"], item["role"], item["address"]) for item in hidden] == [
        (0, "declaration", "0x140001010"),
        (1, "cookie setup", "0x140001010"),
        (16, "cookie check", "0x14000107a"),
    ]
    assert data["hidden_per_pattern"] == {"MSVC_GS": 3}
    listing = data["listing"].splitlines()
    assert listing[0] == "// Boilerplate Hider: 3 of 18 statements hidden (MSVC_GS: 3)"
    assert "    if (i u> 0x100 || CheckName(arg1) == 0)" in listing  # a condition wrapped two levels deeper
    assert "    result = CopyName(arg1, i)" in listing  # call arguments wrapped one level deeper
    assert listing[-4:] == ["    if (result s< 0)", "        label_140001070:", "        result = 0x57", "return result"]
    assert not any("security" in line for line in listing)
    assert any("reconstructed from rendered HLIL text" in item for item in result["warnings"])


def test_text_reshaping_keeps_the_ast_structure(core):
    statements, total, _splits = adapter._text_statements(core["models"], MSVC_HLIL_TEXT, "hlil_text", 100)
    assert total == len(statements) == 18
    rows = [(statement.depth, statement.kind, statement.text) for statement in statements]
    assert rows[5] == (0, "else", "else")
    assert rows[9] == (1, "do_while_end", "while (*(arg1 + i) != 0)")
    assert rows[13:16] == [(1, "", "if (result s< 0)"), (2, "", "label_140001070:"), (2, "", "result = 0x57")]
    assert statements[1].address == 0x140001010 and statements[17].address == 0x140001085


def test_text_without_address_column_and_with_braces(core):
    text = "\n".join(
        [
            "\tif (x) {",
            "\t\tf(1);",
            "\t} else {",
            "\t\tg(2);",
            "\t}",
            "\tswitch (y)",
            "\t\tcase 1:",
            "\t\t\th()",
            "\t\tdefault:",
            "\t\t\tbreak",
            "",
            "\t{",
        ]
    )
    statements, total, _splits = adapter._text_statements(core["models"], text, "hlil_text", 100)
    rows = [(statement.depth, statement.kind, statement.text, statement.address) for statement in statements]
    assert rows == [
        (0, "", "if (x)", None), (1, "", "f(1);", None), (0, "else", "else", None), (1, "", "g(2);", None),
        (0, "", "switch (y)", None), (1, "", "case 1:", None), (2, "", "h()", None),
        (1, "default", "default:", None), (2, "", "break", None),
    ]
    assert total == 9


def test_a_partial_address_column_is_not_an_address_column(core):
    statements, _total, _splits = adapter._text_statements(core["models"], "401000  f()\nbreak", "hlil_text", 10)
    assert [statement.text for statement in statements] == ["401000  f()", "break"]
    assert all(statement.address is None for statement in statements)


def test_brackets_inside_string_literals_are_ignored(core):
    text = '1000  if (f(u"(") != 0)\n1004      g()'
    statements, _total, _splits = adapter._text_statements(core["models"], text, "hlil_text", 10)
    assert [(statement.depth, statement.text) for statement in statements] == [(0, 'if (f(u"(") != 0)'), (1, "g()")]


PLAIN_MODELS = SimpleNamespace(Statement=lambda *fields: fields, ParseError=ValueError)


def test_wrapped_lines_are_joined_in_linear_time(monkeypatch):
    """A statement wrapped over many lines is not rebuilt and rescanned per line (that was quadratic)."""
    lines = 40_000
    text = "x = f(\n" + "    a,\n" * lines
    scanned = [0]

    def counting(function):
        def wrapper(value, *rest):
            scanned[0] += len(value)
            assert scanned[0] <= 10 * len(text), "the wrapped statement is rescanned per line"
            return function(value, *rest)
        return wrapper

    for helper in ("_open_brackets", "_opens_block", "_is_label", "_bracket_state"):
        if hasattr(adapter, helper):
            monkeypatch.setattr(adapter, helper, counting(getattr(adapter, helper)))
    started = time.monotonic()
    statements, total, _splits = adapter._text_statements(PLAIN_MODELS, text, "hlil_text", 10)
    assert total == len(statements) == 1
    assert statements[0][1] == "x = f(" + " ".join(["a,"] * lines)
    assert time.monotonic() - started < 30  # catches an algorithmic regression only


def test_text_reshaping_polls_the_stop_check(monkeypatch):
    monkeypatch.setattr(adapter, "_CHECK_LINES", 4)
    polls = []

    class Stop(Exception):
        pass

    def check():
        polls.append(1)
        if len(polls) == 2:
            raise Stop()

    with pytest.raises(Stop):
        adapter._text_statements(PLAIN_MODELS, "f()\n" * 20, "hlil_text", 100, check=check)
    assert len(polls) == 2


def test_scan_stops_inside_a_long_hlil_text(hider, monkeypatch):
    monkeypatch.setattr(adapter, "_CHECK_LINES", 4)
    calls = []

    def should_stop(self):
        calls.append(1)
        return len(calls) > 2  # time runs out while the second function's text is reshaped

    monkeypatch.setattr(base.CallContext, "should_stop", should_stop)
    result = hider.dispatch(SCAN, {"analysis": {"functions": SCAN_FUNCTIONS[:2]}})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["complete"] is False and data["totals"]["functions"] == 1
    assert data["totals"]["functions_supplied"] == 2
    assert any("stopped at the time limit after 1 of 2 functions" in item for item in result["warnings"])


#: bn_decompile layout of an MSVC /GS function with an 'else if' chain, an assignment wrapped after '=', a
#: call whose string-literal argument (backslashes, trailing ', ') is wrapped one level deeper, and a label
#: Binary Ninja draws one level out of the final 'else' body it belongs to.
ELSE_IF_HLIL_TEXT = "\n".join(
    [
        "140002010  void var_58",
        "140002010  int64_t rax_1 = __security_cookie ^ &var_58",
        "140002020  int32_t result_1 =",
        "140002020      QueryValue(arg1, 2, &var_60)",
        "140002028  ",
        "14000202c  if (*(arg1 + 4) == 1)",
        "140002030      result = Convert(&var_60)",
        "14000202c  else if (*(arg1 + 4) != 3)",
        "140002040      result = -0x3ffffff3",
        "140002048      ReportError(",
        '140002048          "base\\isolation\\store.cpp", ',
        "140002048          0x1fc, 0xc000000d)",
        "140002050  else",
        "140002054      Copy(&var_60)",
        "140002060  label_140002060:",
        "140002060      result = 0",
        "140002060  ",
        "140002070  __security_check_cookie(rax_1 ^ &var_58)",
        "140002078  return result",
    ]
)


def test_else_if_becomes_the_hlil_ast_shape(core):
    statements, total, splits = adapter._text_statements(core["models"], ELSE_IF_HLIL_TEXT, "hlil_text", 100)
    assert splits == 1 and total == len(statements) == 15
    rows = [(statement.depth, statement.kind, statement.text) for statement in statements]
    assert rows[2] == (0, "", "int32_t result_1 = QueryValue(arg1, 2, &var_60)")
    assert rows[3:] == [
        (0, "", "if (*(arg1 + 4) == 1)"),
        (1, "", "result = Convert(&var_60)"),
        (0, "else", "else"),  # as the plugin's walker emits HLIL_IF with an HLIL_IF false branch
        (1, "", "if (*(arg1 + 4) != 3)"),
        (2, "", "result = -0x3ffffff3"),
        (2, "", 'ReportError("base\\isolation\\store.cpp", 0x1fc, 0xc000000d)'),
        (1, "else", "else"),
        (2, "", "Copy(&var_60)"),
        (2, "", "label_140002060:"),
        (2, "", "result = 0"),
        (0, "", "__security_check_cookie(rax_1 ^ &var_58)"),
        (0, "", "return result"),
    ]
    assert statements[5].address == statements[6].address == 0x14000202C


def test_else_if_chain_nests_once_per_link():
    entries = [{"depth": depth, "text": text} for depth, text in [
        (0, "if (a)"), (1, "x = 1"), (0, "else if (b)"), (1, "x = 2"), (0, "else if (c)"), (1, "if (d)"),
        (2, "y()"), (1, "else if (e)"), (2, "z()"), (0, "else"), (1, "x = 4"), (0, "return x"),
    ]]
    out, splits = adapter._split_else_if(entries)
    assert splits == 3
    assert [(entry["depth"], entry["text"]) for entry in out] == [
        (0, "if (a)"), (1, "x = 1"), (0, "else"), (1, "if (b)"), (2, "x = 2"), (1, "else"), (2, "if (c)"),
        (3, "if (d)"), (4, "y()"), (3, "else"), (4, "if (e)"), (5, "z()"), (2, "else"), (3, "x = 4"),
        (0, "return x"),
    ]
    # A marker kind on the 'else if' belongs to the 'else'; the nested 'if' keeps any other kind.
    out, _splits = adapter._split_else_if([{"depth": 0, "text": "if (a)"}, {"depth": 0, "text": "else if (b)", "kind": "ELSE"},
                                           {"depth": 0, "text": "else if (c)", "kind": "HLIL_IF", "refs": ["c"]}])
    assert [(entry["kind"], entry["text"]) for entry in out[1:]] == [
        ("else", "else"), ("", "if (b)"), ("else", "else"), ("HLIL_IF", "if (c)"),
    ]
    assert out[4]["refs"] == ["c"] and out[4]["depth"] == 2


def test_else_if_text_finds_the_cookie(hider):
    analysis = {"hlil_text": ELSE_IF_HLIL_TEXT, "platform": "windows-x86_64", "view_type": "PE"}
    result = find(hider, analysis, include_listing=True)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["statements"] == 15 and data["hidden_per_pattern"] == {"MSVC_GS": 3}
    assert [item["index"] for item in data["items"]["items"]] == [0, 1, 13]
    assert "    if (*(arg1 + 4) != 3)" in data["listing"].splitlines()
    assert any("1 'else if' statement(s) were split" in item for item in result["warnings"])


#: A GCC canary check Binary Ninja could render in an 'else if': the AST form (else + nested if) keeps it,
#: whereas the flat 'else if' line would let the check be folded out of the else branch it belongs to.
CANARY_IN_ELSE_IF = [
    {"text": "void* fsbase", "kind": "HLIL_VAR_DECLARE"},
    {"text": "int64_t rax = *(fsbase + 0x28)"},
    {"text": "if (a)"},
    {"text": "b()", "depth": 1},
    {"text": "else if (rax == *(fsbase + 0x28))", "kind": "HLIL_IF", "address": "0x401010"},
    {"text": "return 1", "depth": 1},
    {"text": "__stack_chk_fail()"},
    {"text": "noreturn", "kind": "HLIL_NORET"},
]


def test_a_canary_check_in_else_if_is_not_folded_out_of_its_branch(hider):
    ast_form = CANARY_IN_ELSE_IF[:4] + [
        {"text": "else", "kind": "else"},
        {"text": "if (rax == *(fsbase + 0x28))", "kind": "HLIL_IF", "depth": 1, "address": "0x401010"},
        {"text": "return 1", "depth": 2},
    ] + CANARY_IN_ELSE_IF[6:]
    text = "\n".join("    " * item.get("depth", 0) + item["text"] for item in CANARY_IN_ELSE_IF)
    answers = []
    for analysis in ({"statements": CANARY_IN_ELSE_IF}, {"hlil_text": text}, {"statements": ast_form}):
        result = find(hider, dict(analysis, platform="linux-x86_64"), include_listing=True)
        assert result["ok"] is True, result["error"]
        answers.append({key: result["data"][key] for key in ("statements", "hidden_count", "folded_guards", "listing")})
    assert answers[0] == answers[1] == answers[2]
    assert answers[0]["hidden_count"] == 0 and answers[0]["statements"] == 9
    assert "    if (rax == *(fsbase + 0x28))\n        return 1\n" in answers[0]["listing"]


def test_patterns_select_the_recognizers(hider):
    result = find(hider, {"statements": GCC_STATEMENTS}, patterns=["MSVC_GS", "MSVC_RTC"])
    data = result["data"]
    assert data["patterns"] == ["MSVC_GS", "MSVC_RTC"] and data["hidden_count"] == 0
    assert "No boilerplate recognised" in data["hint"]
    assert any("no platform or view_type" in item for item in result["warnings"])


def test_statements_with_known_variables(hider):
    statements = [dict(item) for item in GCC_STATEMENTS]
    statements[2] = dict(statements[2], reads=["arg1"], writes=["result"])
    data = find(hider, {"statements": statements, "platform": "linux-x86_64"})["data"]
    assert data["hidden_count"] == 5


def test_runtime_routines_are_not_filtered(hider):
    analysis = {"statements": GCC_STATEMENTS, "function": {"name": "__stack_chk_fail"}}
    data = find(hider, analysis, include_listing=True)["data"]
    assert data["skipped"] == "runtime_routine" and data["hidden_count"] == 0 and data["items"]["total"] == 0
    assert "compiler runtime routine" in data["skip_explanation"]
    assert data["listing"].startswith("// Boilerplate Hider: nothing hidden: this function is itself")
    assert data["function"] == {"name": "__stack_chk_fail", "address": None} and data["hint"] is None


def test_functions_over_max_statements_are_skipped(hider):
    data = find(hider, {"statements": GCC_STATEMENTS}, max_statements=3, include_listing=True)["data"]
    assert data["skipped"] == "too_many_statements" and data["statements"] == 7
    assert "has 7 statements, more than max_statements (3)" in data["skip_explanation"]
    assert data["listing"].count("\n") == 8  # header plus every statement, unchanged


def test_long_hlil_text_is_counted_but_not_listed(hider):
    text = "\n".join("f(%d)" % number for number in range(10))
    result = find(hider, {"hlil_text": text}, max_statements=4, include_listing=True)
    data = result["data"]
    assert data["skipped"] == "too_many_statements" and data["statements"] == 10
    assert "has 10 statements, more than max_statements (4)" in data["skip_explanation"]
    assert data["listing"] is None and any("no listing is returned" in item for item in result["warnings"])


def test_items_are_paginated(hider):
    result = find(hider, {"statements": GCC_STATEMENTS}, offset=1, limit=2)
    page = result["data"]["items"]
    assert [item["index"] for item in page["items"]] == [1, 3]
    assert page["total"] == 5 and page["next_offset"] == 3 and page["truncated"] is True
    assert result["meta"]["truncated"] is True


def test_long_texts_and_listings_are_cut_visibly(hider, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_ITEM_TEXT", 12)
    monkeypatch.setattr(adapter, "MAX_LISTING_CHARS", 40)
    monkeypatch.setitem(adapter.ITEM_SCHEMA["properties"]["text"], "maxLength", 12)
    result = find(hider, {"statements": GCC_STATEMENTS}, include_listing=True)
    data = result["data"]
    assert data["items"]["items"][1] == dict(data["items"]["items"][1], text="int64_t r...", text_truncated=True)
    assert len(data["listing"]) == 40 and data["listing"].endswith("...") and data["listing_truncated"] is True
    assert result["meta"]["truncated"] is True
    assert any("shortened in items" in item for item in result["warnings"])
    assert any("cut to 40 characters" in item for item in result["warnings"])


def test_pages_and_listings_fit_the_response_limit(plugin_registry):
    """Long recognised statements of control characters (6 bytes of JSON each) still answer with data."""
    registry = plugin_registry("boilerplate-hider", max_response_bytes=65536)
    junk = '"' + "\x01" * 1000 + '"'
    statements = [{"text": "_guard_check_icall(rcx_%d + 0 * %s)" % (number, junk)} for number in range(200)]
    result = find(registry, {"statements": statements, "platform": "windows-x86_64"}, include_listing=True,
                  limit=1000, patterns=["CFG"])
    assert result["ok"] is True, result["error"]
    data = result["data"]
    page = data["items"]
    assert page["total"] == 200 and 0 < page["returned"] < 200 and page["truncated"] is True
    assert page["next_offset"] == page["returned"] and len(page["items"]) == page["returned"]
    assert data["listing_truncated"] is True and data["listing"].endswith("...")
    assert result["meta"]["truncated"] is True
    assert any("fit the response size limit; continue with offset=" in item for item in result["warnings"])
    assert any("to fit the response size limit" in item for item in result["warnings"])
    follow = find(registry, {"statements": statements, "platform": "windows-x86_64"}, limit=1000,
                  offset=page["next_offset"], patterns=["CFG"])
    assert follow["ok"] is True and follow["data"]["items"]["items"][0]["index"] == page["returned"]


def test_scan_summaries_fit_the_response_limit(plugin_registry, monkeypatch):
    registry = plugin_registry("boilerplate-hider", max_response_bytes=65536)
    monkeypatch.setattr(adapter, "SUMMARIES_SHARE", 0.01)
    functions = [{"address": 0x1000 + number, "statements": [{"text": "f()"}]} for number in range(20)]
    result = registry.dispatch(SCAN, {"analysis": {"functions": functions}})
    page = result["data"]["functions"]  # the budget never drops below 1 KiB: a few summaries of ~170 bytes
    assert page["total"] == 20 and 1 <= page["returned"] == len(page["items"]) < 20
    assert page["next_offset"] == page["returned"] and page["truncated"] is True
    assert result["data"]["totals"]["functions"] == 20 and result["meta"]["truncated"] is True


def test_hints_are_clipped_and_fit_the_budget(hider, core, monkeypatch):
    real = core["engine"].HiderEngine.analyze_detailed

    def with_notes(self, *args, **kwargs):
        analysis = real(self, *args, **kwargs)
        notes = tuple("note %d %s" % (number, "x" * 4000) for number in range(64))
        return core["engine"].Analysis(analysis.statement_count, analysis.hidden, analysis.matches,
                                       analysis.patterns, analysis.skipped, analysis.unwrapped, analysis.reasons, notes)

    monkeypatch.setattr(core["engine"].HiderEngine, "analyze_detailed", with_notes)
    result = find(hider, {"statements": GCC_STATEMENTS})
    notes = result["data"]["notes"]
    assert notes and all(len(note) <= adapter.MAX_NOTE_CHARS and note.endswith("...") for note in notes)
    assert len(notes) == 64  # 64 * ~520 bytes fit 10% of the default 2 MiB
    monkeypatch.setattr(adapter, "NOTES_SHARE", 0.001)
    result = find(hider, {"statements": GCC_STATEMENTS})
    assert 1 <= len(result["data"]["notes"]) < 64 and result["meta"]["truncated"] is True
    assert any("hints fit the response size limit" in item for item in result["warnings"])
    scan = hider.dispatch(SCAN, {"analysis": {"functions": [{"address": 1, "statements": GCC_STATEMENTS}]}})
    assert all(len(note) <= adapter.MAX_NOTE_CHARS for note in scan["data"]["functions"]["items"][0]["notes"])


def test_kept_statements_carry_a_reason(hider):
    # The canary is also read by a visible statement: the load must stay visible.
    statements = GCC_STATEMENTS[:4] + [{"depth": 1, "text": "return rax"}] + GCC_STATEMENTS[5:]
    data = find(hider, {"statements": statements, "platform": "linux-x86_64"})["data"]
    kept = [item for item in data["items"]["items"] if not item["hidden"]]
    assert kept and data["kept_count"] == len({item["index"] for item in kept})
    assert all(isinstance(item["reason"], str) and item["reason"] for item in kept)


# ---------------------------------------------------------------------------
# find_boilerplate: empty, truncated, garbage and wrong-format input
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("analysis", [{"statements": []}, {"hlil_text": ""}, {"hlil_text": "  \n\t\n180001000  \n"}])
def test_empty_input_is_an_honest_empty_answer(hider, analysis):
    result = find(hider, analysis, include_listing=True)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["statements"] == 0 and data["hidden_count"] == 0 and data["items"]["total"] == 0
    assert data["hint"] is None and data["listing"] == "// Boilerplate Hider: 0 of 0 statements hidden\n"
    assert any("no statements were supplied" in item for item in result["warnings"])


def test_a_truncation_marker_asks_for_every_page(hider):
    text = MSVC_HLIL_TEXT + "\n[TRUNCATED: 24 of 60 lines; call again with line_offset=24]"
    result = find(hider, {"hlil_text": text})
    assert result["error"]["code"] == "invalid_input"
    assert "line 25 is a truncation marker" in result["error"]["message"]


def test_a_cut_off_function_still_answers(hider):
    text = "\n".join(MSVC_HLIL_TEXT.splitlines()[:5])  # the first page only, without the cookie check
    result = find(hider, {"hlil_text": text, "platform": "windows-x86_64"})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    # The core recognises a cookie setup even without its check (as in noreturn functions); nothing else goes.
    assert data["statements"] == 4 and data["hidden_count"] == 2
    assert [item["role"] for item in data["items"]["items"]] == ["declaration", "cookie setup"]


@pytest.mark.parametrize(
    "text",
    [
        "@@@ ))) ((( ;;; \x00\x01\x02",
        "MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" * 8,
        "if (((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((x",
        "�� \u202e reversed \u0000",
    ],
)
def test_garbage_text_is_handled_gracefully(hider, text):
    for analysis in ({"hlil_text": text}, {"statements": [{"text": text}]}):
        result = find(hider, analysis, include_listing=True)
        assert result["error"] is None or result["error"]["code"] == "invalid_input", result["error"]
        if result["ok"]:
            assert result["data"]["hidden_count"] == 0


@pytest.mark.parametrize(
    "analysis, fragment",
    [
        ({}, "exactly one of 'statements' and 'hlil_text'"),
        ({"statements": [], "hlil_text": ""}, "exactly one of 'statements' and 'hlil_text'"),
        ({"statements": [{"depth": 0}]}, "$.analysis.statements[0]"),
        ({"statements": [{"text": "f()", "depth": -1}]}, "$.analysis.statements[0].depth"),
        ({"statements": [{"text": "f()", "address": "0xzz"}]}, "$.analysis.statements[0].address"),
        ({"statements": [{"text": "f()", "kind": "HLIL CALL"}]}, "$.analysis.statements[0].kind"),
        ({"statements": [{"text": "f()", "kind": "x" * 70}]}, "analysis.statements[0] is not a valid HLIL statement"),
        ({"hlil_text": 5}, "$.analysis.hlil_text"),
        ({"functions": []}, "$.analysis"),
        ({"statements": GCC_STATEMENTS, "function": {"address": "0x1", "start": 1}}, "$.analysis.function"),
    ],
)
def test_wrong_input_is_invalid_input(hider, analysis, fragment):
    result = find(hider, analysis)
    assert result["ok"] is False and result["error"]["code"] == "invalid_input"
    assert fragment in result["error"]["message"]


def test_a_text_line_over_the_core_limit_is_invalid_input(hider):
    result = find(hider, {"hlil_text": "x" * 1_000_001})
    assert result["error"]["code"] == "invalid_input"
    assert "analysis.hlil_text: statement 0 of the HLIL text cannot be used" in result["error"]["message"]


def test_unknown_patterns_are_rejected(hider):
    result = find(hider, {"statements": GCC_STATEMENTS}, patterns=["NOPE"])
    assert result["error"]["code"] == "invalid_input" and "$.patterns[0]" in result["error"]["message"]


def test_raw_file_paths_are_refused(hider, tiny_pe):
    """Neither analysis tool reads files: a path is not an argument, so bytes can never stand in for HLIL."""
    result = find(hider, {"statements": GCC_STATEMENTS}, path=tiny_pe)
    assert result["error"]["code"] == "invalid_input" and result["meta"]["bytes_read"] == 0


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------

SCAN_FUNCTIONS = [
    {"name": "check_password", "address": "0x401120", "statements": GCC_STATEMENTS},
    {"name": "CopyChecked", "address": 0x140001000, "hlil_text": MSVC_HLIL_TEXT},
    {"name": "__security_check_cookie", "address": "0x140002000", "statements": [{"text": "return"}]},
    {"address": "0x140003000", "statements": [{"text": "int32_t x = 1"}, {"text": "return x"}]},
]


def test_scan_many_functions(hider):
    analysis = {"binary": "sample.bin", "platform": "linux-x86_64", "view_type": "ELF", "functions": SCAN_FUNCTIONS}
    result = hider.dispatch(SCAN, {"analysis": analysis})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["binary"] == "sample.bin" and data["complete"] is True
    assert data["totals"] == {
        "functions_supplied": 4,
        "functions": 4,
        "functions_analysed": 3,
        "functions_with_hidden": 2,
        "functions_skipped": 1,
        "functions_skipped_runtime": 1,
        "functions_failed": 0,
        "hidden_statements": 8,
        "hidden_per_pattern": {"GCC_STACK_PROTECTOR": 5, "MSVC_GS": 3},
        "functions_per_pattern": {"GCC_STACK_PROTECTOR": 1, "MSVC_GS": 1},
    }
    summaries = data["functions"]["items"]
    assert [item["address"] for item in summaries] == ["0x401120", "0x140001000", "0x140002000", "0x140003000"]
    assert summaries[0]["hidden_per_pattern"] == {"GCC_STACK_PROTECTOR": 5} and summaries[0]["folded_guards"] == 1
    assert summaries[1]["statements"] == 18 and summaries[1]["hidden_count"] == 3
    assert summaries[2]["skipped"] == "runtime_routine"
    assert summaries[3] == {
        "name": None, "address": "0x140003000", "statements": 2, "hidden_count": 0, "hidden_per_pattern": {},
        "kept_count": 0, "folded_guards": 0, "skipped": None, "notes": [],
    }
    assert data["hint"] is None and result["meta"]["analysis_source"] == "caller_supplied"


def test_scan_pages_the_functions_and_hints_when_nothing_is_found(hider):
    functions = [SCAN_FUNCTIONS[3], dict(SCAN_FUNCTIONS[3], address="0x140004000")]
    result = hider.dispatch(SCAN, {"analysis": {"functions": functions}, "limit": 1, "offset": 1})
    page = result["data"]["functions"]
    assert page["returned"] == 1 and page["total"] == 2 and page["items"][0]["address"] == "0x140004000"
    assert result["meta"]["truncated"] is True and "No boilerplate recognised" in result["data"]["hint"]
    assert result["data"]["binary"] is None and result["data"]["target"]["platform"] is None


@pytest.mark.parametrize(
    "functions, fragment",
    [
        ([SCAN_FUNCTIONS[0], dict(SCAN_FUNCTIONS[1], address="0x401120")],
         "analysis.functions[1] repeats the function at 0x401120 (analysis.functions[0])"),
        ([{"address": 1}], "analysis.functions[0] needs exactly one of"),
        ([{"address": 1, "statements": [{"text": "f()", "kind": "y" * 70}]}],
         "analysis.functions[0].statements[0] is not a valid HLIL statement"),
        ([{"address": 1, "hlil_text": "f()\n[TRUNCATED: 1 of 9 lines]"}], "truncation marker"),
        ([{"name": "f", "statements": []}], "$.analysis.functions[0]"),
    ],
)
def test_scan_rejects_inconsistent_input(hider, functions, fragment):
    result = hider.dispatch(SCAN, {"analysis": {"functions": functions}})
    assert result["error"]["code"] == "invalid_input"
    assert fragment in result["error"]["message"]


def test_scan_refuses_oversized_input(hider, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_SCAN_STATEMENTS", 5)
    result = hider.dispatch(SCAN, {"analysis": {"functions": SCAN_FUNCTIONS[:1]}})
    assert result["error"]["code"] == "limit_exceeded" and "split the call" in result["error"]["message"]


def test_scan_counts_the_statements_it_builds(hider, monkeypatch):
    """Statements rebuilt from hlil_text and 'else if' splits count against MAX_SCAN_STATEMENTS too."""
    monkeypatch.setattr(adapter, "MAX_SCAN_STATEMENTS", 18)
    text_function = {"address": 1, "hlil_text": MSVC_HLIL_TEXT}  # 18 statements, none of them structured
    result = hider.dispatch(SCAN, {"analysis": {"functions": [text_function]}})
    assert result["ok"] is True, result["error"]
    result = hider.dispatch(SCAN, {"analysis": {"functions": [text_function, {"address": 2, "hlil_text": "f()"}]}})
    assert result["error"]["code"] == "limit_exceeded" and "split the call" in result["error"]["message"]
    assert "analysis.functions[1] hold 19 statements" in result["error"]["message"]
    monkeypatch.setattr(adapter, "MAX_SCAN_STATEMENTS", len(CANARY_IN_ELSE_IF))  # 8 supplied, 9 after the split
    result = hider.dispatch(SCAN, {"analysis": {"functions": [{"address": 1, "statements": CANARY_IN_ELSE_IF}]}})
    assert result["error"]["code"] == "limit_exceeded"
    assert "analysis.functions[0] hold 9 statements" in result["error"]["message"]


def _with_long_notes(monkeypatch):
    """Every analysis carries 64 long hints (patched in the adapter: each registry loads its own core)."""
    real = adapter._analyze

    def with_notes(core, *args):
        analysis = real(core, *args)
        notes = tuple("note %d %s" % (number, "x" * 4000) for number in range(64))
        return core.engine.Analysis(analysis.statement_count, analysis.hidden, analysis.matches,
                                    analysis.patterns, analysis.skipped, analysis.unwrapped, analysis.reasons, notes)

    monkeypatch.setattr(adapter, "_analyze", with_notes)


LONG_NAME = "\U0001F600" * adapter.MAX_NAME_CHARS  # 16 KiB of UTF-8, 48 KiB of escaped JSON


def test_scan_names_and_hints_fit_the_smallest_response_limit(plugin_registry, monkeypatch):
    _with_long_notes(monkeypatch)
    analysis = {"binary": LONG_NAME, "functions": [{"address": 1, "name": LONG_NAME, "statements": GCC_STATEMENTS}]}
    registry = plugin_registry("boilerplate-hider", max_response_bytes=65536)
    result = registry.dispatch(SCAN, {"analysis": analysis})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    summary = data["functions"]["items"][0]
    assert data["binary"].endswith("...") and summary["name"].endswith("...")
    assert LONG_NAME.startswith(data["binary"][:-3]) and LONG_NAME.startswith(summary["name"][:-3])
    assert 1 <= len(summary["notes"]) < 64 and result["meta"]["truncated"] is True
    assert any("binary name was shortened" in item for item in result["warnings"])
    assert any("function names were shortened" in item for item in result["warnings"])
    assert any("hints were left out" in item for item in result["warnings"])
    default = plugin_registry("boilerplate-hider").dispatch(SCAN, {"analysis": analysis})["data"]
    assert default["binary"] == default["functions"]["items"][0]["name"] == LONG_NAME  # untouched at 2 MiB
    assert len(default["functions"]["items"][0]["notes"]) == 64


def test_find_function_name_fits_the_smallest_response_limit(plugin_registry, monkeypatch):
    """Items, listing and hints at their budgets plus the longest name still answer with data."""
    _with_long_notes(monkeypatch)
    junk = '"' + "\x01" * 1000 + '"'
    statements = [{"text": "_guard_check_icall(rcx_%d + 0 * %s)" % (number, junk)} for number in range(200)]
    analysis = {"statements": statements, "platform": "\U0001F600" * 256, "view_type": "\U0001F600" * 256,
                "function": {"name": LONG_NAME}}
    registry = plugin_registry("boilerplate-hider", max_response_bytes=65536)
    result = find(registry, analysis, include_listing=True, limit=1000, patterns=["CFG"])
    assert result["ok"] is True, result["error"]
    name = result["data"]["function"]["name"]
    assert name.endswith("...") and LONG_NAME.startswith(name[:-3])
    assert any("function name was shortened" in item for item in result["warnings"])
    default = find(plugin_registry("boilerplate-hider"), analysis, patterns=["CFG"])
    assert default["data"]["function"]["name"] == LONG_NAME


def test_scan_returns_partial_results_at_the_time_limit(hider, monkeypatch):
    calls = []

    def should_stop(self):
        calls.append(1)
        return len(calls) > 1  # time runs out after the first function

    monkeypatch.setattr(base.CallContext, "should_stop", should_stop)
    result = hider.dispatch(SCAN, {"analysis": {"functions": SCAN_FUNCTIONS}})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["complete"] is False and data["totals"]["functions"] == 1 and data["totals"]["functions_supplied"] == 4
    assert result["meta"]["truncated"] is True
    assert any("stopped at the time limit after 1 of 4 functions" in item for item in result["warnings"])


def test_scan_times_out_before_the_first_function(hider, monkeypatch):
    real_engine = adapter._engine

    def slow_engine(*args, **kwargs):
        time.sleep(0.3)
        return real_engine(*args, **kwargs)

    monkeypatch.setattr(adapter, "_engine", slow_engine)
    result = hider.dispatch(SCAN, {"analysis": {"functions": SCAN_FUNCTIONS}}, deadline=time.monotonic() + 0.1)
    assert result["error"]["code"] == "timeout"


# ---------------------------------------------------------------------------
# core rejections (stand-ins for branches schema-valid input cannot reach)
# ---------------------------------------------------------------------------

def test_core_errors_become_input_errors(hider, core, monkeypatch):
    def refuse(self, *args, **kwargs):
        raise core["errors"].LimitExceeded("statement nesting too deep")

    monkeypatch.setattr(core["engine"].HiderEngine, "analyze_detailed", refuse)
    result = find(hider, {"statements": GCC_STATEMENTS})
    assert result["error"] == {
        "code": "invalid_input",
        "message": "the supplied HLIL cannot be analysed: statement nesting too deep",
    }


def test_a_core_without_a_requested_pattern(hider, core, monkeypatch):
    monkeypatch.setattr(core["recognizers"], "all_recognizers", core["recognizers"].builtin_recognizers)
    result = find(hider, {"statements": GCC_STATEMENTS}, patterns=["MSVC_RTC"])
    assert result["error"]["code"] == "invalid_input"
    assert "has no pattern 'MSVC_RTC'" in result["error"]["message"]


# ---------------------------------------------------------------------------
# real system binaries (opt-in): the analysis tools never read them
# ---------------------------------------------------------------------------

@realbin.requires_real_binaries
@pytest.mark.real_binaries
def test_system_binaries_are_never_read(plugin_registry):
    binaries = realbin.system_binaries()
    if not binaries:
        pytest.skip("no system binary found on this machine")
    import os

    roots = tuple(sorted({os.path.dirname(path) for path in binaries}))
    registry = plugin_registry("boilerplate-hider", allowed_roots=roots)
    for path in binaries:
        for name, arguments in ((FIND, {"analysis": {"statements": []}}),
                                (SCAN, {"analysis": {"functions": [{"address": 1, "statements": []}]}})):
            result = registry.dispatch(name, dict(arguments, path=path))
            assert result["error"]["code"] == "invalid_input", (name, path)
            assert result["meta"]["bytes_read"] == 0 and "inputs" not in result["meta"]
