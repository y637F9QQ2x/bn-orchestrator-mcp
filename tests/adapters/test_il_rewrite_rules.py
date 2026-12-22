"""il-rewrite-rules adapter tests (need an il-rewrite-rules checkout: see the ``irr`` fixture).

The plugin core works on MLIL expression trees and rule text and never reads a file, so the adapter has no
raw_bytes tool.  Every input here is synthetic: rule lines, and MLIL statements written the way the Binary
Ninja MCP server's ``bn_il_search`` / ``get_il`` print them.  The one test that touches real system binaries
(it checks that no tool accepts a file) is gated behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import json
import os
import types

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REPO_ROOT, REQUIRE_PLUGINS
from realbin import requires_real_binaries, system_binaries

from bn_orchestrator import plugins
from bn_orchestrator.adapters import il_rewrite_rules as adapter
from bn_orchestrator.adapters.base import TOOL_NAME_PATTERN, StrictValidator
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry

LIST = "il-rewrite-rules.list_rules"
VERIFY = "il-rewrite-rules.verify_rules"
FIND = "il-rewrite-rules.find_simplifications"
TOOL_NAMES = [LIST, VERIFY, FIND]

MBA_ADD = "(?x ^ ?y) + 2*(?x & ?y) => ?x + ?y"


@pytest.fixture
def irr(tmp_path):
    """Factory: a registry holding the built-in tools and exactly this adapter's tools.

    A missing il-rewrite-rules checkout skips the test -- or fails it when BN_ORCH_REQUIRE_PLUGINS is set (CI).
    """

    def build(**overrides) -> Registry:
        if plugins.PluginManager(PLUGIN_ROOTS).package_dir("il-rewrite-rules") is None:
            message = "plugin checkout not found: il-rewrite-rules (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(builtin_tools() + list(adapter.TOOLS), config)

    return build


def expr(text, width=64, address=0x1000, **extra):
    item = {"address": hex(address), "text": text, "width": width}
    item.update(extra)
    return item


def find(registry, *expressions, **arguments):
    arguments.setdefault("analysis", {"expressions": list(expressions)})
    return registry.dispatch(FIND, arguments)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def patch_core(monkeypatch, module, **attributes):
    """Make ctx.import_core return a copy of the real core module ``module`` with ``attributes`` replaced."""
    real_import = plugins.import_core

    def import_core(plugin_id, pkg, name=""):
        loaded = real_import(plugin_id, pkg, name)
        if name != module:
            return loaded
        namespace = types.SimpleNamespace(**{key: getattr(loaded, key) for key in dir(loaded) if not key.startswith("__")})
        for key, value in attributes.items():
            setattr(namespace, key, value)
        return namespace

    monkeypatch.setattr(plugins, "import_core", import_core)
    return real_import


# ---------------------------------------------------------------------------
# tool specifications and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    assert [spec.name for spec in adapter.TOOLS] == TOOL_NAMES
    assert adapter.PLUGIN_ID == "il-rewrite-rules" and adapter.PACKAGE == "il_rewrite"
    assert plugins.KNOWN_PLUGINS[adapter.PLUGIN_ID] == adapter.PACKAGE
    for spec in adapter.TOOLS:
        assert TOOL_NAME_PATTERN.match(spec.name) and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        assert spec.input_schema["additionalProperties"] is False
        assert "path" not in spec.input_schema["properties"]  # the core never reads a file
    requirements = {spec.name: spec.requirement for spec in adapter.TOOLS}
    assert requirements == {LIST: "none", VERIFY: "none", FIND: "bn_analysis"}
    find_spec = adapter.TOOLS[2]
    assert find_spec.bn_sources == ("bn_il_search", "get_il", "bn_functions")
    analysis = find_spec.input_schema["properties"]["analysis"]
    assert analysis["additionalProperties"] is False and analysis["required"] == ["expressions"]
    assert analysis["properties"]["expressions"]["maxItems"] == adapter.MAX_EXPRESSIONS


def test_manifest_fragment_matches_the_adapter():
    path = os.path.join(REPO_ROOT, "bn_orchestrator", "manifest", "il-rewrite-rules.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw and raw.endswith(b"\n")
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == "il-rewrite-rules" and fragment["package"] == "il_rewrite"
    assert fragment["source"] == {"repo": "y637F9QQ2x/il-rewrite-rules", "ref": "1.0.4"}
    listed = [(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]]
    assert listed == [(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS]


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(builtin_tools() + list(adapter.TOOLS), Config(allowed_roots=(str(tmp_path),), include_timing=False))
    for name in TOOL_NAMES:
        assert registry.get(name) is not None
    calls = {
        LIST: {},
        VERIFY: {"rules": [MBA_ADD]},
        FIND: {"analysis": {"expressions": [expr("eax ^ eax", 32)]}},
    }
    for name, arguments in calls.items():
        assert registry.dispatch(name, arguments)["error"]["code"] == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# list_rules
# ---------------------------------------------------------------------------

def test_list_rules_lists_every_bundled_pack(irr):
    data = ok(irr().dispatch(LIST, {}))
    names = [pack["name"] for pack in data["packs"]]
    assert names == ["opaque_predicates", "mba_identities", "algebraic", "mba_extended", "opaque_extended"]
    assert data["default_packs"] == ["opaque_predicates", "mba_identities"]
    mba = data["packs"][1]
    assert mba["default"] is True and data["packs"][2]["default"] is False
    assert mba["rules"][0] == {
        "name": "mba_identities.add_from_xor_and",
        "text": "mba_identities.add_from_xor_and: (?x ^ ?y) + 2 * (?x & ?y) => ?x + ?y",
        "shrinking": True,
        "widths": None,
    }
    assert all(rule["shrinking"] for pack in data["packs"] for rule in pack["rules"])


def test_list_rules_filters_and_deduplicates(irr):
    data = ok(irr().dispatch(LIST, {"packs": ["algebraic", "algebraic", "mba_identities"]}))
    assert [pack["name"] for pack in data["packs"]] == ["algebraic", "mba_identities"]
    assert ok(irr().dispatch(LIST, {"packs": []}))["packs"] == []


def test_list_rules_rejects_an_unknown_pack(irr):
    result = irr().dispatch(LIST, {"packs": ["no_such_pack"]})
    assert result["error"]["code"] == "invalid_input"
    assert "unknown rule pack 'no_such_pack'" in result["error"]["message"]
    assert "mba_identities" in result["error"]["details"]["known_packs"]


# ---------------------------------------------------------------------------
# verify_rules
# ---------------------------------------------------------------------------

def test_verify_rules_proves_and_refutes(irr):
    data = ok(irr().dispatch(VERIFY, {"rules": [MBA_ADD, "bad: ?x + ?x => ?x"]}))
    good, bad = data["rules"]["items"]
    assert good["name"] == "rule_1" and good["equivalent"] is True and good["index"] == 0
    assert good["summary"] == "equivalent at every checked width"
    assert [item["width"] for item in good["results"]] == [8, 16, 32, 64]
    eight = good["results"][0]
    assert eight["exhaustive"] is True and eight["samples"] == 65536 and eight["counterexample"] is None
    assert good["results"][3]["exhaustive"] is False and good["results"][3]["samples"] == 2000
    assert bad["name"] == "bad" and bad["equivalent"] is False
    assert bad["summary"].startswith("NOT equivalent at 8 bits")
    failure = bad["results"][0]
    assert failure["counterexample"] == [{"symbol": "?x", "value": "0x1", "width": None}]
    assert failure["lhs"] == "0x2" and failure["rhs"] == "0x1" and failure["reason"] == "the two sides differ"
    assert data["settings"] == {"samples": 2000, "seed": 0, "default_widths": [8, 16, 32, 64]}


def test_verify_rules_warns_about_a_refuted_rule(irr):
    result = irr().dispatch(VERIFY, {"rules": ["bad: ?x + ?x => ?x"]})
    assert any("NOT equivalent" in item for item in result["warnings"])


def test_verify_rules_widths_and_samples(irr):
    registry = irr()
    data = ok(registry.dispatch(VERIFY, {"rules": ["?x ^ ?x => 0", "m: ?x & 0xff => ?x @ 8"], "widths": [32, 16, 16],
                                         "samples": 100, "seed": 7}))
    first, second = data["rules"]["items"]
    assert [item["width"] for item in first["results"]] == [16, 32]
    assert second["widths"] == [8] and [item["width"] for item in second["results"]] == [8]
    assert data["settings"] == {"samples": 100, "seed": 7, "default_widths": [16, 32]}


def test_verify_rules_reports_a_rule_that_never_applies(irr):
    data = ok(irr().dispatch(VERIFY, {"rules": ["?x::32 & 0xffffffff => ?x"], "widths": [8, 16]}))
    rule = data["rules"]["items"][0]
    assert rule["equivalent"] is True and rule["summary"] == "does not apply at any checked width"
    assert all(item["vacuous"] for item in rule["results"])


def test_verify_rules_pages_the_rules(irr):
    rules = [f"r{index}: ?x ^ {index} ^ {index} => ?x" for index in range(5)]
    result = irr().dispatch(VERIFY, {"rules": rules, "offset": 1, "limit": 2, "widths": [8]})
    page = ok(result)["rules"]
    assert [item["name"] for item in page["items"]] == ["r1", "r2"]
    assert page["total"] == 5 and page["next_offset"] == 3 and result["meta"]["truncated"] is True


def test_verify_rules_lists_parse_issues(irr):
    result = irr().dispatch(VERIFY, {"rules": ["?x + => 1", MBA_ADD, "# a comment", ""], "widths": [8]})
    data = ok(result)
    assert [item["name"] for item in data["rules"]["items"]] == ["rule_2"]
    assert data["issues"] == [{"index": 0, "message": "unexpected '=>' (column 6)", "text": "?x + => 1"}]
    assert any("could not be parsed" in item for item in result["warnings"])


def test_verify_rules_with_only_garbage_is_an_input_error(irr):
    result = irr().dispatch(VERIFY, {"rules": ["\x00\x01 garbage", "?x + => 1", "=> =>"]})
    assert result["error"]["code"] == "invalid_input"
    assert result["error"]["message"].startswith("none of the supplied rules can be parsed; rule 0:")
    assert len(result["error"]["details"]["issues"]) == 3


def test_verify_rules_with_only_comments_verifies_nothing(irr):
    result = irr().dispatch(VERIFY, {"rules": ["# nothing here", "   "]})
    assert ok(result)["rules"]["total"] == 0
    assert any("nothing was verified" in item for item in result["warnings"])


@pytest.mark.parametrize(
    "arguments, location",
    [
        ({"rules": []}, "$.rules"),
        ({}, "$"),
        ({"rules": [MBA_ADD], "samples": 99}, "$.samples"),
        ({"rules": [MBA_ADD], "widths": [0]}, "$.widths[0]"),
        ({"rules": ["x" * (adapter.MAX_TEXT_LENGTH + 1)]}, "$.rules[0]"),
        ({"rules": [MBA_ADD], "limit": 65}, "$.limit"),
    ],
)
def test_verify_rules_schema_bounds(irr, arguments, location):
    result = irr().dispatch(VERIFY, arguments)
    assert result["error"]["code"] == "invalid_input" and result["error"]["details"]["path"] == location


def test_verify_rules_reports_store_values(irr):
    data = ok(irr().dispatch(VERIFY, {"rules": ["[?p].d = ?x => [?p].d = 0"], "widths": [32]}))
    failure = data["rules"]["items"][0]["results"][0]
    assert failure["equivalent"] is False
    assert failure["lhs"].startswith("store(") and failure["rhs"].startswith("store(")


def test_verify_rules_translates_core_errors(irr, monkeypatch):
    registry = irr()
    errors = plugins.import_core("il-rewrite-rules", "il_rewrite", "errors")  # the modules this registry uses

    def broken_parse(*args, **kwargs):
        raise errors.ParseError("expected a list of rule strings")

    patch_core(monkeypatch, "ruleset", parse_rule_list=broken_parse)
    result = registry.dispatch(VERIFY, {"rules": [MBA_ADD]})
    assert result["error"] == {"code": "invalid_input",
                               "message": "the rules cannot be read: expected a list of rule strings"}
    monkeypatch.undo()

    def broken_verify(*args, **kwargs):
        raise errors.ConfigError("samples must be an integer between 1 and 1000000")

    patch_core(monkeypatch, "equivalence", verify_rule_widths=broken_verify)
    result = registry.dispatch(VERIFY, {"rules": [MBA_ADD]})
    assert result["error"]["code"] == "invalid_input"
    assert result["error"]["message"] == "rule rule_1 cannot be verified: samples must be an integer between 1 and 1000000"


def test_hex_value_forms():
    assert adapter._hex_value(None) is None
    assert adapter._hex_value(True) == "0x1"
    assert adapter._hex_value(255) == "0xff"
    assert adapter._hex_value(-2) == "-0x2"
    assert adapter._hex_value(("store", 16, 1, True)) == "store(0x10, 0x1, True)"
    assert adapter._hex_value("other") == "other"


# ---------------------------------------------------------------------------
# find_simplifications
# ---------------------------------------------------------------------------

BN_STATEMENTS = [
    expr("rax_1 = (rdi ^ rsi) + ((rdi & rsi) << 1)", 64, 0x180001000, function="0x180001000"),
    expr("eax = (eax | ebx) - (eax ^ ebx)", 32, 0x180001004, function="0x180001000"),
    expr("return ecx ^ ecx", 32, 0x180001008),
    expr("[rsp + 8].d = (ecx | ~ecx) + 1", 32, 0x18000100c),
    expr("rcx_6 = rcx_5 ^ &var_158", 64, 0x180001010),
    expr("if (([&var_238 + (rdx_5 << 1)].b & 1) == 0) then 108 @ 0x18000422a else 109 @ 0x180004214", 8, 0x180001014),
]


def test_find_simplifications_on_bn_statements(irr):
    registry = irr()
    analysis = {"expressions": BN_STATEMENTS, "functions": [{"address": "0x180001000", "name": "decode"}]}
    result = registry.dispatch(FIND, {"analysis": analysis, "address_width": 64})
    data = ok(result)
    findings = {item["index"]: item for item in data["findings"]["items"]}
    assert sorted(findings) == [0, 1, 2, 3]
    first = findings[0]
    assert first["address"] == "0x180001000" and first["destination"] == "rax_1"
    assert first["function"] == {"address": "0x180001000", "name": "decode"}
    assert first["before"] == "(rdi ^ rsi) + ((rdi & rsi) << 1)" and first["after"] == "rdi + rsi"
    assert first["after_with_widths"] == "(rdi::64 + rsi::64)::64"
    assert first["rules"] == ["mba_identities.add_from_xor_and"]
    assert first["steps"] == [{"rule": "mba_identities.add_from_xor_and",
                               "before": "(rdi ^ rsi) + ((rdi & rsi) << 1)", "after": "rdi + rsi"}]
    assert first["nodes_before"] == 9 and first["nodes_after"] == 3
    assert first["complete"] is True and first["stop_reason"] == "fixpoint" and first["steps_total"] == 1
    assert findings[1]["after"] == "eax & ebx" and findings[1]["destination"] == "eax"
    assert findings[2]["after"] == "0" and findings[2]["destination"] is None and findings[2]["function"] is None
    assert findings[3]["after"] == "[rsp + 8].d = 0"
    assert findings[3]["rules"] == ["opaque_predicates.or_not_self", "constant_fold"]
    assert data["expressions"] == {"supplied": 6, "parsed": 6, "simplified": 4, "unchanged": 2, "rejected": 0,
                                   "failed": 0, "unsized_nodes": 0}
    assert data["issues"] == []
    assert data["rules"]["active"] == 9 and data["rules"]["packs"] == ["opaque_predicates", "mba_identities"]
    assert data["settings"] == {"fold_constants": True, "verify_rules": True, "samples": 2000,
                                "max_iterations": 100, "address_width": 64}
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False
    assert result["warnings"] == []


def test_find_simplifications_pages_the_findings(irr):
    result = find(irr(), *BN_STATEMENTS[:4], limit=1, offset=1)
    page = ok(result)["findings"]
    assert page["returned"] == 1 and page["total"] == 4 and page["next_offset"] == 2
    assert page["items"][0]["index"] == 1 and result["meta"]["truncated"] is True


@pytest.mark.parametrize(
    "text, width, expected",
    [
        ("phi(a, a) ^ phi(a, a)", 32, "0"),
        ("call(f, x) - call(f, x)", 64, "0"),
        ('opaque("t") & ~opaque("t")', 32, "0"),
        ("-(x::16 ^ x::16)", 16, "0"),
        ("[p] ^ [p]", 32, "0"),
        ("[p] = q ^ q", 32, "[p].d = 0"),
        ("(x s< y) | ~(x s< y)", 32, "0xffffffff"),
        ("`odd name` = a ^ a", 8, "0"),
        ("x#1 = x#0 ^ x#0", 8, "0"),
        ("low.d(rdx_6 + 1) ^ low.d(rdx_6 + 1)", 32, "0"),
    ],
)
def test_find_simplifications_node_kinds(irr, text, width, expected):
    data = ok(find(irr(), expr(text, width), address_width=64))
    assert data["findings"]["items"][0]["after"] == expected, data


def test_find_simplifications_normalizes_bn_spellings(irr):
    registry = irr()
    cases = [
        ("result = (rdx_6 + 1).d ^ (rdx_6 + 1).d", "0"),
        ("result = rdx_6.d ^ rdx_6.d", "0"),
        ("result = &var_18 ^ &var_18", "0"),
        ("result = (&var_18 + 4) - (&var_18 + 4)", "0"),
    ]
    for text, expected in cases:
        data = ok(find(registry, expr(text, 32)))
        assert data["findings"]["items"][0]["after"] == expected, (text, data)


def test_find_simplifications_leaves_call_parens_and_functions_alone(irr):
    registry = irr()
    # zx.q(...) is a function call, not a low part; its operand has no width in the text.
    result = find(registry, expr("rax = zx.q(eax ^ eax)", 64))
    data = ok(result)
    assert data["findings"]["total"] == 0 and data["expressions"]["unsized_nodes"] == 3
    assert any("no known width" in item for item in result["warnings"])
    blocked = data["rules"]["blocked"]
    assert blocked and blocked[0]["rule"] == "opaque_predicates.xor_self"
    assert blocked[0]["reason"] == "an operand of unknown width cannot be verified"
    # with an explicit width the rule can be verified and fires
    data = ok(find(registry, expr("rax = zx.q(eax::32 ^ eax::32)", 64)))
    assert data["findings"]["items"][0]["after"] == "0"
    # '(...).d' after a call paren is not rewritten: the text stays unparsable
    data = ok(find(registry, expr("rax = zx.q(eax).d", 64), expr("eax ^ eax", 32)))
    assert data["issues"][0]["index"] == 0


def test_find_simplifications_reports_unparsable_text(irr):
    registry = irr()
    result = find(
        registry,
        expr("rcx = zx.q(rcx.ecx + 4)", 64, 0x10),
        expr("rax_1 = (rdi ^ rsi) + ((rdi &", 64, 0x14),  # truncated
        expr("eax = eax < ebx", 32, 0x18),
        expr("eax = eax ^ eax", 32, 0x1c),
    )
    data = ok(result)
    assert data["expressions"]["rejected"] == 3 and data["expressions"]["simplified"] == 1
    first, second, third = data["issues"]
    assert first["address"] == "0x10" and first["parsed_text"] == "zx.q(rcx.ecx + 4)"
    assert "variable fields such as rcx.ecx" in first["message"]
    assert second["index"] == 1 and second["text"] == "rax_1 = (rdi ^ rsi) + ((rdi &"
    assert "ambiguous comparison '<'" in third["message"] and third["parsed_text"] is None
    assert any("3 of 4 expressions were not analysed" in item for item in result["warnings"])


def test_find_simplifications_strict_syntax(irr):
    registry = irr()
    data = ok(find(registry, expr("&var_18 ^ &var_18", 64), expr("eax ^ eax", 32), normalize=False))
    assert "write opaque(\"&name\") for an address-of" in data["issues"][0]["message"]
    assert data["issues"][0]["parsed_text"] is None
    result = find(registry, expr("rax = rax ^ rax"), normalize=False)
    assert result["error"]["code"] == "invalid_input"
    assert "only memory stores" in result["error"]["message"]


@pytest.mark.parametrize(
    "text",
    ["", "\x00\x00\x00\xff\xfe garbage", "if (", "MZ\x90\x00\x03", "eax = ", "eax = eax ^", "((((", "?x ^ ?x"],
)
def test_find_simplifications_garbage_is_an_input_error(irr, text):
    item = expr(text or "x", 32)
    if not text:
        item["text"] = ""
    result = find(irr(), item)
    assert result["ok"] is False and result["error"]["code"] == "invalid_input"
    assert result["data"] is None


def test_find_simplifications_empty_input_is_an_input_error(irr):
    registry = irr()
    for analysis in ({"expressions": []}, {}, {"expressions": [{"address": "0x1", "text": "a"}]},
                     {"expressions": [expr("a ^ a")], "extra": 1}):
        result = registry.dispatch(FIND, {"analysis": analysis})
        assert result["error"]["code"] == "invalid_input", analysis
    assert registry.dispatch(FIND, {})["error"]["code"] == "invalid_input"
    result = registry.dispatch(FIND, {"analysis": {"expressions": [expr("a ^ a", 0)]}})
    assert result["error"]["details"]["path"] == "$.analysis.expressions[0].width"


def test_find_simplifications_inconsistent_widths(irr):
    result = find(irr(), expr("a::32 + b::32", 64), expr("eax ^ eax", 32))
    data = ok(result)
    assert data["issues"][0]["index"] == 0
    assert "disagree with each other or with width 64" in data["issues"][0]["message"]


def test_find_simplifications_with_user_rules(irr):
    registry = irr()
    rules = ["or_plus_and: (?x | ?y) + (?x & ?y) => ?x + ?y", "wrong: ?x + ?x => ?x", "?x + => 1"]
    result = find(registry, expr("(a | b) + (a & b)", 32), expr("c + c", 32), rules=rules, packs=[])
    data = ok(result)
    assert [item["after"] for item in data["findings"]["items"]] == ["a + b"]
    assert data["rules"]["active"] == 1 and data["rules"]["packs"] == []
    assert data["rules"]["user_rules"] == [{"index": 0, "name": "or_plus_and",
                                            "text": "or_plus_and: (?x | ?y) + (?x & ?y) => ?x + ?y", "verified": True}]
    rejected = data["rules"]["rejected"]
    assert [item["index"] for item in rejected] == [2, 1]
    assert rejected[1]["message"].startswith("rejected: NOT equivalent")
    assert any("2 supplied rules were rejected" in item for item in result["warnings"])
    # without verification the wrong rule is accepted and fires (as with the plugin's verifyUserRules off)
    data = ok(find(registry, expr("c + c", 32), rules=["wrong: ?x + ?x => ?x"], packs=[], verify_rules=False))
    assert data["findings"]["items"][0]["after"] == "c"
    assert data["rules"]["user_rules"][0]["verified"] is False


def test_find_simplifications_settings(irr):
    registry = irr()
    item = expr("(a ^ a) | (2 + 3)", 32)
    folded = ok(find(registry, item, packs=["opaque_predicates"]))
    assert folded["findings"]["items"][0]["after"] == "5"
    plain = ok(find(registry, item, packs=["opaque_predicates"], fold_constants=False))
    assert plain["findings"]["items"][0]["after"] == "2 + 3"
    limited = find(registry, item, packs=["opaque_predicates"], max_iterations=1, samples=100)
    data = ok(limited)
    assert data["findings"]["items"][0]["complete"] is False
    assert data["findings"]["items"][0]["stop_reason"] == "max_iterations"
    assert data["settings"]["max_iterations"] == 1 and data["settings"]["samples"] == 100
    assert data["settings"]["address_width"] is None
    assert any("stopped before a fixpoint" in warning for warning in limited["warnings"])


def test_find_simplifications_without_rules(irr):
    registry = irr()
    result = find(registry, expr("2 + 3", 32), packs=[])
    assert ok(result)["findings"]["items"][0]["after"] == "5"
    assert any("only constant folding ran" in item for item in result["warnings"])
    result = find(registry, expr("2 + 3", 32), packs=[], fold_constants=False)
    assert ok(result)["findings"]["total"] == 0
    assert any("nothing can simplify" in item for item in result["warnings"])
    assert any("no simplification was found" in item for item in result["warnings"])


def test_find_simplifications_unknown_pack(irr):
    result = find(irr(), expr("a ^ a"), packs=["opaque_predicates", "bogus"])
    assert result["error"]["code"] == "invalid_input" and "unknown rule pack 'bogus'" in result["error"]["message"]


def test_find_simplifications_warns_about_unfit_constants(irr):
    result = find(irr(), expr("al ^ 0x1ff", 8), expr("bl ^ -1", 8))
    assert ok(result)["expressions"]["parsed"] == 2
    assert any("1 constants do not fit" in item for item in result["warnings"])


def test_find_simplifications_odd_widths(irr):
    # no load size fits 12 bits: the loads stay unsized (their 64-bit addresses are sized)
    data = ok(find(irr(), expr("[p] ^ [p]", 12), address_width=64))
    assert data["expressions"]["unsized_nodes"] == 2
    data = ok(find(irr(), expr("[p] ^ [p]", 12)))  # without address_width the addresses stay unsized too
    assert data["expressions"]["unsized_nodes"] == 4


def test_find_simplifications_caps_issues_and_blocked(irr, monkeypatch):
    registry = irr()
    monkeypatch.setattr(adapter, "MAX_ISSUES", 1)
    monkeypatch.setattr(adapter, "MAX_BLOCKED", 0)
    result = find(registry, expr("a <", 32), expr("b <", 32), expr("zx.q(e ^ e)", 64), expr("c ^ c", 32))
    data = ok(result)
    assert len(data["issues"]) == 1 and data["expressions"]["rejected"] == 2
    assert data["rules"]["blocked"] == []
    assert result["meta"]["truncated"] is True
    assert any("only the first 1 issues" in item for item in result["warnings"])
    assert any("blocked rule uses are listed" in item for item in result["warnings"])


def test_find_simplifications_counts_engine_failures(irr, monkeypatch):
    registry = irr()
    real_import = plugins.import_core
    core = real_import("il-rewrite-rules", "il_rewrite")

    class FailingEngine:
        def __init__(self, rules, **kwargs):
            self.rules = rules

        def simplify(self, expression, max_iterations):
            raise core.ExprError("expression has more than 4096 nodes")

    patch_core(monkeypatch, "", RewriteEngine=FailingEngine)
    result = find(registry, expr("a ^ a", 32), expr("b ^ b", 32))
    data = ok(result)  # the plugin counts engine errors and moves on; so does the adapter
    assert data["expressions"]["failed"] == 2 and data["expressions"]["parsed"] == 2
    assert data["findings"]["total"] == 0
    assert data["issues"][1]["index"] == 1
    assert data["issues"][1]["message"] == ("the rewrite engine failed on this expression: "
                                            "expression has more than 4096 nodes")
    assert any("2 of 2 expressions were not analysed" in item for item in result["warnings"])


def test_find_simplifications_translates_rule_set_errors(irr, monkeypatch):
    registry = irr()
    core = plugins.import_core("il-rewrite-rules", "il_rewrite")

    def broken(*args, **kwargs):
        raise core.ConfigError("samples must be an integer between 1 and 1000000")

    patch_core(monkeypatch, "ruleset", build_rule_set=broken)
    result = find(registry, expr("a ^ a", 32))
    assert result["error"] == {"code": "invalid_input",
                               "message": "the rule set cannot be built: samples must be an integer between 1 and 1000000"}


def test_find_simplifications_core_timeout(irr, monkeypatch):
    import time

    registry = irr()
    real_import = plugins.import_core
    canonical = real_import("il-rewrite-rules", "il_rewrite", "canonical")

    def slow_check(expression):
        time.sleep(0.3)
        return canonical.is_consistent(expression)

    patch_core(monkeypatch, "canonical", is_consistent=slow_check)
    arguments = {"analysis": {"expressions": [expr("a ^ a", 32), expr("b ^ b", 32)]}}
    result = registry.dispatch(FIND, arguments, deadline=time.monotonic() + 0.2)
    assert result["error"]["code"] == "timeout"


# ---------------------------------------------------------------------------
# the Binary Ninja text normalizer, directly
# ---------------------------------------------------------------------------

@pytest.fixture
def normalize(irr):
    irr()  # skips without a checkout
    lexer = plugins.import_core("il-rewrite-rules", "il_rewrite", "lexer")
    pattern = plugins.import_core("il-rewrite-rules", "il_rewrite", "pattern")
    return lambda text: adapter._normalize(lexer, pattern, text)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("rax_1 = rdi + 1", ("rdi + 1", "rax_1")),
        ("return rdi", ("rdi", None)),
        ("return", ("return", None)),
        ("if (a == 0) then 1 @ 0x10 else 2 @ 0x20", ("(a == 0)", None)),
        ("if ([p].b == 0)", ("if ([p].b == 0)", None)),
        ("if (a == 0) then", ("(a == 0)", None)),
        ("a & b", ("a & b", None)),
        ("&a + (b) & c", ('opaque("&a") + (b) & c', None)),
        ("[p] & `x\"y`", ('[p] & `x"y`', None)),
        ("~&`odd\"name`", ('~opaque("&`odd\\"name`")', None)),
        ("(a + 1).d", ("low.d(a + 1)", None)),
        ("((a)).q", ("low.q((a))", None)),
        ("x.b + (y.w)", ("low.b(x) + (low.w(y))", None)),
        ("zx.q(eax)", ("zx.q(eax)", None)),
        ("sx.d(e).d", ("sx.d(e).d", None)),
        ("a).d", ("a).d", None)),
        ("[p](a).d", ("[p](a).d", None)),
        ("&v.d", ('opaque("&v.d")', None)),
        ("rdi_1 = &cPInfo.LeadByte", ('opaque("&cPInfo.LeadByte")', "rdi_1")),
        ("&s.a.b & x", ('opaque("&s.a.b") & x', None)),
        ("x.b.d", ("low.b(x).d", None)),
        ("(a).q(b)", ("(a).q(b)", None)),
        ("rcx.ecx", ("rcx.ecx", None)),
        ("eax = (rdx_6 + 1).d", ("low.d(rdx_6 + 1)", "eax")),
    ],
)
def test_normalize_spellings(normalize, text, expected):
    assert normalize(text) == expected


def test_normalize_raises_the_core_error_for_untokenizable_text(normalize):
    errors = plugins.import_core("il-rewrite-rules", "il_rewrite", "errors")
    with pytest.raises(errors.ParseError):
        normalize("a >> 2")


# ---------------------------------------------------------------------------
# real system binaries (gated): no tool of this plugin reads a file
# ---------------------------------------------------------------------------

@requires_real_binaries
@pytest.mark.real_binaries
def test_no_tool_accepts_a_real_binary(irr):
    binaries = system_binaries()
    if not binaries:
        pytest.skip("no system binary found on this machine")
    registry = irr(allowed_roots=tuple(os.path.dirname(path) for path in binaries))
    for path in binaries:
        for name, arguments in ((LIST, {"path": path}), (VERIFY, {"rules": [MBA_ADD], "path": path}),
                                (FIND, {"analysis": {"expressions": [expr("a ^ a")]}, "path": path})):
            result = registry.dispatch(name, arguments)
            assert result["error"]["code"] == "invalid_input", (name, path)
            assert result["meta"]["bytes_read"] == 0


# ---------------------------------------------------------------------------
# hardening: stopping inside the core, response-size fitting, echo clipping
# ---------------------------------------------------------------------------

def test_stop_probe_is_a_no_op_until_the_call_must_stop():
    import threading

    stop = threading.Event()
    ctx = types.SimpleNamespace(should_stop=stop.is_set)
    probe = adapter._stop_probe(ctx)
    assert probe(object()) is None  # no verdict: the core keeps the sampled result unchanged
    stop.set()
    with pytest.raises(adapter._Stopped):
        probe(object())
    assert not issubclass(adapter._Stopped, Exception)  # the core swallows Exception from a prover


def test_verify_rules_stops_inside_the_equivalence_checker(irr, monkeypatch):
    import threading

    registry = irr()
    cancel = threading.Event()
    real = plugins.import_core("il-rewrite-rules", "il_rewrite", "equivalence").verify_rule_widths
    calls = []

    def cancelling_verify(rule, widths, samples, seed, prover=None, **kwargs):
        calls.append(prover)
        cancel.set()  # the call is cancelled while the checker runs; the probe or the stop callback must end it
        return real(rule, widths, samples, seed, prover=prover, **kwargs)

    patch_core(monkeypatch, "equivalence", verify_rule_widths=cancelling_verify)
    result = registry.dispatch(VERIFY, {"rules": [MBA_ADD], "widths": [64, 32]}, cancel_event=cancel)
    assert result["ok"] is False and result["error"]["code"] == "cancelled"
    assert len(calls) == 1 and callable(calls[0])


def test_find_simplifications_stops_while_verifying_user_rules(irr, monkeypatch):
    import threading

    registry = irr()
    cancel = threading.Event()
    real = plugins.import_core("il-rewrite-rules", "il_rewrite", "ruleset").build_rule_set

    def cancelling_build(*args, **kwargs):
        assert callable(kwargs["prover"])
        cancel.set()
        return real(*args, **kwargs)

    patch_core(monkeypatch, "ruleset", build_rule_set=cancelling_build)
    result = registry.dispatch(
        FIND, {"analysis": {"expressions": [expr("a ^ a", 32)]}, "rules": ["r: (?x | ?y) + (?x & ?y) => ?x + ?y"]},
        cancel_event=cancel)
    assert result["ok"] is False and result["error"]["code"] == "cancelled"


def test_find_simplifications_results_match_without_the_probe(irr):
    # the probe sits in the prover slot but proves nothing: verification results are the core's own
    registry = irr()
    ruleset = plugins.import_core("il-rewrite-rules", "il_rewrite", "ruleset")
    rules = ["or_plus_and: (?x | ?y) + (?x & ?y) => ?x + ?y", "wrong: ?x + ?x => ?x"]
    plain = ruleset.build_rule_set((), rules, None, verify=True, samples=2000)
    data = ok(find(registry, expr("(a | b) + (a & b)", 32), rules=rules, packs=[]))
    assert [item["name"] for item in data["rules"]["user_rules"]] == [entry.rule.name for entry in plain.user_entries]
    assert [item["message"] for item in data["rules"]["rejected"]] == [issue.message for issue in plain.issues]


def test_find_simplifications_fits_the_findings_page_to_the_response_limit(irr, monkeypatch):
    registry = irr()
    monkeypatch.setattr(adapter, "FINDINGS_SHARE", 0.0)  # the 4 KiB floor
    items = [expr(f"(v{index} ^ w) + ((v{index} & w) << 1)", 64, 0x1000 + index) for index in range(40)]
    result = find(registry, *items, limit=1000)
    page = ok(result)["findings"]
    assert 0 < page["returned"] < 40 and page["total"] == 40
    assert page["next_offset"] == page["returned"] and page["truncated"] is True
    assert result["meta"]["truncated"] is True
    assert any(f"continue with offset={page['returned']}" in item for item in result["warnings"])
    rest = ok(find(registry, *items, limit=1000, offset=page["next_offset"]))["findings"]
    assert rest["items"][0]["index"] == page["returned"]


def test_verify_rules_fits_the_page_to_the_response_limit(irr, monkeypatch):
    registry = irr()
    monkeypatch.setattr(adapter, "VERIFY_SHARE", 0.0)
    rules = [f"r{index}: ?x ^ {index} ^ {index} => ?x" for index in range(12)]
    result = registry.dispatch(VERIFY, {"rules": rules, "widths": [8, 16, 32, 64], "limit": 12})
    page = ok(result)["rules"]
    assert 0 < page["returned"] < 12 and page["next_offset"] == page["returned"]
    assert result["meta"]["truncated"] is True


def test_find_simplifications_clips_echoed_text(irr):
    registry = irr()
    garbage = "x = " + "&a ^ " * 1300 + "a"  # normalizes to a much longer text that still does not parse
    leaves = [f"?w{index}_" + "n" * 56 for index in range(32)]  # a long rule within the core's node limit
    while len(leaves) > 1:
        leaves = [f"({leaves[i]} + {leaves[i + 1]})" for i in range(0, len(leaves), 2)]
    result = find(registry, expr(garbage, 32), expr("b ^ b", 32), rules=[f"long: {leaves[0]} => {leaves[0]}"],
                  packs=[], verify_rules=False)
    data = ok(result)
    issue = data["issues"][0]
    assert len(issue["text"]) == adapter.MAX_ECHO_CHARS and issue["text"].endswith("...")
    assert len(issue["parsed_text"]) == adapter.MAX_ECHO_CHARS and issue["parsed_text"].startswith('opaque("&a")')
    assert len(data["rules"]["user_rules"][0]["text"]) == adapter.MAX_ECHO_CHARS
    assert adapter._clip(None) is None and adapter._clip("short") == "short"


def test_verify_rules_stops_a_check_the_probe_never_sees(irr, monkeypatch):
    # An exhaustive or failing check never reaches the prover slot, so only the core's own stop callback can
    # end it: the adapter must pass ctx.should_stop to the equivalence checker.
    import threading

    registry = irr()
    cancel = threading.Event()
    real = plugins.import_core("il-rewrite-rules", "il_rewrite", "equivalence").verify_rule_widths
    seen = []

    def cancelling_verify(rule, widths, samples, seed, **kwargs):
        seen.append(kwargs.get("should_stop"))
        cancel.set()
        return real(rule, widths, samples, seed, **kwargs)

    patch_core(monkeypatch, "equivalence", verify_rule_widths=cancelling_verify)
    result = registry.dispatch(VERIFY, {"rules": ["wrong: ?x + ?x => ?x"], "widths": [8]}, cancel_event=cancel)
    assert result["ok"] is False and result["error"]["code"] == "cancelled"
    assert len(seen) == 1 and callable(seen[0])


def test_find_simplifications_passes_the_stop_callback_to_rule_verification(irr, monkeypatch):
    import threading

    registry = irr()
    cancel = threading.Event()
    real = plugins.import_core("il-rewrite-rules", "il_rewrite", "ruleset").build_rule_set
    built = []

    def cancelling_build(*args, **kwargs):
        cancel.set()
        built.append(real(*args, **kwargs))
        return built[-1]

    patch_core(monkeypatch, "ruleset", build_rule_set=cancelling_build)
    result = registry.dispatch(
        FIND, {"analysis": {"expressions": [expr("a ^ a", 32)]}, "rules": ["wrong: ?x + ?x => ?x"]},
        cancel_event=cancel)
    assert result["ok"] is False and result["error"]["code"] == "cancelled"
    assert built[0].interrupted is True  # the core stopped verifying (a failing check never calls the probe)


def test_verify_rules_returns_the_rules_finished_before_the_deadline(irr, monkeypatch):
    import time

    registry = irr()
    real = plugins.import_core("il-rewrite-rules", "il_rewrite", "equivalence").verify_rule_widths
    deadline = time.monotonic() + 0.3
    calls = []

    def slow_second_rule(rule, widths, samples, seed, **kwargs):
        calls.append(rule.name)
        if rule.name == "r1":
            time.sleep(max(0.0, deadline - time.monotonic()) + 0.02)  # the deadline passes inside this check
        return real(rule, widths, samples, seed, **kwargs)

    patch_core(monkeypatch, "equivalence", verify_rule_widths=slow_second_rule)
    rules = [f"r{index}: ?x ^ {index} ^ {index} => ?x" for index in range(3)]
    result = registry.dispatch(VERIFY, {"rules": rules, "widths": [8]}, deadline=deadline)
    page = ok(result)["rules"]
    assert [item["name"] for item in page["items"]] == ["r0"]
    assert page["returned"] == 1 and page["total"] == 3
    assert page["truncated"] is True and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True
    assert any("continue with offset=1" in item for item in result["warnings"])
    assert "r2" not in calls


def test_fit_clips_an_item_that_alone_exceeds_its_share():
    marks = []
    ctx = types.SimpleNamespace(config=types.SimpleNamespace(max_response_bytes=0), mark_truncated=marks.append)
    big = {"index": 0, "before": "a" * 6000, "after": "b" * 6000, "rules": ["r"],
           "steps": [{"rule": "r", "before": "c" * 3000, "after": "d" * 3000} for _ in range(32)], "steps_total": 40}
    page = {"items": [big, dict(big, index=1)], "total": 2, "offset": 0, "limit": 2, "returned": 2,
            "truncated": False, "next_offset": None}
    fitted = adapter._fit(ctx, page, 0.0, "findings")
    assert fitted["returned"] == 1 and fitted["next_offset"] == 1 and fitted["truncated"] is True
    item = fitted["items"][0]
    assert adapter._json_size(item) <= 4096  # the floor of the share
    assert len(item["steps"]) < 32
    assert item["before"].endswith("...") and item["steps_total"] == 40 and item["index"] == 0
    assert big["before"] == "a" * 6000 and len(big["steps"]) == 32  # the original is not changed
    assert any("alone exceeds its share" in message and "steps_total" in message for message in marks)


def test_find_simplifications_clips_a_finding_larger_than_the_response_share(irr, monkeypatch):
    registry = irr()
    monkeypatch.setattr(adapter, "FINDINGS_SHARE", 0.0)  # the 4 KiB floor
    text = " + ".join(f"((v{index} ^ w{index}) + ((v{index} & w{index}) << 1))" for index in range(60))
    assert len(text) < adapter.MAX_TEXT_LENGTH
    result = find(registry, expr(text, 64))
    page = ok(result)["findings"]
    assert page["returned"] == 1 and page["total"] == 1
    finding = page["items"][0]
    assert adapter._json_size(finding) <= 4096
    assert finding["before"].endswith("...")
    assert any("alone exceeds its share" in item for item in result["warnings"])
