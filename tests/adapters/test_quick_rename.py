"""quick-rename adapter tests (need a quick-rename checkout: see the plugin_registry fixture).

Every input is built in the test: function models in the plugin's JSON expression-model format, signature
files written to ``tmp_path`` and the bundled ``tests/fixtures/tiny_pe.bin``.  Tests that read system files
are gated behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import copy
import glob
import os
from types import SimpleNamespace

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import quick_rename as adapter
from bn_orchestrator.adapters.base import StrictValidator, ToolSpec
from bn_orchestrator.envelope import BN_ANALYSIS, NONE, RAW_BYTES
from bn_orchestrator.manifest import load_fragments
from conftest import PLUGIN_ROOTS
from fixtures.builders import build_elf_header
from realbin import requires_real_binaries, system_binaries

PROPOSE = "quick-rename.propose_names"
CLASSIFY = "quick-rename.classify_variables"
PARSE = "quick-rename.parse_signatures"
RESOLVE = "quick-rename.resolve_signatures"


def var(name):
    return {"k": "var", "name": name}


def const(value):
    return {"k": "const", "value": value}


def call(target, *args, ret=None):
    return {"k": "call", "target": target, "args": list(args), "ret": ret}


def assign(dst, src):
    return {"k": "assign", "dst": dst, "src": src}


#: sub_401000 opens a file, resolves VirtualAlloc, reads into its parameter and closes the handle.
FUNC = {
    "name": "sub_401000",
    "address": "0x401000",
    "arch": "x86_64",
    "vars": [
        {"name": "rax", "type": "HANDLE", "source": "register", "storage_registers": ["rax", "eax"]},
        {"name": "rax_1", "auto": True, "type": "void*"},
        {"name": "var_18", "source": "stack", "storage_offset": -24, "type": "char*"},
        {"name": "rcx", "auto": True, "type": "int64_t"},
        {"name": "hModule", "auto": False, "type": "HMODULE"},
        {"name": "rdx_2", "auto": True, "type": "uint32_t"},
    ],
    "params": ["rcx"],
    "stmts": [
        assign("var_18", {"k": "str", "value": "C:\\Windows\\win.ini"}),
        assign("rax", call("CreateFileW", var("var_18"), const(0x80000000), const(1), const(0), const(3),
                           const(0), const(0))),
        assign("rax_1", call("GetProcAddress", var("hModule"), {"k": "str", "value": "VirtualAlloc"})),
        call("ReadFile", var("rax"), var("rcx"), const(16), {"k": "addr", "expr": var("rdx_2")}, const(0)),
        call("CloseHandle", var("rax")),
    ],
}


@pytest.fixture
def qr(plugin_registry):
    return plugin_registry("quick-rename")


def propose(registry, functions=None, **arguments):
    analysis = arguments.pop("analysis", None) or {"functions": functions or [copy.deepcopy(FUNC)]}
    return registry.dispatch(PROPOSE, dict(arguments, analysis=analysis))


def renames(result, index=0):
    return {item["old"]: item["new"] for item in result["data"]["functions"]["items"][index]["renames"]}


# ---------------------------------------------------------------------------
# schema validity and agreement with the core
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    assert [spec.name for spec in adapter.TOOLS] == [PROPOSE, CLASSIFY, PARSE, RESOLVE]
    requirements = {spec.name: spec.requirement for spec in adapter.TOOLS}
    assert requirements == {PROPOSE: BN_ANALYSIS, CLASSIFY: BN_ANALYSIS, PARSE: RAW_BYTES, RESOLVE: NONE}
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec)
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) <= set(spec.data_schema["properties"])
        assert len(spec.name) <= 40
        assert (spec.requirement == BN_ANALYSIS) == bool(spec.bn_sources)


def test_manifest_lists_exactly_the_tools():
    fragment = next(item for item in load_fragments() if item["plugin_id"] == "quick-rename")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["package"] == adapter.PACKAGE == plugins.KNOWN_PLUGINS[adapter.PLUGIN_ID]


def test_adapter_constants_match_the_core(plugin_registry):
    plugin_registry("quick-rename")  # skips (or fails on CI) without a checkout
    manager = plugins.PluginManager(PLUGIN_ROOTS)

    def core(module):
        return manager.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, module)

    assert adapter.RULE_NAMES == core("rules").RULE_NAMES
    detector = core("detector")
    assert set(adapter.SOURCES) == {detector.SOURCE_REGISTER, detector.SOURCE_STACK, detector.SOURCE_FLAG,
                                    detector.SOURCE_OTHER}
    engine, signatures, models = core("engine"), core("signatures"), core("models")
    assert adapter.MAX_SKIPS == engine.MAX_SKIPS and adapter.MAX_PASSES == engine.MAX_PASSES
    assert adapter.MAX_PARAMS == signatures.MAX_PARAMS and adapter.MAX_PROBLEMS == signatures.MAX_ERRORS
    assert adapter.MAX_SIGNATURE_FILE_BYTES == signatures.MAX_SIGNATURE_FILE_BYTES
    assert adapter.MAX_NAME_CHARS == models.MAX_NAME_LENGTH and adapter.MAX_TYPE_CHARS == models.MAX_TYPE_LENGTH
    assert adapter.MAX_VARIABLES < models.MAX_VARS and adapter.MAX_STATEMENTS < models.MAX_STMTS
    assert adapter.MAX_RULE_ERRORS >= len(adapter.RULE_NAMES) * engine.MAX_PASSES


def test_missing_plugin_still_lists_every_tool(registry, tmp_path):
    header = tmp_path / "sigs.h"
    header.write_text("int f(int x);\n", encoding="utf-8")
    arguments = {
        PROPOSE: {"analysis": {"functions": [FUNC]}},
        CLASSIFY: {"analysis": {"variables": [{"name": "rax"}]}},
        PARSE: {"path": str(header)},
        RESOLVE: {"names": ["strcpy"]},
    }
    for name, args in arguments.items():
        assert registry.get(name) is not None
        assert registry.dispatch(name, args)["error"]["code"] == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# quick-rename.propose_names
# ---------------------------------------------------------------------------

def test_propose_names_happy_path(qr):
    result = propose(qr)
    assert result["ok"] is True, result["error"]
    function = result["data"]["functions"]["items"][0]
    assert renames(result) == {
        "rax": "hFile",
        "rax_1": "pfnVirtualAlloc",
        "var_18": "str_c_windows_win_ini",
        "rcx": "lpBuffer",
        "rdx_2": "NumberOfBytesRead",
    }
    by_old = {item["old"]: item for item in function["renames"]}
    assert by_old["rax_1"]["rules"] == ["resolved_import"]
    assert by_old["rax_1"]["evidence"] == ['GetProcAddress("VirtualAlloc")']
    assert by_old["rdx_2"]["evidence"] == ["address passed as argument 4 (lpNumberOfBytesRead) of ReadFile"]
    assert "hModule" not in renames(result)  # a person's name is never touched
    assert function["address"] == "0x401000" and function["arch"] == "x86_64"
    assert function["variables"] == {"total": 6, "renamable": 5, "classified": 2}
    assert function["converged"] is True and function["skipped"] == [] and function["rule_errors"] == []
    assert function["learned_signature"] == {"name": "sub_401000", "params": ["lpBuffer"]}
    data = result["data"]
    assert data["summary"] == {"functions": 1, "renames": 5, "unconverged": 0}
    assert data["configuration"]["rules"]["pointer_prefix"] is False
    assert data["signatures"]["builtin"] > 500 and data["signatures"]["signature_file"] is None
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False
    assert result["warnings"] == []


def test_propose_names_is_deterministic(qr):
    assert propose(qr)["data"] == propose(qr)["data"]


def test_rule_switches_and_options_reach_the_core(qr):
    result = propose(qr, rules={"callee_param": False, "pointer_prefix": True}, resolved_prefix="",
                     return_fallback=False, copy_backward=False, generic_names=["hObject"])
    assert result["ok"] is True, result["error"]
    names = renames(result)
    # rax: CreateFileW's return name (callee_param is off); pointer-typed names get p_; no pfn prefix
    assert names == {"rax": "hFile", "rax_1": "p_VirtualAlloc", "var_18": "p_str_c_windows_win_ini"}
    assert "rcx" not in names and "rdx_2" not in names  # only callee_param named them
    config = result["data"]["configuration"]
    assert config["rules"]["callee_param"] is False and config["rules"]["pointer_prefix"] is True
    assert config["resolved_prefix"] == "" and config["return_fallback"] is False


def test_storage_facts_decide_renamability(qr):
    function = copy.deepcopy(FUNC)
    # a person retyped this stack variable and gave it a stack-style name of another offset: their choice
    function["vars"][2] = {"name": "var_18", "source": "stack", "storage_offset": -64, "user_defined": True}
    result = propose(qr, [function])
    assert "var_18" not in renames(result)
    assert result["data"]["functions"]["items"][0]["variables"]["renamable"] == 4


def test_learned_parameter_names_flow_to_callers(qr):
    callee = {"name": "load_settings", "arch": "x86_64", "vars": [{"name": "arg1"}], "params": ["arg1"],
              "stmts": [call("fopen", var("arg1"), {"k": "str", "value": "r"})]}
    caller = {"name": "main_loop", "arch": "x86_64", "vars": [{"name": "var_10", "source": "stack",
                                                             "storage_offset": -16}],
              "stmts": [call("load_settings", var("var_10"))]}
    learned = propose(qr, [callee, caller])
    assert learned["ok"] is True, learned["error"]
    assert renames(learned, 0) == {"arg1": "pathname"} and renames(learned, 1) == {"var_10": "pathname"}
    assert learned["data"]["signatures"]["learned"] == 1
    plain = propose(qr, [callee, caller], learn_signatures=False)
    assert renames(plain, 1) == {} and plain["data"]["signatures"]["learned"] == 0
    assert plain["data"]["functions"]["items"][0]["learned_signature"] is None


@pytest.mark.parametrize("object_name", ["this", "This", "self", "_this"])
def test_learned_signature_drops_object_pointer_names(qr, object_name):
    # as the plugin's _learned_signature: this/self name the object, never a caller's argument
    method = {"name": "Reader::load", "arch": "x86_64",
              "vars": [{"name": object_name, "auto": False}, {"name": "arg2"}], "params": [object_name, "arg2"],
              "stmts": [call("fopen", var("arg2"), {"k": "str", "value": "r"})]}
    caller = {"name": "main_loop", "arch": "x86_64", "vars": [{"name": "rcx_1"}, {"name": "rdx_1"}],
              "stmts": [call("Reader::load", var("rcx_1"), var("rdx_1"))]}
    result = propose(qr, [method, caller])
    assert result["ok"] is True, result["error"]
    learned = result["data"]["functions"]["items"][0]["learned_signature"]
    assert learned == {"name": "Reader::load", "params": [None, "pathname"]}
    assert renames(result, 1) == {"rdx_1": "pathname"}  # rcx_1 is not named after the object pointer


def test_callee_prototypes_supply_parameter_names(qr):
    function = {"name": "worker", "arch": "x86_64", "vars": [{"name": "rax"}, {"name": "rbx"}],
                "stmts": [call("DeviceOpen", var("rax"), var("rbx"))]}
    prototypes = [
        "int DeviceOpen(HANDLE hDevice, int this);",  # 'this' is dropped as the plugin drops it
        "void Unnamed(int, char *);",  # no parameter names: ignored
        "int Broken(int a",  # malformed
        "int counter;",  # not a prototype
    ]
    result = propose(qr, [function], analysis={"functions": [function], "callee_prototypes": prototypes})
    assert result["ok"] is True, result["error"]
    assert renames(result) == {"rax": "hDevice"}
    assert result["data"]["signatures"]["callee_prototypes"] == 1
    warning = next(item for item in result["warnings"] if "callee prototype problem" in item)
    assert "callee_prototypes[2]" in warning and "callee_prototypes[3]: not a function prototype" in warning


def test_many_prototype_problems_are_summarised(qr):
    function = {"name": "f", "vars": [{"name": "rax"}], "stmts": [var("rax")]}
    prototypes = [f"int Broken{index}(int a" for index in range(12)]
    result = propose(qr, analysis={"functions": [function], "callee_prototypes": prototypes})
    assert any("12 callee prototype problem(s)" in item and "and 2 more" in item for item in result["warnings"])


def test_callee_prototypes_are_filtered_for_the_callers_architecture(qr):
    # 'x0' is a register name on aarch64 (says nothing there, as in the plugin) but a usable name on x86_64
    prototypes = ["int DeviceOpen(HANDLE x0, int r12);"]
    x86 = {"name": "w", "arch": "x86_64", "vars": [{"name": "rax"}], "stmts": [call("DeviceOpen", var("rax"))]}
    arm = {"name": "v", "arch": "aarch64", "vars": [{"name": "x8"}], "stmts": [call("DeviceOpen", var("x8"))]}
    on_x86 = propose(qr, analysis={"functions": [x86], "callee_prototypes": prototypes})
    assert renames(on_x86) == {"rax": "x0"} and on_x86["data"]["signatures"]["callee_prototypes"] == 1
    on_arm = propose(qr, analysis={"functions": [arm], "callee_prototypes": prototypes})
    assert renames(on_arm) == {} and on_arm["data"]["signatures"]["callee_prototypes"] == 1  # r12 is no arm register
    both = propose(qr, analysis={"functions": [x86, arm], "callee_prototypes": ["int DeviceOpen(HANDLE x0);"]})
    assert renames(both, 0) == {"rax": "x0"} and renames(both, 1) == {}
    assert both["data"]["signatures"]["callee_prototypes"] == 1


def test_callee_prototype_total_is_capped(qr):
    function = {"name": "f", "vars": [{"name": "rax"}], "stmts": [var("rax")]}
    pairs = "int a(int x); int b(int y);"
    fits = propose(qr, analysis={"functions": [function], "callee_prototypes": [pairs] * (adapter.MAX_PROTOTYPES // 2)})
    assert fits["ok"] is True, fits["error"]
    # several prototypes per entry must not overflow the core's SignatureDB (MAX_SIGNATURES) into a crash
    many = [pairs * 100] * 100
    result = propose(qr, analysis={"functions": [function], "callee_prototypes": many})
    assert result["error"]["code"] == "limit_exceeded", result["error"]
    assert result["error"]["details"]["max_prototypes"] == adapter.MAX_PROTOTYPES


def test_engine_stops_between_rules_when_the_call_is_cancelled(qr, monkeypatch):
    import threading

    cancel = threading.Event()
    real_import = plugins.import_core

    def fake_import(plugin_id, pkg, module=""):
        module_object = real_import(plugin_id, pkg, module)
        if module != "rules":
            return module_object

        def default_rules(*args, **kwargs):
            real = module_object.default_rules(*args, **kwargs)

            class Trip:
                name = "trip"

                def apply(self, view):
                    cancel.set()  # the call is cancelled while the engine runs
                    return {}

            return [Trip()] + list(real)

        return SimpleNamespace(DEFAULT_ENABLED=module_object.DEFAULT_ENABLED, RULE_NAMES=module_object.RULE_NAMES,
                               default_rules=default_rules)

    monkeypatch.setattr(plugins, "import_core", fake_import)
    result = qr.dispatch(PROPOSE, {"analysis": {"functions": [copy.deepcopy(FUNC)]}}, cancel_event=cancel)
    assert result["ok"] is False and result["error"]["code"] == "cancelled", result["error"]


def test_signature_file_wins_over_other_sources(qr, tmp_path):
    path = tmp_path / "sigs.h"
    path.write_text("// project prototypes\nint DeviceOpen(HANDLE hWidget, int flags);\nint Broken(int a;\n",
                    encoding="utf-8")
    function = {"name": "worker", "vars": [{"name": "rax"}], "stmts": [call("DeviceOpen", var("rax"))]}
    analysis = {"functions": [function], "callee_prototypes": ["int DeviceOpen(HANDLE hDevice);"]}
    result = propose(qr, analysis=analysis, signature_path=str(path))
    assert result["ok"] is True, result["error"]
    assert renames(result) == {"rax": "hWidget"}
    assert result["data"]["signatures"]["signature_file"] == 1
    assert any("1 malformed prototype" in item for item in result["warnings"])
    assert result["meta"]["inputs"][0]["name"] == "sigs.h" and result["meta"]["bytes_read"] == path.stat().st_size


def test_signature_file_must_be_text(qr, tiny_pe, tmp_path):
    function = {"name": "f", "vars": [{"name": "rax"}], "stmts": [var("rax")]}
    analysis = {"functions": [function]}
    assert propose(qr, analysis=analysis, signature_path=tiny_pe)["error"]["code"] == "unsupported_binary"
    big = tmp_path / "big.h"
    big.write_bytes(b" " * (adapter.MAX_SIGNATURE_FILE_BYTES + 1))
    assert propose(qr, analysis=analysis, signature_path=str(big))["error"]["code"] == "limit_exceeded"
    missing = propose(qr, analysis=analysis, signature_path=str(tmp_path / "missing.h"))
    assert missing["error"]["code"] == "file_not_found"


def test_function_without_renamable_variables(qr):
    function = {"name": "plain", "vars": [{"name": "count", "auto": False}], "stmts": []}
    result = propose(qr, [function])
    assert result["ok"] is True
    assert result["data"]["functions"]["items"][0]["renames"] == []
    assert any("no variable may be renamed" in item for item in result["warnings"])
    assert any("no new names were found in the supplied data" in item for item in result["warnings"])


def test_pass_limit_reports_an_unconverged_run(qr):
    result = propose(qr, max_passes=1)
    function = result["data"]["functions"]["items"][0]
    assert function["converged"] is False and function["passes"] == 1
    assert result["data"]["summary"]["unconverged"] == 1
    assert any("pass limit" in item for item in result["warnings"])


def test_functions_are_paginated(qr):
    functions = []
    for index in range(3):
        function = copy.deepcopy(FUNC)
        function["name"] = f"sub_40{index}000"
        functions.append(function)
    result = propose(qr, functions, offset=1, limit=1)
    page = result["data"]["functions"]
    assert page["total"] == 3 and page["returned"] == 1 and page["next_offset"] == 2
    assert page["items"][0]["function"] == "sub_401000"
    assert result["data"]["summary"]["renames"] == 15 and result["meta"]["truncated"] is True


def test_unlearnable_function_name_learns_nothing(qr):
    function = copy.deepcopy(FUNC)
    function["name"] = "   "  # no usable signature name
    result = propose(qr, [function])
    assert result["ok"] is True, result["error"]
    assert result["data"]["functions"]["items"][0]["learned_signature"] is None


@pytest.mark.parametrize(
    "mutate, fragment",
    [
        (lambda f: f["stmts"].append(var("undeclared")), "undeclared variable 'undeclared'"),
        (lambda f: f["vars"].append({"name": "rax"}), "duplicate variable 'rax'"),
        (lambda f: f["stmts"].append(assign("rax", {"k": "teleport"})), "unknown node kind 'teleport'"),
        (lambda f: f["stmts"].append({"k": "call", "target": "f"}), "missing args"),
        (lambda f: f["stmts"].append({"k": "const", "value": "a lot"}), "stmts[5].value: expected an integer"),
        (lambda f: f["params"].append("nobody"), "params[1]: undeclared variable 'nobody'"),
    ],
)
def test_malformed_models_are_invalid_input(qr, mutate, fragment):
    function = copy.deepcopy(FUNC)
    mutate(function)
    result = propose(qr, [function])
    assert result["error"]["code"] == "invalid_input", result["error"]
    assert "analysis.functions[0] is not a valid function model" in result["error"]["message"]
    assert fragment in result["error"]["message"]


def test_constants_beyond_the_json_safe_range_are_text(qr):
    function = copy.deepcopy(FUNC)
    function["stmts"].append({"k": "const", "value": 1 << 200})  # a JSON integer no double holds exactly
    result = propose(qr, [function])
    assert result["error"]["code"] == "invalid_input" and "beyond +-(2**53-1)" in result["error"]["message"]
    function = copy.deepcopy(FUNC)
    function["stmts"] += [{"k": "const", "value": "0xffffffffffffffff"}, {"k": "const", "value": "-0x80"},
                          {"k": "un", "op": "neg", "expr": {"k": "const", "value": "18446744073709551615"}}]
    assert propose(qr, [function])["ok"] is True
    assert adapter._text_constants([{"k": "const", "value": " 0x10 "}, {"k": "str", "value": "0x10"}, 7]) == [
        {"k": "const", "value": 16}, {"k": "str", "value": "0x10"}, 7]


@pytest.mark.parametrize(
    "analysis, where",
    [
        ({"functions": []}, "$.analysis.functions"),
        ({"functions": [{"name": "f", "vars": []}]}, "$.analysis.functions[0]"),
        ({"functions": [{"name": "f", "vars": [], "stmts": [{"k": "goto"}]}]}, "$.analysis.functions[0].stmts[0].k"),
        ({"functions": [{"name": "f", "vars": [{"name": "x", "colour": 1}], "stmts": []}]},
         "$.analysis.functions[0].vars[0]"),
        ({"functions": [FUNC], "extra": 1}, "$.analysis"),
    ],
)
def test_schema_rejects_malformed_analysis(qr, analysis, where):
    result = qr.dispatch(PROPOSE, {"analysis": analysis})
    assert result["error"]["code"] == "invalid_input" and where in result["error"]["message"]


def test_unknown_rule_names_are_rejected(qr):
    result = propose(qr, rules={"invent_names": True})
    assert result["error"]["code"] == "invalid_input" and "$.rules" in result["error"]["message"]


def _stand_in_engine(monkeypatch, result, check_error=None):
    real_import = plugins.import_core

    def fake_import(plugin_id, pkg, module=""):
        module_object = real_import(plugin_id, pkg, module)
        if module != "engine":
            return module_object
        errors = real_import(plugin_id, pkg, "errors")

        class Engine:
            def __init__(self, rules, max_passes):
                self.rules = rules

            def run(self, model):
                return result

        def check_result(model, outcome):
            if check_error:
                raise errors.ModelError(check_error)

        return SimpleNamespace(RenameEngine=Engine, check_result=check_result)

    monkeypatch.setattr(plugins, "import_core", fake_import)


def _fake_result(**fields):
    values = dict(mapping={}, renames=(), kept=(), skipped=(), errors=(), passes=1, converged=True)
    values.update(fields)
    return SimpleNamespace(**values)


def test_engine_guarantee_violations_are_internal_errors(qr, monkeypatch):
    _stand_in_engine(monkeypatch, _fake_result(), check_error="'rax' and 'rcx' share the name 'x'")
    result = propose(qr)
    assert result["error"]["code"] == "internal_error"
    assert "broke its guarantees" in result["error"]["message"]


def test_engine_skip_cap_and_rule_errors_are_reported(qr, monkeypatch):
    skips = tuple(SimpleNamespace(rule="callee_param", var="rax", wanted=f"name{index}", reason="no unique name")
                  for index in range(adapter.MAX_SKIPS))
    _stand_in_engine(monkeypatch, _fake_result(skipped=skips, errors=("copy_prop: ValueError: boom",)))
    result = propose(qr)
    assert result["ok"] is True, result["error"]
    function = result["data"]["functions"]["items"][0]
    assert len(function["skipped"]) == adapter.MAX_SKIPS and function["skipped"][0]["proposed"] == "name0"
    assert function["rule_errors"] == ["copy_prop: ValueError: boom"]
    assert result["meta"]["truncated"] is True
    assert any("1 rule error(s)" in item for item in result["warnings"])


# ---------------------------------------------------------------------------
# quick-rename.classify_variables
# ---------------------------------------------------------------------------

def test_classify_variables(qr):
    variables = [
        {"name": "var_18", "source": "stack", "storage_offset": -24, "user_defined": True},
        {"name": "var_40", "source": "stack", "storage_offset": -24, "user_defined": True},
        {"name": "rax_1"},
        {"name": "hFile"},
        {"name": "x0", "source": "register", "storage_registers": ["x0", "w0"]},
        {"name": "arg3", "source": "register", "user_defined": True, "parameter_index": 0},
    ]
    result = qr.dispatch(CLASSIFY, {"analysis": {"arch": "aarch64", "variables": variables}})
    assert result["ok"] is True, result["error"]
    verdicts = {item["name"]: item["renamable"] for item in result["data"]["variables"]["items"]}
    assert verdicts == {"var_18": True, "var_40": False, "rax_1": False, "hFile": False, "x0": True, "arg3": False}
    rows = {item["name"]: item for item in result["data"]["variables"]["items"]}
    assert rows["var_40"]["generated_name"] is True and rows["var_40"]["decided_by"] == "storage"
    assert rows["rax_1"]["decided_by"] == "name"  # rax_1 is no aarch64 register
    assert result["data"]["arch_family"] == "aarch64" and result["data"]["summary"] == {"total": 6, "renamable": 2}


def test_classify_improve_auto_names_and_paging(qr):
    variables = [{"name": "counter", "source": "stack", "user_defined": False}, {"name": "var_8"}]
    strict = qr.dispatch(CLASSIFY, {"analysis": {"variables": variables}, "limit": 1})
    assert strict["data"]["variables"]["items"][0]["renamable"] is False
    assert strict["data"]["arch"] is None and strict["data"]["arch_family"] is None
    assert strict["data"]["variables"]["next_offset"] == 1 and strict["meta"]["truncated"] is True
    loose = qr.dispatch(CLASSIFY, {"analysis": {"variables": variables}, "improve_auto_names": True})
    assert [item["renamable"] for item in loose["data"]["variables"]["items"]] == [True, True]


def test_classify_improve_auto_names_without_source_is_reported(qr):
    # the core decides by the name alone without a source, so the option cannot apply: say so
    variables = [{"name": "hMod", "user_defined": False}, {"name": "counter", "source": "stack",
                                                           "user_defined": False}]
    result = qr.dispatch(CLASSIFY, {"analysis": {"variables": variables}, "improve_auto_names": True})
    assert result["ok"] is True, result["error"]
    verdicts = {item["name"]: item["renamable"] for item in result["data"]["variables"]["items"]}
    assert verdicts == {"hMod": False, "counter": True}
    assert len(result["warnings"]) == 1
    assert "source" in result["warnings"][0] and "hMod" in result["warnings"][0]
    assert "counter" not in result["warnings"][0]
    quiet = qr.dispatch(CLASSIFY, {"analysis": {"variables": variables}})  # option off: nothing to report
    assert quiet["warnings"] == []


def test_classify_rejects_empty_input(qr):
    result = qr.dispatch(CLASSIFY, {"analysis": {"variables": []}})
    assert result["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------
# quick-rename.parse_signatures
# ---------------------------------------------------------------------------

HEADER = """\
#include <windows.h>
/* project API */
typedef int BOOL;
HANDLE WINAPI DeviceOpen(LPCWSTR lpDeviceName, DWORD dwFlags) -> hDevice;
char *strcpy(char *dest, const char *src) -> =dest;
int printf(const char *format, ...);
int Broken(int a;
"""


def write(tmp_path, name, content):
    path = tmp_path / name
    path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    return str(path)


def test_parse_signatures_happy_path(qr, tmp_path):
    result = qr.dispatch(PARSE, {"path": write(tmp_path, "sigs.h", HEADER)})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    rows = {row["signature"]["name"]: row for row in data["signatures"]["items"]}
    assert set(rows) == {"DeviceOpen", "strcpy", "printf"}
    device = rows["DeviceOpen"]["signature"]
    assert [param["name"] for param in device["params"]] == ["lpDeviceName", "dwFlags"]
    assert device["return_name"] == "hDevice" and device["returns_param_index"] is None
    assert rows["strcpy"]["signature"]["returns_param_index"] == 0 and rows["strcpy"]["overrides_builtin"] is True
    assert rows["DeviceOpen"]["overrides_builtin"] is False and rows["printf"]["signature"]["variadic"] is True
    assert [(item["line"], item["message"]) for item in data["problems"]] == [(7, "unclosed '('")]
    assert data["summary"]["signatures"] == 3 and data["summary"]["problems"] == 1
    assert data["summary"]["ignored_declarations"] == 1 and data["summary"]["overrides_builtin"] >= 1
    assert data["file"]["name"] == "sigs.h" and data["file"]["size"] == len(HEADER.encode())
    assert any("1 malformed prototype" in item for item in result["warnings"])


def test_parse_signatures_pages_and_reads_utf16(qr, tmp_path):
    path = write(tmp_path, "wide.h", b"\xff\xfe" + "int a1(int x);\nint a2(int y);\n".encode("utf-16-le"))
    result = qr.dispatch(PARSE, {"path": path, "limit": 1})
    assert result["ok"] is True, result["error"]
    assert result["data"]["signatures"]["total"] == 2 and result["data"]["signatures"]["returned"] == 1
    assert result["meta"]["truncated"] is True and result["warnings"] == []


def test_parse_signatures_empty_file(qr, tmp_path):
    result = qr.dispatch(PARSE, {"path": write(tmp_path, "empty.h", b"")})
    assert result["ok"] is True and result["data"]["summary"]["signatures"] == 0
    assert any("declares no function prototype" in item for item in result["warnings"])


def test_parse_signatures_truncated_file(qr, tmp_path):
    result = qr.dispatch(PARSE, {"path": write(tmp_path, "cut.h", "HANDLE CreateFileW(LPCWSTR lpFileName, DWORD")})
    assert result["error"]["code"] == "analysis_failed"
    assert "no prototype could be read from cut.h" in result["error"]["message"]


def test_parse_signatures_garbage(qr, tmp_path):
    text_garbage = qr.dispatch(PARSE, {"path": write(tmp_path, "junk.txt", "@@@ ``` \x7f ;\n")})
    assert text_garbage["error"]["code"] == "analysis_failed"
    binary_garbage = qr.dispatch(PARSE, {"path": write(tmp_path, "junk.bin", bytes(range(256)) * 4)})
    assert binary_garbage["error"]["code"] == "unsupported_binary"
    assert "NUL bytes" in binary_garbage["error"]["message"]


def test_parse_signatures_refuses_executables(qr, tiny_pe, tmp_path):
    for path in (tiny_pe, write(tmp_path, "x.elf", build_elf_header())):
        result = qr.dispatch(PARSE, {"path": path})
        assert result["error"]["code"] == "unsupported_binary", path
        assert "not a signature file" in result["error"]["message"]


def test_parse_signatures_lists_at_most_the_core_problem_cap(qr, tmp_path):
    lines = ["int ok(int value);"] + [f"int bad{index}(int a;" for index in range(adapter.MAX_PROBLEMS + 5)]
    result = qr.dispatch(PARSE, {"path": write(tmp_path, "many.h", "\n".join(lines))})
    assert result["ok"] is True, result["error"]
    assert len(result["data"]["problems"]) == adapter.MAX_PROBLEMS
    assert result["data"]["summary"]["problems"] == adapter.MAX_PROBLEMS + 5
    assert result["meta"]["truncated"] is True


def test_parse_signatures_size_limit(qr, tmp_path):
    path = write(tmp_path, "huge.h", b" " * (adapter.MAX_SIGNATURE_FILE_BYTES + 1))
    assert qr.dispatch(PARSE, {"path": path})["error"]["code"] == "limit_exceeded"


def test_a_file_beyond_the_core_caps_is_a_file_problem_not_a_defect(qr, tmp_path):
    """Beyond its token cap the core keeps the prototypes completed before it and reports the rest; a file it
    read no prototype from is the file's problem, not a defect."""
    path = write(tmp_path, "tokens.h", b"a;" * 2_100_000)  # more than 2,000,000 tokens, within the byte limit
    result = qr.dispatch(PARSE, {"path": path})
    assert result["error"]["code"] == "analysis_failed", result["error"]
    assert "no prototype could be read" in result["error"]["message"]
    assert "more than 2000000 tokens" in result["error"]["message"]
    function = {"name": "f", "vars": [{"name": "rax"}], "stmts": [var("rax")]}
    proposed = propose(qr, analysis={"functions": [function]}, signature_path=path)
    assert proposed["error"]["code"] == "analysis_failed", proposed["error"]
    assert "no prototype could be read" in proposed["error"]["message"]
    head = write(tmp_path, "head.h", b"int DeviceOpen(HANDLE hWidget, int flags);\n" + b"a;" * 2_100_000)
    parsed = qr.dispatch(PARSE, {"path": head})
    assert parsed["ok"] is True, parsed["error"]
    assert [row["signature"]["name"] for row in parsed["data"]["signatures"]["items"]] == ["DeviceOpen"]
    function = {"name": "worker", "vars": [{"name": "rax"}], "stmts": [call("DeviceOpen", var("rax"))]}
    proposed = propose(qr, analysis={"functions": [function]}, signature_path=head)
    assert proposed["ok"] is True, proposed["error"]
    assert renames(proposed) == {"rax": "hWidget"}
    assert any("more than 2000000 tokens" in item for item in proposed["warnings"])


# ---------------------------------------------------------------------------
# quick-rename.resolve_signatures
# ---------------------------------------------------------------------------

def test_resolve_signatures(qr):
    result = qr.dispatch(RESOLVE, {"names": ["__imp_CreateFileA", "strcpy", "no_such_function"]})
    assert result["ok"] is True, result["error"]
    first, second, third = result["data"]["results"]
    assert first["found"] is True and first["signature"]["name"] == "CreateFileW"
    assert first["signature"]["return_name"] == "hFile" and first["lookup_keys"][:2] == ["__imp_CreateFileA",
                                                                                         "CreateFileA"]
    assert first["signature"]["params"][0] == {"name": "lpFileName", "decl": "LPCWSTR lpFileName"}
    assert second["signature"]["returns_param_index"] == 0
    assert third == {"query": "no_such_function", "found": False, "lookup_keys": ["no_such_function"],
                     "signature": None}
    assert result["data"]["summary"]["queried"] == 3 and result["data"]["summary"]["found"] == 2
    assert result["warnings"] == []


def test_resolve_signatures_nothing_found(qr):
    result = qr.dispatch(RESOLVE, {"names": ["sub_401000"]})
    assert result["ok"] is True and result["data"]["summary"]["found"] == 0
    assert any("built-in signature list" in item for item in result["warnings"])
    assert qr.dispatch(RESOLVE, {"names": []})["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------
# real system files (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

@requires_real_binaries
def test_real_executables_are_not_signature_files(plugin_registry):
    paths = system_binaries()
    if not paths:
        pytest.skip("no system binaries on this platform")
    registry = plugin_registry("quick-rename", allowed_roots=tuple(sorted({os.path.dirname(p) for p in paths})))
    for path in paths:
        result = registry.dispatch(PARSE, {"path": path})
        assert result["error"]["code"] == "unsupported_binary", path
        assert result["meta"]["inputs"][0]["format"] in ("pe", "elf", "macho", "macho_fat")


@requires_real_binaries
def test_real_windows_sdk_header(plugin_registry):
    headers = sorted(glob.glob(r"C:\Program Files (x86)\Windows Kits\10\Include\*\um\fileapi.h"))
    if not headers:
        pytest.skip("no Windows SDK header on this machine")
    registry = plugin_registry("quick-rename", allowed_roots=(os.path.dirname(headers[-1]),))
    result = registry.dispatch(PARSE, {"path": headers[-1], "limit": 1000})
    assert result["ok"] is True, result["error"]
    rows = {row["signature"]["name"]: row["signature"] for row in result["data"]["signatures"]["items"]}
    assert rows["CreateFileW"]["params"][0]["name"] == "lpFileName"
    assert result["data"]["summary"]["signatures"] > 50
