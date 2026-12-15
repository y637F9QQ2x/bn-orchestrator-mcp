"""legacy-demangler adapter tests (need a legacy-demangler checkout: see the plugin_registry fixture).

All inputs are synthetic names built here (the core demangles names, it never reads files).  The one test that
takes names from real system binaries is gated behind BN_ORCH_REAL_BINARIES and carries no coverage.

The plugin demangles Borland C++, Delphi and Metrowerks CodeWarrior names; it removed its Watcom C++ and GNU g++
2.x schemes, so names only those compilers write are honest negatives here.
"""

from __future__ import annotations

import json
import struct
import time
from typing import List, Optional

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import legacy_demangler as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, NONE, StrictValidator, ToolSpec
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS
from realbin import requires_real_binaries, system_binaries

DEMANGLE = "legacy-demangler.demangle"
SYMBOLS = "legacy-demangler.demangle_symbols"

#: A CodeWarrior binary: a destructor, a data member, a virtual table, a const method; get__2T1 at two addresses.
CW_BINARY = [
    "__dt__6CActorFv",
    "get__2T1",
    "__vt__40TObjOwnerDerivedFromIObj<12CStringTable>",
    "foo__3BarCFv",
    "main",
    "get__2T1",
]
#: A gcc 2.95 binary: only foo__Fi is also a valid CodeWarrior name; the GNU g++ 2.x-only names are not demangled.
GNU_V2_BINARY = ["bar__3fooi", "_$_3foo", "__3fooi", "foo__Fi", "main"]
#: Said wherever a name goes undemangled.
UNSUPPORTED = "Watcom C++ and GNU g++ 2.x names are not demangled"
#: A Delphi binary: the constructor proves TForm1 is a class, so its routines get a hidden Self.
DELPHI_BINARY = [
    "@Unit1@TForm1@$bctr$qqrv",
    "@Unit1@TForm1@Button1Click$qqrp14System@TObject",
    "@System@@LStrAsg$qqrpvpxv",
]
#: Names a modern MSVC/Itanium/C binary has: none of them is legacy-mangled.
MODERN_NAMES = ["?_Xlength_error@std@@YAXPEBD@Z", "_ZN3foo3barEv", "CreateFileW", "main", "__security_check_cookie"]


@pytest.fixture
def plugin_registry(tmp_path):
    """The conftest factory, but over the built-in tools and this adapter's tools only.

    The registry and dispatch path are the server's; only the catalogue is fixed, so these tests do not depend
    on which other adapters exist (adapter-contract section 15).  A missing checkout skips -- or fails on CI.
    """

    def build(*plugin_ids: str, **overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        missing = [plugin_id for plugin_id in plugin_ids if manager.package_dir(plugin_id) is None]
        if missing:
            message = f"plugin checkout not found: {', '.join(missing)} (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(list(builtin_tools()) + list(adapter.TOOLS), config)

    return build


@pytest.fixture
def registry(config):
    """No plugin roots: every legacy-demangler call must answer plugin_unavailable."""
    return Registry(list(builtin_tools()) + list(adapter.TOOLS), config)


def symbols(names, base=0x401000, step=0x10):
    return [{"name": name, "address": hex(base + index * step)} for index, name in enumerate(names)]


def demangle(plugin_registry, **arguments):
    return plugin_registry("legacy-demangler").dispatch(DEMANGLE, arguments)


def scan(plugin_registry, analysis, **arguments):
    arguments["analysis"] = analysis
    return plugin_registry("legacy-demangler").dispatch(SYMBOLS, arguments)


# ---------------------------------------------------------------------------
# tool specifications
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_match_the_manifest():
    assert [spec.name for spec in adapter.TOOLS] == [DEMANGLE, SYMBOLS]
    assert [spec.requirement for spec in adapter.TOOLS] == [NONE, BN_ANALYSIS]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec)
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        assert spec.input_schema["additionalProperties"] is False
        for name, schema in spec.input_schema["properties"].items():
            assert schema["description"].strip(), name
    demangle_spec, symbols_spec = adapter.TOOLS
    assert "path" not in demangle_spec.input_schema["properties"]
    assert symbols_spec.bn_sources == ("bn_functions", "list_exports", "list_imports", "bn_binary_info")
    assert symbols_spec.input_schema["properties"]["analysis"]["properties"]["symbols"]["maxItems"] == adapter.MAX_SYMBOLS


def test_example_arguments_validate():
    demangle_spec, symbols_spec = adapter.TOOLS
    args = demangle_spec.validate({"name": "foo__Fi"})
    assert args["borland_style"] == "auto" and "cfront_preference" not in args
    assert args["leading_underscore"] == "auto" and args["mw_extensions"] is False
    args = symbols_spec.validate({"analysis": {"symbols": [{"name": "foo__Fi"}], "platform": "linux-x86"}})
    assert args["offset"] == 0 and args["limit"] == 100


def test_the_constants_mirror_the_core(plugin_registry):
    plugin_registry("legacy-demangler")
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    core = manager.import_core("legacy-demangler", "legacy_demangler")
    reader = manager.import_core("legacy-demangler", "legacy_demangler", "reader")
    detector = manager.import_core("legacy-demangler", "legacy_demangler", "detector")
    options = manager.import_core("legacy-demangler", "legacy_demangler", "options")
    model = manager.import_core("legacy-demangler", "legacy_demangler", "model")
    assert adapter.SCHEMES == core.SCHEMES
    assert not set(adapter.SCHEMES) & set(core.RETIRED_SCHEMES)
    assert adapter.MAX_SYMBOL_LENGTH == reader.MAX_SYMBOL_LENGTH
    assert adapter.MAX_OUTPUT_LENGTH == reader.MAX_OUTPUT_LENGTH
    assert adapter.FOREIGN_PREFIXES == detector.FOREIGN_PREFIXES
    assert adapter.BORLAND_STYLES == options.BORLAND_STYLES
    assert adapter.UNDERSCORE_MODES == options.UNDERSCORE_MODES
    assert adapter.CONVENTIONS == model.CONVENTIONS
    assert set(detector.FAMILIES) == {"codewarrior", "borland"}  # only the borland family has rival renderings


def test_retired_schemes_are_not_advertised():
    """The plugin removed Watcom C++ and GNU g++ 2.x: no option, enum value or result field names them."""
    for spec in adapter.TOOLS:
        schemas = json.dumps([spec.input_schema, spec.data_schema])
        for token in ("watcom", "gnu_v2", "watcall", "cfront", "cfront_preference", "variable"):
            assert f'"{token}"' not in schemas, (spec.name, token)
        assert "Watcom C++ and GNU g++ 2.x" in spec.description and "not supported" in spec.description
    assert adapter.RESULT_SCHEMA["properties"]["scheme"]["enum"] == ["codewarrior", "borland", "delphi"]
    assert adapter.SIGNATURE_SCHEMA["properties"]["convention"]["enum"] == [None, *adapter.CONVENTIONS]
    assert adapter.SYMBOLS_DATA_SCHEMA["properties"]["voted"]["required"] == ["borland"]
    assert "cfront_preference" not in adapter.DEMANGLE_DATA_SCHEMA["properties"]["chosen_by"]["enum"]


def test_missing_plugin_still_lists_the_tools(registry):
    for name, arguments in ((DEMANGLE, {"name": "foo__Fi"}), (SYMBOLS, {"analysis": {"symbols": []}})):
        assert registry.get(name) is not None
        assert registry.dispatch(name, arguments)["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# legacy-demangler.demangle
# ---------------------------------------------------------------------------


def test_demangle_a_borland_name(plugin_registry):
    result = demangle(plugin_registry, name="  @Classes@TList@Add$qqrpv\n")
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["input"] == "@Classes@TList@Add$qqrpv" and data["mangled"] is True
    assert data["chosen"]["scheme"] == "delphi" and data["chosen"]["full"] == "Classes.TList.Add(Pointer)"
    assert data["chosen"]["components"] == ["Classes", "TList", "Add"] and data["chosen"]["separator"] == "."
    assert data["chosen_by"] == "likelier_rendering"
    assert [item["scheme"] for item in data["candidates"]] == ["delphi", "borland"]
    borland = data["candidates"][1]
    assert borland["full"] == "__fastcall Classes::TList::Add(void *)"
    assert borland["signature"] == {
        "convention": "fastcall", "member": None, "owner": None, "this_cv": None, "scope": "Classes::TList",
        "hidden_arguments": False, "parameters": ["void *"], "result": None,
    }
    assert result["warnings"] == [] and result["meta"] == {"bytes_read": 0, "truncated": False}


def test_borland_style_decides(plugin_registry):
    data = demangle(plugin_registry, name="@Classes@TList@Add$qqrpv", borland_style="borland")["data"]
    assert data["chosen"]["scheme"] == "borland" and data["chosen_by"] == "borland_style"


def test_demangle_a_codewarrior_name_with_its_full_signature(plugin_registry):
    """A CodeWarrior template function instance encodes its return type, so the signature is complete."""
    result = demangle(plugin_registry, name="max<i>__FRCiRCi_RCi")
    data = result["data"]
    assert data["chosen_by"] == "only_interpretation" and len(data["candidates"]) == 1
    chosen = data["chosen"]
    assert chosen["scheme"] == "codewarrior" and chosen["scheme_title"] == "CodeWarrior"
    assert chosen["full"] == "const int& max<int>(const int&, const int&)" and chosen["kind"] == "function"
    assert chosen["name"] == "max<int>" and chosen["parameters"] == "(const int&, const int&)"
    assert chosen["signature"] == {
        "convention": None, "member": False, "owner": None, "this_cv": None, "scope": None,
        "hidden_arguments": False, "parameters": ["const int &", "const int &"], "result": "const int &",
    }
    assert result["warnings"] == []


def test_codewarrior_members_and_data_symbols(plugin_registry):
    method = demangle(plugin_registry, name="foo__3BarCFv")["data"]["chosen"]
    assert method["full"] == "Bar::foo() const" and method["components"] == ["Bar", "foo"]
    assert method["signature"]["member"] is True and method["signature"]["owner"] == "Bar"
    assert method["signature"]["this_cv"] == "const"
    destructor = demangle(plugin_registry, name="__dt__6CActorFv")["data"]["chosen"]
    assert destructor["full"] == "CActor::~CActor()" and destructor["signature"]["hidden_arguments"] is True
    data_symbol = demangle(plugin_registry, name="get__2T1")["data"]["chosen"]
    assert data_symbol["kind"] == "data" and data_symbol["full"] == "T1::get"
    assert data_symbol["signature"]["result"] is None and "variable" not in data_symbol["signature"]


@pytest.mark.parametrize("name", ["W?foo$f(i)v", "W?x$hi", "W?$ct:Foo$n()_", "bar__3fooi", "_$_3foo", "__3fooi"])
def test_watcom_and_gnu_v2_names_are_not_demangled(plugin_registry, name):
    """The plugin removed its Watcom C++ and GNU g++ 2.x schemes: their names are honest negatives."""
    result = demangle(plugin_registry, name=name)
    assert result["ok"] is True and result["data"]["mangled"] is False
    assert result["data"]["chosen"] is None and result["data"]["candidates"] == []
    assert any(UNSUPPORTED in item for item in result["warnings"])


def test_gnu_v2_name_that_is_valid_codewarrior_reads_as_codewarrior(plugin_registry):
    data = demangle(plugin_registry, name="foo__Fi")["data"]
    assert [item["scheme"] for item in data["candidates"]] == ["codewarrior"]
    assert data["chosen"]["full"] == "foo(int)" and data["chosen_by"] == "only_interpretation"


def test_codewarrior_names_have_one_interpretation(plugin_registry):
    # Only Borland names have rival renderings, so a CodeWarrior name never needs a tie-break.
    for name, full in (("__dt__6CActorFv", "CActor::~CActor()"), ("get__Fv", "get()")):
        data = demangle(plugin_registry, name=name, schemes=["codewarrior"])["data"]
        assert data["chosen_by"] == "only_interpretation" and data["chosen"]["full"] == full


def test_schemes_restrict_the_parsers(plugin_registry):
    data = demangle(plugin_registry, name="@Classes@TList@Add$qqrpv", schemes=["borland"])["data"]
    assert [item["scheme"] for item in data["candidates"]] == ["borland"]
    assert data["chosen_by"] == "only_interpretation"
    result = demangle(plugin_registry, name="get__Fv", schemes=["delphi", "borland"])
    assert result["data"]["mangled"] is False and result["data"]["candidates"] == []
    assert result["warnings"] == [f"the name is not mangled in any enabled scheme (Borland C++, Delphi); {UNSUPPORTED}"]


def test_metrowerks_extensions_reach_the_parser(plugin_registry):
    assert demangle(plugin_registry, name="fn__F2")["data"]["mangled"] is False
    data = demangle(plugin_registry, name="fn__F2", mw_extensions=True)["data"]
    assert data["chosen"]["full"] == "fn(__vec2x32float__)"
    assert demangle(plugin_registry, name="fn__F1", mw_extensions=True)["data"]["chosen"]["full"] == "fn(__int128)"


def test_leading_underscore_follows_the_platform(plugin_registry):
    result = demangle(plugin_registry, name="_bar__3fooFi")
    assert result["data"]["chosen"]["full"] == "foo::_bar(int)" and result["data"]["strip_underscore"] is False
    assert any("no platform was given" in item for item in result["warnings"])
    result = demangle(plugin_registry, name="_bar__3fooFi", platform="windows-x86")
    assert result["data"]["chosen"]["full"] == "foo::bar(int)" and result["data"]["strip_underscore"] is True
    assert result["data"]["platform"] == "windows-x86" and result["warnings"] == []
    result = demangle(plugin_registry, name="_bar__3fooFi", platform="windows-x86", leading_underscore="keep")
    assert result["data"]["chosen"]["full"] == "foo::_bar(int)"
    # A prefixed special form is read without the prefix only where compilers add one.
    assert demangle(plugin_registry, name="___ct__3FooFv")["data"]["mangled"] is False
    result = demangle(plugin_registry, name="___ct__3FooFv", platform="windows-x86")
    assert result["data"]["chosen"]["full"] == "Foo::Foo()"


def test_lookalike_c_identifier_is_flagged(plugin_registry):
    result = demangle(plugin_registry, name="xyz__1a")
    assert result["data"]["chosen"]["plausible_without_context"] is False
    assert any("plain C identifier" in item for item in result["warnings"])


def test_foreign_and_plain_names_are_honest_negatives(plugin_registry):
    for name in ("_ZN3foo3barEv", "?foo@@YAXXZ"):
        result = demangle(plugin_registry, name=name)
        assert result["ok"] is True and result["data"]["mangled"] is False and result["data"]["chosen"] is None
        assert result["data"]["chosen_by"] is None
        assert any("Binary Ninja's own demangler" in item for item in result["warnings"])
    result = demangle(plugin_registry, name="CreateFileW")
    assert result["data"]["mangled"] is False
    assert result["warnings"] == [
        f"the name is not mangled in any enabled scheme (CodeWarrior, Borland C++, Delphi); {UNSUPPORTED}"
    ]


@pytest.mark.parametrize(
    "name",
    ["@Classes@TList@Add$qqrp", "@h$qp", "bar__3fo", "__vt__40TObj", "destroy<PUi>__4rstlFPUiP", "max<i>__FRCiRCi_"],
)
def test_truncated_names_are_not_mangled(plugin_registry, name):
    result = demangle(plugin_registry, name=name)
    assert result["ok"] is True and result["data"]["mangled"] is False and result["data"]["candidates"] == []


@pytest.mark.parametrize(
    "name, fragment",
    [
        ("hello world", "symbol name contains unsupported characters"),
        ("caf\u00e9__Fi", "symbol name contains unsupported characters"),
        ("tab\there", "symbol name contains unsupported characters"),
        ("   ", "empty symbol name"),
    ],
)
def test_garbage_names_are_input_errors(plugin_registry, name, fragment):
    result = demangle(plugin_registry, name=name)
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == "invalid_input" and fragment in result["error"]["message"]


@pytest.mark.parametrize(
    "arguments, location",
    [
        ({"name": ""}, "$.name"),
        ({"name": "a" * (adapter.MAX_SYMBOL_LENGTH + 1)}, "$.name"),
        ({}, "$"),
        ({"name": "foo__Fi", "schemes": []}, "$.schemes"),
        ({"name": "foo__Fi", "schemes": ["itanium"]}, "$.schemes[0]"),
        ({"name": "foo__Fi", "schemes": ["watcom"]}, "$.schemes[0]"),
        ({"name": "foo__Fi", "schemes": ["codewarrior", "gnu_v2"]}, "$.schemes[1]"),
        ({"name": "foo__Fi", "cfront_preference": "gnu_v2"}, "$"),
        ({"name": "foo__Fi", "borland_style": "pascal"}, "$.borland_style"),
        ({"name": "foo__Fi", "path": "C:/x.exe"}, "$"),
    ],
)
def test_schema_rejects_bad_arguments(plugin_registry, arguments, location):
    result = plugin_registry("legacy-demangler").dispatch(DEMANGLE, arguments)
    assert result["error"]["code"] == "invalid_input" and location in result["error"]["message"]


def test_special_symbol_without_signature(plugin_registry):
    chosen = demangle(plugin_registry, name="@$xt$4TFoo")["data"]["chosen"]
    assert chosen["signature"] is None and chosen["mangled"] == "@$xt$4TFoo"


def test_chosen_by_across_families(plugin_registry):
    """Rival Borland renderings go by style or likelihood; a name two families accepted would go by detection
    order (the core tries codewarrior, then borland)."""
    plugin_registry("legacy-demangler")
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    core = manager.import_core("legacy-demangler", "legacy_demangler")
    detector = manager.import_core("legacy-demangler", "legacy_demangler", "detector")
    codewarrior = core.candidates_for("__dt__6CActorFv", core.Options())[0]
    delphi, borland = core.candidates_for("@Classes@TList@Add$qqrpv", core.Options())
    assert adapter._chosen_by(detector, [codewarrior, borland], codewarrior, core.Options()) == "detection_order"
    assert adapter._chosen_by(detector, [delphi, borland], delphi, core.Options()) == "likelier_rendering"
    styled = core.Options(borland_style="borland")
    assert adapter._chosen_by(detector, [delphi, borland], borland, styled) == "borland_style"


def test_many_components_stay_bounded(plugin_registry):
    name = "@" + "@".join(["a"] * 70)
    data = demangle(plugin_registry, name=name)["data"]
    assert data["mangled"] is True and len(data["chosen"]["components"]) <= adapter.MAX_OUTPUT_LENGTH


# ---------------------------------------------------------------------------
# legacy-demangler.demangle_symbols
# ---------------------------------------------------------------------------


def test_codewarrior_binary(plugin_registry):
    result = scan(plugin_registry, {"symbols": symbols(CW_BINARY), "platform": "linux-ppc32"})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["platform"] == "linux-ppc32" and data["strip_underscore"] is False
    assert data["symbols_supplied"] == 6 and data["distinct_names"] == 5 and data["skipped_names"] == 0
    assert data["mangled_symbols"] == 5  # main is not mangled; get__2T1 appears at two addresses
    assert data["by_scheme"] == {"codewarrior": 5, "borland": 0, "delphi": 0}
    assert data["voted"] == {"borland": None} and data["preferences"] == {"borland": None}
    assert data["proven_classes"] == {"total": 0, "items": [], "truncated": False}
    rows = [(item["address"], item["mangled"]) for item in data["results"]["items"]]
    assert rows[0] == ("0x401000", "__dt__6CActorFv") and rows.count(("0x401050", "get__2T1")) == 1
    items = {item["mangled"]: item for item in data["results"]["items"]}
    assert items["__dt__6CActorFv"]["full"] == "CActor::~CActor()"
    assert items["get__2T1"]["full"] == "T1::get" and items["get__2T1"]["kind"] == "data"
    vtable = items["__vt__40TObjOwnerDerivedFromIObj<12CStringTable>"]
    assert vtable["full"] == "TObjOwnerDerivedFromIObj<CStringTable>::__vtable"
    assert items["foo__3BarCFv"]["signature"]["this_cv"] == "const"
    assert "main" not in items
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False
    assert result["warnings"] == []


def test_gnu_v2_names_are_not_demangled_in_bulk(plugin_registry):
    result = scan(plugin_registry, {"symbols": symbols(GNU_V2_BINARY), "platform": "linux-x86"})
    data = result["data"]
    assert [item["mangled"] for item in data["results"]["items"]] == ["foo__Fi"]  # also valid CodeWarrior
    assert data["by_scheme"] == {"codewarrior": 1, "borland": 0, "delphi": 0} and data["skipped_names"] == 0
    assert result["warnings"] == []


def test_delphi_classes_are_proven_and_give_methods_a_self(plugin_registry):
    data = scan(plugin_registry, {"symbols": symbols(DELPHI_BINARY), "platform": "windows-x86"})["data"]
    assert data["voted"]["borland"] == "delphi" and data["preferences"]["borland"] == "delphi"
    assert data["proven_classes"] == {"total": 1, "items": ["Unit1::TForm1"], "truncated": False}
    items = {item["mangled"]: item for item in data["results"]["items"]}
    click = items["@Unit1@TForm1@Button1Click$qqrp14System@TObject"]
    assert click["full"] == "Unit1.TForm1.Button1Click(TObject)"
    assert click["signature"]["member"] is True and click["signature"]["owner"] == "Unit1::TForm1"
    assert items["@Unit1@TForm1@$bctr$qqrv"]["defines_class"] == "Unit1::TForm1"


def test_cpp_builder_runtime_name_is_evidence(plugin_registry):
    names = DELPHI_BINARY[1:] + ["___CPPdebugHook"]
    data = scan(plugin_registry, {"symbols": symbols(names)})["data"]
    assert data["voted"]["borland"] == "borland"
    items = {item["mangled"]: item for item in data["results"]["items"]}
    assert items[DELPHI_BINARY[1]]["full"] == "__fastcall Unit1::TForm1::Button1Click(System::TObject *)"
    data = scan(plugin_registry, {"symbols": symbols(names)}, borland_style="delphi")["data"]
    assert data["preferences"]["borland"] == "delphi" and data["voted"]["borland"] == "borland"


def test_results_are_paged_and_sorted(plugin_registry):
    analysis = {"symbols": [{"name": "foo__Fi", "address": 0x2000}, {"name": "bar__3fooFi"},
                            {"name": "get__2T1", "address": "4096"}, {"name": "bar__3fooFi"}]}
    data = scan(plugin_registry, analysis)["data"]
    assert [(item["address"], item["mangled"]) for item in data["results"]["items"]] == [
        (None, "bar__3fooFi"), ("0x1000", "get__2T1"), ("0x2000", "foo__Fi"),
    ]
    result = scan(plugin_registry, analysis, offset=1, limit=1)
    page = result["data"]["results"]
    assert page["items"][0]["mangled"] == "get__2T1" and page["returned"] == 1 and page["next_offset"] == 2
    assert page["total"] == 3 and result["meta"]["truncated"] is True


def test_leading_underscore_in_bulk(plugin_registry):
    names = ["_bar__3fooFi", "_get__2T1"]
    result = scan(plugin_registry, {"symbols": symbols(names)})
    assert any("no platform was given" in item for item in result["warnings"])
    assert {item["full"] for item in result["data"]["results"]["items"]} == {"foo::_bar(int)", "T1::_get"}
    data = scan(plugin_registry, {"symbols": symbols(names), "platform": "mac-x86_64"})["data"]
    assert data["strip_underscore"] is True
    assert {item["full"] for item in data["results"]["items"]} == {"foo::bar(int)", "T1::get"}


def test_modern_binary_has_no_legacy_names(plugin_registry):
    result = scan(plugin_registry, {"symbols": symbols(MODERN_NAMES), "platform": "windows-x86_64"})
    assert result["ok"] is True
    data = result["data"]
    assert data["mangled_symbols"] == 0 and data["results"]["items"] == [] and data["distinct_names"] == 5
    assert any("no legacy-mangled name was found" in item and UNSUPPORTED in item for item in result["warnings"])


#: Rows shaped like the Binary Ninja MCP server's bn_functions answer ({name: raw name, start, short_name, ...}).
BN_FUNCTION_ROWS = [
    {"name": "`dynamic initializer for 'AppDataPathHolder''", "start": "0x180001010", "symbol_type": "FunctionSymbol"},
    {"name": "_DllMainCRTStartup", "start": "0x180001070", "symbol_type": "FunctionSymbol"},
    {"name": "@Classes@TList@Add$qqrpv", "start": "0x180002000", "symbol_type": "FunctionSymbol"},
    {"name": "@Classes@TList@$bctr$qqrv", "start": "0x180002100", "symbol_type": "FunctionSymbol"},
]


def test_bn_functions_rows_map_onto_the_analysis(plugin_registry):
    analysis = {"symbols": [{"name": row["name"], "address": row["start"]} for row in BN_FUNCTION_ROWS],
                "platform": "windows-x86"}
    result = scan(plugin_registry, analysis)
    data = result["data"]
    assert data["skipped_names"] == 1 and data["mangled_symbols"] == 2 and data["by_scheme"]["delphi"] == 2
    assert data["proven_classes"]["items"] == ["Classes::TList"]
    add = data["results"]["items"][0]
    assert add["address"] == "0x180002000" and add["full"] == "Classes.TList.Add(Pointer)"
    assert add["signature"]["member"] is True  # TList is proven to be a class by its constructor
    assert any("expected for names from debug information" in item for item in result["warnings"])


def test_empty_symbol_list_is_an_honest_empty_answer(plugin_registry):
    result = scan(plugin_registry, {"symbols": []})
    assert result["ok"] is True and result["data"]["symbols_supplied"] == 0 and result["data"]["distinct_names"] == 0
    assert result["warnings"] == ["no symbols were supplied; pass every symbol of the binary from Binary Ninja"]


def test_demangled_names_supplied_by_mistake_are_counted(plugin_registry):
    names = ["foo::bar(int) const", "foo::bar(int) const", "caf\u00e9", "foo__Fi"]
    result = scan(plugin_registry, {"symbols": symbols(names)})
    data = result["data"]
    assert data["skipped_names"] == 2 and data["mangled_symbols"] == 1
    assert any("2 distinct supplied name(s) contain characters no mangled name has" in item for item in result["warnings"])


def test_proven_classes_are_capped(plugin_registry):
    names = [f"@C{index}@$bctr$qqrv" for index in range(adapter.MAX_CLASSES + 5)]
    result = scan(plugin_registry, {"symbols": [{"name": name} for name in names]}, limit=1)
    classes = result["data"]["proven_classes"]
    assert classes["total"] == adapter.MAX_CLASSES + 5 and classes["truncated"] is True
    assert len(classes["items"]) == adapter.MAX_CLASSES and classes["items"] == sorted(classes["items"])
    assert result["meta"]["truncated"] is True
    assert any(f"only the first {adapter.MAX_CLASSES}" in item for item in result["warnings"])


@pytest.mark.parametrize(
    "analysis, location",
    [
        ({}, "$.analysis"),
        ({"symbols": [{"address": "0x1000"}]}, "$.analysis.symbols[0]"),
        ({"symbols": [{"name": ""}]}, "$.analysis.symbols[0].name"),
        ({"symbols": [{"name": "foo__Fi", "address": "0xZZ"}]}, "$.analysis.symbols[0].address"),
        ({"symbols": [{"name": "foo__Fi", "address": -1}]}, "$.analysis.symbols[0].address"),
        ({"symbols": [{"name": "foo__Fi", "raw": "x"}]}, "$.analysis.symbols[0]"),
        ({"symbols": "foo__Fi"}, "$.analysis.symbols"),
        ({"symbols": [], "platform": ""}, "$.analysis.platform"),
    ],
)
def test_malformed_analysis_is_rejected_by_the_schema(plugin_registry, analysis, location):
    result = scan(plugin_registry, analysis)
    assert result["error"]["code"] == "invalid_input" and location in result["error"]["message"]


def test_oversized_symbol_list_is_rejected(plugin_registry):
    analysis = {"symbols": [{"name": "a"}] * (adapter.MAX_SYMBOLS + 1)}
    result = scan(plugin_registry, analysis)
    assert result["error"]["code"] == "invalid_input" and "$.analysis.symbols" in result["error"]["message"]


def test_overlong_names_are_skipped_like_the_plugin_skips_them(plugin_registry):
    """bn_adapter._raw_name drops names over MAX_SYMBOL_LENGTH: they neither vote nor fail the run."""
    huge = "_ZN" + "3foo" * (adapter.MAX_SYMBOL_LENGTH // 4 + 1) + "Ev"
    result = scan(plugin_registry, {"symbols": [{"name": huge}, {"name": huge}, {"name": "bar__3fooFi"}]})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["symbols_supplied"] == 3 and data["distinct_names"] == 1 and data["skipped_names"] == 1
    assert data["mangled_symbols"] == 1
    assert any(f"longer than {adapter.MAX_SYMBOL_LENGTH} characters" in item for item in result["warnings"])
    only = scan(plugin_registry, {"symbols": [{"name": huge}]})
    assert only["ok"] is True and only["data"]["distinct_names"] == 0
    assert not any("no symbols were supplied" in item for item in only["warnings"])
    assert any("no legacy-mangled name was found" in item for item in only["warnings"])


def test_short_names_of_import_entries_are_flagged(plugin_registry):
    result = scan(plugin_registry, {"symbols": symbols(["bar__3fooFi@IAT", "@Unit@IAT", "foo__Fi"])})
    assert result["ok"] is True and result["data"]["mangled_symbols"] == 2  # @Unit@IAT is a Delphi variable
    assert any("1 distinct supplied name(s) end in @IAT" in item for item in result["warnings"])


def test_total_name_characters_are_capped(plugin_registry, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_TOTAL_NAME_CHARS", 20)
    result = scan(plugin_registry, {"symbols": symbols(["bar__3fooFi", "get__2T1", "foo__Fi"])})
    assert result["ok"] is False and result["error"]["code"] == "limit_exceeded"
    assert "more than 20 characters" in result["error"]["message"]


def test_platform_whitespace_is_ignored(plugin_registry):
    result = demangle(plugin_registry, name="_bar__3fooFi", platform=" windows-x86\n")
    assert result["data"]["platform"] == "windows-x86" and result["data"]["chosen"]["full"] == "foo::bar(int)"
    result = demangle(plugin_registry, name="_bar__3fooFi", platform="   ")
    assert result["data"]["platform"] is None and result["data"]["strip_underscore"] is False
    data = scan(plugin_registry, {"symbols": symbols(["_bar__3fooFi"]), "platform": "mac-x86_64 "})["data"]
    assert data["platform"] == "mac-x86_64" and data["strip_underscore"] is True


#: A CodeWarrior name whose result is over 1 KB of JSON (the qualified class name appears in every parameter).
WIDE = "__F" + "Q29abcdefghi9abcdefghi" * 20


def test_wide_pages_are_shortened_not_failed(plugin_registry):
    registry = plugin_registry("legacy-demangler", max_response_bytes=64 * 1024)
    names = [f"f{index}{WIDE}" for index in range(200)]
    result = registry.dispatch(SYMBOLS, {"analysis": {"symbols": symbols(names)}, "limit": 1000})
    assert result["ok"] is True, result["error"]
    page = result["data"]["results"]
    assert 1 <= page["returned"] < 200 and len(page["items"]) == page["returned"]
    assert page["truncated"] is True and page["next_offset"] == page["returned"] and page["total"] == 200
    assert page["limit"] == 1000 and result["meta"]["truncated"] is True
    assert any(f"call again with offset={page['returned']}" in item for item in result["warnings"])
    # The next page continues where the shortened one stopped.
    following = registry.dispatch(
        SYMBOLS, {"analysis": {"symbols": symbols(names)}, "limit": 1000, "offset": page["next_offset"]}
    )["data"]["results"]
    assert following["offset"] == page["returned"] and following["items"][0]["address"] != page["items"][-1]["address"]


def test_one_wide_row_is_always_returned(plugin_registry, monkeypatch):
    monkeypatch.setattr(adapter, "PAGE_BUDGET_SHARE", 0.0)
    result = scan(plugin_registry, {"symbols": symbols([f"f{index}{WIDE}" for index in range(3)])})
    page = result["data"]["results"]
    assert result["ok"] is True and page["returned"] == 1 and page["next_offset"] == 1


def test_long_class_names_are_capped_by_size(plugin_registry):
    registry = plugin_registry("legacy-demangler", max_response_bytes=64 * 1024)
    names = [f"@Unit{index}@T{'x' * 400}{index}@$bctr$qqrv" for index in range(100)]
    result = registry.dispatch(SYMBOLS, {"analysis": {"symbols": [{"name": name} for name in names]}, "limit": 1})
    assert result["ok"] is True, result["error"]
    classes = result["data"]["proven_classes"]
    assert classes["total"] == 100 and classes["truncated"] is True and 0 < len(classes["items"]) < 100
    assert any(f"only the first {len(classes['items'])} of 100 proven class names" in item for item in result["warnings"])


#: A legal CodeWarrior name of the longest accepted length: it demangles to about 20,000 characters, repeated in
#: full, parameters and signature.parameters (about 85 KB of JSON per result).
HUGE = ("_f__F" + "3foo" * 4000)[: adapter.MAX_SYMBOL_LENGTH]


def test_one_huge_name_is_clipped_not_failed(plugin_registry):
    """The chosen interpretation (listed twice) is clipped to fit the smallest response limit, not refused."""
    full = plugin_registry("legacy-demangler").dispatch(DEMANGLE, {"name": HUGE, "platform": "windows-x86"})
    assert full["ok"] is True and full["meta"]["truncated"] is False
    assert len(full["data"]["chosen"]["full"]) > 20000 and full["data"]["chosen"]["components"]
    registry = plugin_registry("legacy-demangler", max_response_bytes=64 * 1024)
    result = registry.dispatch(DEMANGLE, {"name": HUGE, "platform": "windows-x86"})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["mangled"] is True and data["input"] == HUGE and data["chosen"] == data["candidates"][0]
    chosen = data["chosen"]
    assert chosen["full"].endswith("...") and chosen["full"][:-3] == full["data"]["chosen"]["full"][: len(chosen["full"]) - 3]
    assert chosen["components"] == [] and chosen["signature"]["parameters"] == []
    assert chosen["scheme"] == "codewarrior" and chosen["kind"] == "function"
    assert result["meta"]["truncated"] is True
    assert any("shortened to stay within the server's response size limit" in item for item in result["warnings"])


def test_one_huge_row_is_clipped_not_failed(plugin_registry):
    """A first row wider than the page budget is clipped, so the aggregates and the other rows still arrive."""
    registry = plugin_registry("legacy-demangler", max_response_bytes=64 * 1024)
    analysis = {"symbols": [{"name": HUGE, "address": 1}, {"name": "f__Fi", "address": 2}], "platform": "windows-x86"}
    result = registry.dispatch(SYMBOLS, {"analysis": analysis})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["mangled_symbols"] == 2 and data["by_scheme"]["codewarrior"] == 2
    page = data["results"]
    assert page["returned"] >= 1 and page["items"][0]["address"] == "0x1"
    first = page["items"][0]
    assert first["full"].endswith("...") and first["components"] == [] and first["signature"]["parameters"] == []
    if page["returned"] == 2:
        assert page["items"][1]["mangled"] == "f__Fi" and not page["items"][1]["full"].endswith("...")
    else:
        assert page["next_offset"] == 1
    assert result["meta"]["truncated"] is True
    assert any("the result at offset 0 (0x1) was shortened" in item for item in result["warnings"])


# ---------------------------------------------------------------------------
# cancellation (stand-in core)
# ---------------------------------------------------------------------------


class StandInCore:
    """The real core package with ``resolve`` replaced, to reach the cancellation branches deterministically."""

    def __init__(self, real, resolve):
        self._real = real
        self.resolve = resolve

    def __getattr__(self, name):
        return getattr(self._real, name)


def with_stand_in(monkeypatch, resolve):
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    real = manager.import_core("legacy-demangler", "legacy_demangler")

    def fake_import(plugin_id, pkg, module=""):
        loaded = manager.import_core(plugin_id, pkg, module)
        return StandInCore(loaded, resolve) if not module else loaded

    monkeypatch.setattr(plugins, "import_core", fake_import)
    return real


def test_core_cancellation_becomes_a_timeout(plugin_registry, monkeypatch):
    registry = plugin_registry("legacy-demangler")

    def resolve(names, options, progress, cancelled):
        while not cancelled():
            time.sleep(0.01)
        raise real.Cancelled("cancelled")

    real = with_stand_in(monkeypatch, resolve)
    result = registry.dispatch(SYMBOLS, {"analysis": {"symbols": symbols(CW_BINARY)}}, deadline=time.monotonic() + 0.2)
    assert result["error"]["code"] == "timeout"


def test_unrequested_core_cancellation_is_a_defect(plugin_registry, monkeypatch):
    registry = plugin_registry("legacy-demangler")

    def resolve(names, options, progress, cancelled):
        raise real.Cancelled("cancelled")

    real = with_stand_in(monkeypatch, resolve)
    result = registry.dispatch(SYMBOLS, {"analysis": {"symbols": symbols(CW_BINARY)}})
    assert result["ok"] is False and result["error"]["code"] == "internal_error"


def test_deadline_before_the_core_runs(plugin_registry):
    registry = plugin_registry("legacy-demangler")
    result = registry.dispatch(SYMBOLS, {"analysis": {"symbols": symbols(CW_BINARY)}}, deadline=time.monotonic() - 1)
    assert result["error"]["code"] == "timeout"


# ---------------------------------------------------------------------------
# real binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------


def _pe_symbol_names(data: bytes, limit: int = 20000) -> Optional[List[str]]:
    """Export and import names of a PE image (bounds-checked; ``None`` for anything that is not a PE)."""

    def u16(offset):
        return struct.unpack_from("<H", data, offset)[0] if 0 <= offset <= len(data) - 2 else None

    def u32(offset):
        return struct.unpack_from("<I", data, offset)[0] if 0 <= offset <= len(data) - 4 else None

    def u64(offset):
        return struct.unpack_from("<Q", data, offset)[0] if 0 <= offset <= len(data) - 8 else None

    def ascii_at(offset):
        if offset is None or not 0 <= offset < len(data):
            return None
        end = data.find(b"\0", offset, offset + 4096)
        return data[offset:end].decode("ascii", "replace") if end > offset else None

    if data[:2] != b"MZ":
        return None
    pe = u32(0x3C)
    if pe is None or data[pe:pe + 4] != b"PE\0\0":
        return None
    sections, optional_size = u16(pe + 6), u16(pe + 20)
    optional = pe + 24
    magic = u16(optional)
    wide = magic == 0x20B
    directories = optional + (112 if wide else 96)
    table = optional + optional_size

    def offset_of(rva):
        for index in range(min(sections or 0, 96)):
            entry = table + index * 40
            size, start, raw_size, raw = u32(entry + 8), u32(entry + 12), u32(entry + 16), u32(entry + 20)
            if None in (size, start, raw_size, raw):
                return None
            if start <= rva < start + max(size, raw_size):
                return raw + rva - start
        return None

    names: List[str] = []
    export_rva = u32(directories)
    if export_rva:
        base = offset_of(export_rva)
        if base is not None:
            count, names_rva = u32(base + 24) or 0, u32(base + 32) or 0
            array = offset_of(names_rva)
            for index in range(min(count, limit)):
                rva = u32(array + 4 * index) if array is not None else None
                name = ascii_at(offset_of(rva)) if rva else None
                if name:
                    names.append(name)
    import_rva = u32(directories + 8)
    descriptor = offset_of(import_rva) if import_rva else None
    while descriptor is not None and len(names) < limit:
        thunks_rva = u32(descriptor) or u32(descriptor + 16)
        if not thunks_rva:
            break
        thunk = offset_of(thunks_rva)
        while thunk is not None and len(names) < limit:
            value = u64(thunk) if wide else u32(thunk)
            if not value:
                break
            if not value >> (63 if wide else 31):
                hint = offset_of(value & 0x7FFFFFFF)
                name = ascii_at(hint + 2) if hint is not None else None
                if name:
                    names.append(name)
            thunk += 8 if wide else 4
        descriptor += 20
    return names


@pytest.mark.real_binaries
@requires_real_binaries
def test_real_system_binaries_have_no_legacy_names(plugin_registry):
    registry = plugin_registry("legacy-demangler")
    checked = 0
    for path in system_binaries():
        with open(path, "rb") as handle:
            names = _pe_symbol_names(handle.read())
        if not names:
            continue
        analysis = {"symbols": [{"name": name} for name in names[: adapter.MAX_SYMBOLS]], "platform": "windows-x86_64"}
        result = registry.dispatch(SYMBOLS, {"analysis": analysis})
        assert result["ok"] is True, (path, result["error"])
        assert result["data"]["distinct_names"] > 0
        if path.lower().endswith("notepad.exe"):
            # A modern MSVC x64 image: C and Microsoft (?) names only, never legacy-mangled ones.
            assert result["data"]["mangled_symbols"] == 0, result["data"]["results"]["items"][:5]
        checked += 1
    if not checked:
        pytest.skip("no PE system binary with export or import names on this machine")
