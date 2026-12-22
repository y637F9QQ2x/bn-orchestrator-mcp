"""api-typer adapter tests (need an api-typer checkout: see the plugin_registry fixture).

Every input is built here: a small, realistic Binary Ninja-shaped analysis (MLIL call sites, strings and
memory as the Binary Ninja MCP server reports them) for ``api-typer.resolve_calls``, plain arguments for the
other tools.  The one test that reads a real system binary is gated behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import copy
import os
import struct
import sys
import threading
import time

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import api_typer
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.manifest import load_fragments
from realbin import requires_real_binaries

TOOL_NAMES = [
    "api-typer.resolve_calls",
    "api-typer.compute_hash",
    "api-typer.resolve_hashes",
    "api-typer.resolve_ordinals",
    "api-typer.classify_names",
    "api-typer.list_resolvers",
]

K32, VALLOC, VPROTECT = "0x402000", "0x402010", "0x402020"


def call(address, callee=None, args=(), dest=None, slot=None, **extra):
    """One MLIL call site in the shape the tool documents (an import call goes through its IAT slot)."""
    item = {"address": address, "function": "0x401000", "args": list(args)}
    if callee is not None:
        item["callee"] = callee
    if slot is not None:
        item["target_value"] = {"kind": "load", "value": slot}
    if dest is not None:
        item["dest"] = dest
    item.update(extra)
    return item


def const(value):
    return {"kind": "const", "value": value}


#: hModule = LoadLibraryA("kernel32.dll"); g_VirtualAlloc = GetProcAddress(hModule, "VirtualAlloc");
#: g_VirtualProtect = GetProcAddress(hModule, "VirtualProtect"); g_VirtualAlloc(0, 0x1000, ...);
ANALYSIS = {
    "pointer_size": 8,
    "platform": "windows",
    "calls": [
        call("0x401010", "LoadLibraryA", [const(K32)], {"kind": "local", "variable": "rax"}, slot="0x403000"),
        call("0x401020", "GetProcAddress", [{"kind": "call", "value": "0x401010"}, const(VALLOC)],
             {"kind": "global", "address": "0x404000"}, slot="0x403008"),
        call("0x401030", "GetProcAddress", [{"kind": "call", "value": "0x401010"}, const(VPROTECT)],
             {"kind": "global", "address": "0x404008"}, slot="0x403008"),
        call("0x401040", None, [const(0), const(0x1000)], {"kind": "none"}, slot="0x404000"),
    ],
    "functions": [{"address": "0x401000", "name": "init_apis", "blocks": [{"block": 0, "successors": []}]}],
    "strings": [
        {"address": K32, "value": "kernel32.dll"},
        {"address": VALLOC, "value": "VirtualAlloc", "encoding": "AsciiString"},
        {"address": VPROTECT, "value": "VirtualProtect", "encoding": "ascii"},
    ],
}


def analysis(**changes):
    document = copy.deepcopy(ANALYSIS)
    document.update(changes)
    return document


@pytest.fixture
def api(plugin_registry):
    registry = plugin_registry("api-typer")

    def run(tool, **arguments):
        return registry.dispatch(f"api-typer.{tool}", arguments)

    return run


def resolve(api, **arguments):
    arguments.setdefault("analysis", analysis())
    return api("resolve_calls", **arguments)


def error_of(result):
    assert result["ok"] is False and result["data"] is None, result
    return result["error"]


def names_of(result):
    return [item["name"] for item in result["data"]["resolved"]["items"]]


# ---------------------------------------------------------------------------------------------------------
# tool specifications and manifest
# ---------------------------------------------------------------------------------------------------------

def test_tool_specs_are_valid_and_match_the_manifest():
    assert [spec.name for spec in api_typer.TOOLS] == TOOL_NAMES
    for spec in api_typer.TOOLS:
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert spec.input_schema["additionalProperties"] is False
        assert len(spec.name) <= 40 and spec.plugin == "api-typer"
    requirements = {spec.name: spec.requirement for spec in api_typer.TOOLS}
    assert requirements["api-typer.resolve_calls"] == "bn_analysis"
    assert all(requirement == "none" for name, requirement in requirements.items() if name != "api-typer.resolve_calls")
    assert not any(spec.requirement == "raw_bytes" for spec in api_typer.TOOLS)  # the core reads no file
    fragment = {item["plugin_id"]: item for item in load_fragments()}["api-typer"]
    assert fragment["package"] == api_typer.PACKAGE == plugins.KNOWN_PLUGINS[api_typer.PLUGIN_ID]
    assert {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]} == {
        (spec.name, spec.requirement, spec.bn_sources) for spec in api_typer.TOOLS
    }
    assert len(fragment["note"]) <= 2000


def test_the_analysis_schema_accepts_the_documented_example():
    spec = api_typer.TOOLS[0]
    spec.validate({"analysis": ANALYSIS})  # raises on a schema violation
    assert "analysis" in spec.input_schema["required"]


def test_missing_plugin_still_lists_every_tool(registry):
    arguments = {
        "api-typer.resolve_calls": {"analysis": ANALYSIS},
        "api-typer.compute_hash": {"names": ["LoadLibraryA"], "algorithm": "ror13"},
        "api-typer.resolve_hashes": {"hashes": ["0x1"], "candidates": [{"module": "k.dll", "names": ["A"]}]},
        "api-typer.resolve_ordinals": {"items": [{"module": "ws2_32", "ordinal": 1}]},
        "api-typer.classify_names": {},
        "api-typer.list_resolvers": {},
    }
    for name in TOOL_NAMES:
        assert registry.get(name) is not None
        assert registry.dispatch(name, arguments[name])["error"]["code"] == "plugin_unavailable", name


# ---------------------------------------------------------------------------------------------------------
# api-typer.resolve_calls: happy paths
# ---------------------------------------------------------------------------------------------------------

def test_resolve_calls_names_the_resolved_pointers(api):
    result = resolve(api)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    first, second = data["resolved"]["items"]
    assert (first["name"], first["module"], first["call_site"]) == ("VirtualAlloc", "kernel32", "0x401020")
    assert first["dest"] == {"kind": "global", "text": "[0x404000]", "address": "0x404000", "variable": None}
    assert first["resolver"] == "GetProcAddress" and first["confidence"] == 1.0
    assert first["function"] == "0x401000" and first["function_name"] == "init_apis"
    assert first["comment"] == "api-typer: kernel32!VirtualAlloc via GetProcAddress, confidence 1.00"
    assert second["qualified_name"] == "kernel32!VirtualProtect"
    assert data["module_loads"] == [{"call_site": "0x401010", "module": "kernel32"}]
    assert data["call_targets"] == [{"call_site": "0x401040", "name": "VirtualAlloc", "module": "kernel32",
                                     "confidence": 1.0, "target": "[0x404000]", "function": "0x401000"}]
    (table,) = data["tables"]
    assert table["kind"] == "global" and table["base"] == "0x404000" and table["size"] == 16
    assert [entry["name"] for entry in table["entries"]] == ["VirtualAlloc", "VirtualProtect"]
    assert "void* VirtualProtect;  /* +0x8 kernel32!VirtualProtect */" in table["declaration"]
    assert data["summary"]["calls"] == 4 and data["summary"]["resolved"] == 2 and data["summary"]["memory_bytes"] == 41
    assert data["unresolved"] == [] and data["wrappers"] == [] and data["stubs"] == []
    assert result["warnings"] == []
    assert result["meta"] == {"bytes_read": 0, "truncated": False, "analysis_source": "caller_supplied"}


def test_resolve_calls_pages_the_resolutions(api):
    result = resolve(api, limit=1)
    page = result["data"]["resolved"]
    assert page["returned"] == 1 and page["total"] == 2 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True
    assert names_of(resolve(api, offset=1, limit=1)) == ["VirtualProtect"]


def test_names_from_memory_utf16_modules_and_stack_strings(api):
    wide = "ntdll.dll".encode("utf-16-le") + b"\0\0"
    document = analysis(
        calls=[
            call("0x401010", "GetModuleHandleW", [const("0x402100")], {"kind": "local", "variable": "h"}),
            call("0x401020", "GetProcAddress", [{"kind": "local", "value": "h"},
                                                {"kind": "addr_of", "value": "var_28"}],
                 {"kind": "global", "address": "0x404000"}, block=0, order=3,
                 stack_args=[{"index": 1, "segments": [{"offset": 0, "data_hex": b"NtClose\0".hex()}]}]),
            call("0x401030", "GetProcAddress", [{"kind": "local", "value": "h"}, const("0x402200")],
                 {"kind": "local", "variable": "p", "shared": True}, block=0, order=5),
        ],
        strings=[{"address": "0x402200", "value": "NtOpenFile", "encoding": "utf8"}],
        memory=[{"address": "0x402100", "data_hex": wide.hex()}],
    )
    document["calls"][0].update(block=0, order=1)
    result = resolve(api, analysis=document)
    assert result["ok"] is True, result["error"]
    items = result["data"]["resolved"]["items"]
    assert [(item["name"], item["module"]) for item in items] == [("NtClose", "ntdll"), ("NtOpenFile", "ntdll")]
    assert any("stack" in note for note in items[0]["notes"])
    assert items[1]["dest"]["kind"] == "local" and items[1]["dest"]["variable"] == "p"


def test_function_facts_pointer_copies_and_wrappers(api):
    """g_gpa = __imp_GetProcAddress; resolve(name) { return g_gpa(g_k32, name); }  resolve("Sleep")."""
    document = analysis(
        calls=[
            {"address": "0x401010", "function": "0x401000", "callee": "GetModuleHandleA",
             "args": [const(K32)], "dest": {"kind": "global", "address": "0x405008"}},
            {"address": "0x402010", "function": "0x402000", "target_value": {"kind": "load", "value": "0x405000"},
             "args": [{"kind": "load", "value": "0x405008"}, {"kind": "param", "value": 0}],
             "dest": {"kind": "return"}},
            {"address": "0x401030", "function": "0x401000", "callee": "resolve", "target": "0x402000",
             "args": [const("0x402020")], "dest": {"kind": "field", "base": {"kind": "param", "value": 0},
                                                   "offset": 16}},
            {"address": "0x401040", "function": "0x401000",
             "target_value": {"kind": "field", "base": {"kind": "param", "value": 0}, "offset": 16},
             "args": [const(5)]},
        ],
        functions=[
            {"address": "0x401000", "name": "init",
             "copies": [{"address": "0x401005", "dest": {"kind": "global", "address": "0x405000"},
                         "source": {"kind": "load", "value": "0x403008"}, "source_name": "GetProcAddress",
                         "block": 0, "order": 0}]},
            {"address": "0x402000", "returns": [{"kind": "call", "value": "0x402010"}],
             "blocks": [{"block": 0, "successors": []}]},
        ],
        strings=[{"address": K32, "value": "kernel32.dll"}, {"address": "0x402020", "value": "Sleep"}],
    )
    result = resolve(api, analysis=document)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    (item,) = data["resolved"]["items"]
    assert (item["name"], item["module"], item["via"]) == ("Sleep", "kernel32", ["0x402000"])
    assert item["dest"]["kind"] == "field" and item["dest"]["text"] == "[arg1 + 0x10]"
    (wrapper,) = data["wrappers"]
    assert wrapper["address"] == "0x402000" and wrapper["name"] == "resolve" and wrapper["parameters"] == {"name": 0}
    assert "resolver wrapper around GetProcAddress" in wrapper["comment"]
    assert data["pointer_slots"] == [{"address": "0x405000", "api": "GetProcAddress"}]
    assert data["call_targets"][0]["name"] == "Sleep" and data["call_targets"][0]["target"] == "[arg1 + 0x10]"
    (table,) = data["tables"]
    assert table["kind"] == "field" and table["base_value"] == "arg1" and table["function"] == "0x401000"


def test_ordinals_own_exports_tables_and_hash_resolvers(api):
    document = analysis(
        calls=[
            call("0x401010", "GetProcAddress", [const(0), const(7)], {"kind": "global", "address": "0x404000"}),
            call("0x401020", "LoadLibraryA", [const("0x402000")], {"kind": "local", "variable": "m"}, block=0, order=1),
            call("0x401030", "GetProcAddress", [{"kind": "local", "value": "m"}, const(0x123)],
                 {"kind": "global", "address": "0x404008"}, block=0, order=2),
            call("0x401040", "resolve_hash", [const("0xec0e4e8e")], {"kind": "global", "address": "0x404010"}),
            call("0x401050", "GetProcAddress", [{"kind": "local", "value": "m"}, const(0x9)], block=0, order=3),
        ],
        functions=[{"address": "0x401000", "blocks": [{"block": 0}]}],
        strings=[{"address": "0x402000", "value": "MFC42.DLL"}],
        own_exports=[{"ordinal": 7, "name": "ExportedSeven"}],
        export_names=[{"module": "kernel32.dll", "names": ["LoadLibraryA", "GetProcAddress"]}],
    )
    result = resolve(api, analysis=document, resolvers=["name=resolve_hash, role=hash, hash=1, algo=ror13, module=-"],
                     ordinal_tables=[{"module": "mfc42.dll", "entries": [{"ordinal": 0x123, "name": "AfxThing"},
                                                                          {"ordinal": 2, "name": "1bad"}]}])
    assert result["ok"] is True, result["error"]
    by_site = {item["call_site"]: item for item in result["data"]["resolved"]["items"]}
    assert by_site["0x401010"]["name"] == "ExportedSeven" and by_site["0x401010"]["ordinal"] == 7
    assert by_site["0x401030"]["name"] == "AfxThing" and by_site["0x401030"]["module"] == "mfc42"
    assert by_site["0x401040"]["name"] == "LoadLibraryA" and by_site["0x401040"]["module"] == "kernel32"
    assert by_site["0x401050"]["name"] == "Ordinal_mfc42_9" and "(ordinal 9)" in by_site["0x401050"]["comment"]
    assert any("ordinal table entry was ignored" in item for item in result["warnings"])


def test_table_loops_resolve_every_name_and_stop_at_truncated_memory(api):
    names = [b"CreateFileA\0", b"ReadFile\0"]
    pointers = struct.pack("<QQQ", 0x406100, 0x406110, 0)
    data = b"".join(name.ljust(16, b"\0") for name in names)
    document = analysis(
        calls=[call("0x401010", "GetProcAddress", [const(0), {"kind": "table", "value": "0x406000", "offset": 8}],
                    {"kind": "table", "address": "0x407000", "offset": 8})],
        strings=[],
        memory=[{"address": "0x406000", "data_hex": pointers.hex()}, {"address": "0x406100", "data_hex": data.hex()}],
    )
    result = resolve(api, analysis=document)
    assert result["ok"] is True, result["error"]
    items = result["data"]["resolved"]["items"]
    assert [(item["name"], item["index"], item["dest"]["address"]) for item in items] == [
        ("CreateFileA", 0, "0x407000"), ("ReadFile", 1, "0x407008")]
    # The same loop over memory cut in the middle of the second name: one name, no fabricated second one.
    document["memory"][1]["data_hex"] = data[:20].hex()
    truncated = resolve(api, analysis=document)
    assert [item["name"] for item in truncated["data"]["resolved"]["items"]] == ["CreateFileA"]


def test_indirect_table_destinations(api):
    document = analysis(
        calls=[call("0x401010", "GetProcAddress", [const(0), {"kind": "table", "value": "0x406000", "offset": 16}],
                    {"kind": "table", "address": "0x406008", "offset": 16, "indirect": True})],
        strings=[{"address": "0x406100", "value": "Beep"}],
        memory=[{"address": "0x406000", "data_hex": struct.pack("<QQQQ", 0x406100, 0x408000, 0, 0).hex()}],
    )
    result = resolve(api, analysis=document)
    (item,) = result["data"]["resolved"]["items"]
    assert item["name"] == "Beep" and item["dest"]["address"] == "0x408000"


# ---------------------------------------------------------------------------------------------------------
# api-typer.resolve_calls: empty, truncated and incomplete input
# ---------------------------------------------------------------------------------------------------------

def test_empty_calls_are_an_honest_empty_answer(api):
    result = resolve(api, analysis={"calls": []})
    assert result["ok"] is True
    assert result["data"]["resolved"]["total"] == 0 and result["data"]["summary"]["memory_bytes"] == 0
    assert any("analysis.calls is empty" in item for item in result["warnings"])
    assert any("pointer_size was not supplied" in item for item in result["warnings"])


def test_calls_without_any_resolution_api(api):
    result = resolve(api, analysis=analysis(calls=[call("0x401010", "printf", [const(K32)])]))
    assert result["ok"] is True and result["data"]["resolved"]["total"] == 0
    assert any("none of the supplied calls calls a known resolution API" in item for item in result["warnings"])


def test_names_without_memory_are_unresolved_with_the_reason(api):
    result = resolve(api, analysis=analysis(strings=[]))
    data = result["data"]
    assert data["resolved"]["total"] == 0 and len(data["unresolved"]) == 2
    first = data["unresolved"][0]
    assert first["call_site"] == "0x401020" and first["resolver"] == "GetProcAddress"
    assert "no NUL-terminated string at 0x402010" in first["reason"] and first["function_name"] == "init_apis"
    assert any("no strings or memory were supplied" in item for item in result["warnings"])


def test_a_string_cut_short_in_memory_is_not_guessed(api):
    document = analysis(strings=[{"address": K32, "value": "kernel32.dll"}],
                        memory=[{"address": VALLOC, "data_hex": b"VirtualAl".hex()}])
    result = resolve(api, analysis=document)
    unresolved = {item["call_site"]: item["reason"] for item in result["data"]["unresolved"]}
    assert "0x401020" in unresolved and "VirtualAlloc" not in str(result["data"]["resolved"])
    assert unresolved["0x401020"].startswith("no NUL-terminated string at 0x402010")


def test_strings_that_disagree_with_memory_keep_the_memory_bytes(api):
    document = analysis(memory=[{"address": VALLOC, "data_hex": b"VirtualFree\0".hex()}])
    result = resolve(api, analysis=document)
    assert result["ok"] is True
    assert "VirtualFree" in names_of(result)
    assert any("disagree with the supplied memory" in item for item in result["warnings"])


def test_negative_constants_and_overlapping_memory(api):
    """dlsym(RTLD_NEXT, "puts") with RTLD_NEXT given as -1; memory supplied in overlapping pieces."""
    document = {
        "pointer_size": 8,
        "platform": "linux",
        "calls": [call("0x401010", "dlsym", [const(-1), const("0x402000")], {"kind": "global", "address": "0x404000"})],
        "strings": [{"address": "0x401ffc", "value": "xxxxpuXs"}],  # wrong bytes where the memory says "puts"
        "memory": [{"address": "0x402000", "data_hex": b"puts\0".hex()},
                   {"address": "0x402002", "data_hex": b"ts".hex()},
                   {"address": "0x402010", "data_hex": ""}],
    }
    result = resolve(api, analysis=document)
    assert result["ok"] is True, result["error"]
    (item,) = result["data"]["resolved"]["items"]
    assert item["name"] == "puts" and item["module"] is None
    assert "next object in the search order (RTLD_NEXT)" in item["notes"]
    assert any("disagree with the supplied memory" in warning for warning in result["warnings"])


@pytest.mark.parametrize("platform, pointer_size, handle, meaning", [
    ("freebsd", 8, -2, "global symbol scope (RTLD_DEFAULT)"),
    ("freebsd", 8, -3, "the calling image (RTLD_SELF)"),
    ("android", 4, "0xffffffff", "global symbol scope (RTLD_DEFAULT)"),
    ("android", 4, "0xfffffffe", "next object in the search order (RTLD_NEXT)"),
])
def test_freebsd_and_android_dlsym_pseudo_handles(api, platform, pointer_size, handle, meaning):
    """The platforms the core knows beyond windows/linux/darwin are accepted and give their own RTLD_* values."""
    assert {"freebsd", "android"} <= set(api_typer.PLATFORMS)
    document = {
        "pointer_size": pointer_size,
        "platform": platform,
        "calls": [call("0x401010", "dlsym", [const(handle), const("0x402000")], {"kind": "global", "address": "0x404000"})],
        "memory": [{"address": "0x402000", "data_hex": b"puts\0".hex()}],
    }
    result = resolve(api, analysis=document)
    assert result["ok"] is True, result["error"]
    (item,) = result["data"]["resolved"]["items"]
    assert item["name"] == "puts" and item["module"] is None
    assert meaning in item["notes"]


def test_overlapping_strings_and_encodings(api):
    document = analysis(
        calls=[call("0x401010", "LoadLibraryW", [const("0x402000")], {"kind": "global", "address": "0x404000"})],
        strings=[{"address": "0x402000", "value": "user32.dll", "encoding": "Utf16String"},
                 {"address": "0x402002", "value": "s", "encoding": "utf16"},
                 {"address": "0x402100", "value": "x", "encoding": "utf-32"},
                 {"address": "0x402200", "value": "\u00e9t\u00e9"},
                 {"address": "0x402300", "value": "\u65e5\u672c"}],
    )
    result = resolve(api, analysis=document)
    assert result["data"]["module_loads"] == [{"call_site": "0x401010", "module": "user32"}]
    assert any("or with another string" in item for item in result["warnings"])
    big = resolve(api, analysis=dict(document, big_endian=True))
    assert big["data"]["module_loads"] == [{"call_site": "0x401010", "module": "user32"}]


def test_long_lists_are_capped_and_marked_truncated(api, monkeypatch):
    monkeypatch.setattr(api_typer, "MAX_LISTED", 1)
    monkeypatch.setattr(api_typer, "MAX_TABLES", 0)
    result = resolve(api, analysis=analysis(strings=[{"address": K32, "value": "kernel32.dll"}]))
    assert len(result["data"]["unresolved"]) == 1 and result["meta"]["truncated"] is True
    assert any("only the first 1 of 2 unresolved calls are listed" in item for item in result["warnings"])
    capped = resolve(api)
    assert capped["data"]["tables"] == [] and capped["data"]["summary"]["tables"] == 1
    assert any("only the first 0 of 1 pointer tables" in item for item in capped["warnings"])


# ---------------------------------------------------------------------------------------------------------
# api-typer.resolve_calls: garbage and inconsistent input
# ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(
    "arguments, fragment",
    [
        ({"analysis": "not an object"}, "$.analysis"),
        ({"analysis": {"calls": [{"function": "0x1"}]}}, "$.analysis.calls[0]"),
        ({"analysis": {"calls": [{"address": "zzz"}]}}, "$.analysis.calls[0].address"),
        ({"analysis": {"calls": [], "pointer_size": 2}}, "$.analysis.pointer_size"),
        ({"analysis": {"calls": [], "memory": [{"address": 1, "data_hex": "abc"}]}}, "$.analysis.memory[0].data_hex"),
        ({"analysis": {"calls": [], "smuggled": []}}, "$.analysis"),
        ({"analysis": {"calls": [{"address": 1, "args": [{"kind": "bogus"}]}]}}, "$.analysis.calls[0].args[0].kind"),
    ],
)
def test_malformed_analysis_is_rejected_by_the_schema(api, arguments, fragment):
    error = error_of(api("resolve_calls", **arguments))
    assert error["code"] == "invalid_input" and fragment in error["message"]


def bad_call(**fields):
    item = {"address": "0x401000"}
    item.update(fields)
    return {"calls": [item]}


@pytest.mark.parametrize(
    "document, fragment",
    [
        (bad_call(args=[{"kind": "field"}]), "$.analysis.calls[0].args[0]: a value of kind 'field' needs a base"),
        (bad_call(args=[{"kind": "const", "value": 1, "base": {"kind": "param", "value": 0}}]), "base is only used"),
        (bad_call(args=[{"kind": "unknown", "value": 3}]), "value is not used by values of kind 'unknown'"),
        (bad_call(args=[{"kind": "unknown", "offset": 3}]), "has no offset"),
        (bad_call(args=[{"kind": "const"}]), "value is required for values of kind 'const'"),
        (bad_call(args=[{"kind": "string", "value": 5}]), "must be a string for kind 'string'"),
        (bad_call(args=[{"kind": "param", "value": "0"}]), "must be a parameter index"),
        (bad_call(args=[{"kind": "param", "value": 64}]), "parameter index must be in [0, 64)"),
        (bad_call(args=[{"kind": "const", "value": -(1 << 64)}]), "beyond +-(2**53-1)"),  # JSON-safe integers only
        (bad_call(args=[{"kind": "const", "value": "0xnope"}]), "args[0].value must be an integer or a hex string"),
        (bad_call(args=[{"kind": "load", "value": -1}]), "args[0].value is outside 0 .. 2**64-1"),
        (bad_call(args=[{"kind": "table", "value": 4096}]), "table stride must be in [1, 4096]"),
        (bad_call(args=[{"kind": "local", "value": ""}]), "variable name must not be empty"),
        (bad_call(dest={"kind": "global"}), "a destination of kind 'global' needs address"),
        (bad_call(dest={"kind": "none", "address": 1}), "address not used by destinations of kind 'none'"),
        (bad_call(dest={"kind": "global", "address": 0, "variable": "x"}), "variable not used"),
        (bad_call(dest={"kind": "field", "offset": 8}), "a destination of kind 'field' needs base"),
        (bad_call(dest={"kind": "table", "address": 1, "offset": 0}), "table stride"),
        (bad_call(stack_args=[{"index": 1}, {"index": 1}]), "argument 1 is described twice"),
        (bad_call(stack_args=[{"index": 0, "segments": [{"offset": 0, "data_hex": "4142"},
                                                         {"offset": 1, "data_hex": "43"}]}]), "must not overlap"),
        (bad_call(stack_args=[{"index": 0, "segments": [{"offset": 4095, "data_hex": "4142"}]}]), "must lie in"),
        ({"calls": [], "functions": [{"address": 1}, {"address": "0x1"}]}, "the function 0x1 is listed twice"),
        ({"calls": [], "functions": [{"address": 1, "blocks": [{"block": 0}, {"block": 0}]}]}, "unique"),
        ({"calls": [], "functions": [{"address": 1, "copies": [{"address": 2, "dest": {"kind": "global"},
                                                                 "source": {"kind": "string", "value": ""}}]}]},
         "$.analysis.functions[0].copies[0].dest: a destination of kind 'global' needs address"),
        ({"calls": [], "functions": [{"address": 1, "returns": [{"kind": "call"}]}]},
         "$.analysis.functions[0].returns[0].value is required"),
        ({"calls": [], "memory": [{"address": 0, "data_hex": "41"}, {"address": 0, "data_hex": "42"}]},
         "contradicts another memory region at 0x0"),
        ({"calls": [], "memory": [{"address": "0xffffffffffffffff", "data_hex": "4142"}]}, "past the 64-bit"),
        ({"calls": [], "strings": [{"address": 0, "value": "a", "encoding": "ebcdic"}]}, "unknown string encoding"),
    ],
)
def test_inconsistent_analysis_is_rejected_with_its_path(api, document, fragment):
    error = error_of(resolve(api, analysis=document))
    assert error["code"] == "invalid_input", error
    assert fragment in error["message"], error["message"]


def test_constants_below_the_signed_64_bit_range_are_refused():
    # a JSON integer that far down never reaches the adapter (see base.check_argument_bounds); its own check stays
    with pytest.raises(api_typer.InputError, match="below -2"):
        api_typer._number(-(1 << 64), "args[0].value")
    assert api_typer._number(-(1 << 63), "x") == -(1 << 63) and api_typer._number("0x10", "x") == 16


def test_bad_options_are_input_errors(api):
    error = error_of(resolve(api, resolvers=["bad::::", "name=x, role=nope"]))
    assert error["code"] == "invalid_input" and "2 resolver definition(s) are invalid" in error["message"]
    assert len(error["details"]["errors"]) == 2
    error = error_of(resolve(api, ordinal_tables=[{"module": "...", "entries": []}]))
    assert error["code"] == "invalid_input" and "$.ordinal_tables" in error["message"]
    assert error_of(resolve(api, max_wrapper_depth=17))["code"] == "invalid_input"


def test_size_limits_the_schema_cannot_express(api, monkeypatch):
    monkeypatch.setattr(api_typer, "MAX_MEMORY_BYTES", 3)
    error = error_of(resolve(api, analysis=analysis(memory=[{"address": 0, "data_hex": "41424344"}])))
    assert error["code"] == "limit_exceeded" and "memory regions hold more than 3 bytes" in error["message"]
    monkeypatch.setattr(api_typer, "MAX_STRING_BYTES", 10)
    error = error_of(resolve(api))
    assert error["code"] == "limit_exceeded" and "strings hold more than 10 bytes" in error["message"]
    monkeypatch.setattr(api_typer, "MAX_STRING_BYTES", 1 << 20)
    monkeypatch.setattr(api_typer, "MAX_EXPORT_NAMES", 1)
    document = analysis(export_names=[{"module": "a.dll", "names": ["A", "B"]}])
    error = error_of(resolve(api, analysis=document))
    assert error["code"] == "limit_exceeded" and "export_names" in error["message"]


class _StandIn:
    """A core module whose attributes are the real ones except those replaced."""

    def __init__(self, real, **replaced):
        self._real = real
        self.__dict__.update(replaced)

    def __getattr__(self, name):
        return getattr(self._real, name)


def with_stand_in(monkeypatch, module, **replaced):
    real_import = plugins.import_core
    real = real_import(api_typer.PLUGIN_ID, api_typer.PACKAGE, module)
    stand_in = _StandIn(real, **replaced)

    def fake(plugin_id, pkg, name=""):
        return stand_in if name == module else real_import(plugin_id, pkg, name)

    monkeypatch.setattr(plugins, "import_core", fake)
    return real


def test_core_rejections_become_input_errors(plugin_registry, monkeypatch):
    registry = plugin_registry("api-typer")
    errors = plugins.import_core("api-typer", "api_typer", "errors")

    class Engine:
        def __init__(self, *args, **kwargs):
            pass

        def resolve(self, calls, facts):
            raise errors.LimitError("more than 3 call sites")

    with_stand_in(monkeypatch, "resolver", ResolutionEngine=Engine)
    error = error_of(registry.dispatch("api-typer.resolve_calls", {"analysis": ANALYSIS}))
    assert error["code"] == "invalid_input"
    assert error["message"] == "the supplied analysis was rejected by the resolver: more than 3 call sites"


def test_the_time_limit_is_honoured(plugin_registry):
    registry = plugin_registry("api-typer")
    result = registry.dispatch("api-typer.resolve_calls", {"analysis": ANALYSIS}, deadline=time.monotonic() - 1)
    assert result["error"]["code"] == "timeout"


def test_the_engine_gets_the_stop_callback_and_a_cancel_is_reported_as_one(plugin_registry, monkeypatch):
    registry = plugin_registry("api-typer")
    errors = plugins.import_core("api-typer", "api_typer", "errors")
    stopped = getattr(errors, "AnalysisCancelled", errors.ApiTyperError)
    cancel = threading.Event()

    class Engine:
        def __init__(self, memory=None, *, cancelled=None, **options):
            self.cancelled = cancelled

        def resolve(self, calls, facts):
            if self.cancelled is None:
                raise errors.LimitError("no stop callback was passed")
            assert self.cancelled() is False
            cancel.set()  # the client cancels while the engine runs
            assert self.cancelled() is True
            raise stopped("analysis cancelled")

    with_stand_in(monkeypatch, "resolver", ResolutionEngine=Engine)
    result = registry.dispatch("api-typer.resolve_calls", {"analysis": ANALYSIS}, cancel_event=cancel)
    assert error_of(result)["code"] == "cancelled"


def test_an_engine_without_the_stop_callback_still_runs(plugin_registry, monkeypatch):
    registry = plugin_registry("api-typer")
    real = plugins.import_core("api-typer", "api_typer", "resolver")
    seen = {}

    class Engine:
        def __init__(self, memory=None, *, pointer_size=8, big_endian=False, ordinal_tables=None, extra_specs=None,
                     limits=None, platform=None, export_names=None, own_exports=None):  # the pinned 1.0.2 shape
            seen["built"] = True
            self._engine = real.ResolutionEngine(memory, pointer_size=pointer_size, big_endian=big_endian,
                                                 ordinal_tables=ordinal_tables, extra_specs=extra_specs,
                                                 limits=limits, platform=platform, export_names=export_names,
                                                 own_exports=own_exports)

        def resolve(self, calls, facts):
            return self._engine.resolve(calls, facts)

    with_stand_in(monkeypatch, "resolver", ResolutionEngine=Engine)
    result = registry.dispatch("api-typer.resolve_calls", {"analysis": ANALYSIS})
    assert result["ok"] is True, result["error"]
    assert seen == {"built": True} and "VirtualAlloc" in names_of(result)


def test_hash_resolver_work_over_the_export_names_is_bounded(api, monkeypatch):
    resolvers = [f"name=h{index}, role=hash, hash=1, algo=ror13, xor={index + 1}" for index in range(3)]
    resolvers.append("name=h_same, role=hash, hash=1, algo=ror13, xor=1")  # the same spec as h0: one index
    document = analysis(
        calls=[call(f"0x40101{index}", f"h{index}", [const(1)]) for index in range(3)],
        export_names=[{"module": "kernel32.dll", "names": ["LoadLibraryA", "GetProcAddress"]}],
    )
    monkeypatch.setattr(api_typer, "MAX_HASH_WORK", 5)
    error = error_of(resolve(api, analysis=document, resolvers=resolvers))
    assert error["code"] == "limit_exceeded"
    assert "2 export names x 3 distinct hash resolver algorithms" in error["message"]
    monkeypatch.setattr(api_typer, "MAX_HASH_WORK", 6)
    monkeypatch.setattr(api_typer, "MAX_HASH_CHARS", 77)
    error = error_of(resolve(api, analysis=document, resolvers=resolvers))
    assert error["code"] == "limit_exceeded"
    assert "26 characters of export names x 3 distinct hash resolver algorithms" in error["message"]
    monkeypatch.setattr(api_typer, "MAX_HASH_CHARS", 78)
    assert resolve(api, analysis=document, resolvers=resolvers)["ok"] is True
    # without export names no index is built, so hash resolvers cost nothing
    monkeypatch.setattr(api_typer, "MAX_HASH_WORK", 0)
    assert resolve(api, analysis=analysis(), resolvers=resolvers)["ok"] is True


def _table_loop(address, table, dest, stride=8):
    return call(address, "GetProcAddress", [const(0), {"kind": "table", "value": table, "offset": stride}],
                {"kind": "table", "address": dest, "offset": stride})


def test_table_loops_are_bounded(api, monkeypatch):
    monkeypatch.setattr(api_typer, "MAX_TABLE_LOOPS", 1)
    document = analysis(calls=[_table_loop("0x401010", "0x406000", "0x407000"),
                               _table_loop("0x401020", "0x406000", "0x408000")])
    error = error_of(resolve(api, analysis=document))
    assert error["code"] == "limit_exceeded" and "2 calls pass a name table read in a loop" in error["message"]
    assert error["details"] == {"max_table_loops": 1, "table_loops": 2}


def test_a_table_loop_at_the_core_limit_is_reported(api):
    count = 1024
    pointers = b"".join(struct.pack("<Q", 0x500000 + 16 * index) for index in range(count + 4)) + b"\0" * 8
    strings = [{"address": hex(0x500000 + 16 * index), "value": f"Api{index:05d}"} for index in range(count + 4)]
    memory = [{"address": hex(0x600000 + start), "data_hex": pointers[start:start + 65536].hex()}
              for start in range(0, len(pointers), 65536)]
    document = analysis(calls=[_table_loop("0x401010", "0x600000", "0x700000")], strings=strings, memory=memory)
    result = resolve(api, analysis=document, limit=1)
    assert result["ok"] is True, result["error"]
    assert result["data"]["summary"]["resolved"] == count
    message = "1 name table loop(s) (at 0x401010) reached the plugin's limit of 1024 names"
    assert any(message in item for item in result["warnings"])


def test_table_listing_is_budgeted(api, monkeypatch):
    monkeypatch.setattr(api_typer, "MAX_LISTED_TABLE_ENTRIES", 1)
    result = resolve(api)
    assert result["ok"] is True and result["meta"]["truncated"] is True
    (table,) = result["data"]["tables"]
    assert table["entry_count"] == 2 and len(table["entries"]) == 1 and table["truncated"] is True
    assert table["declaration"].startswith("struct api_table_404000")
    assert any("tables marked truncated are incomplete" in item for item in result["warnings"])
    monkeypatch.setattr(api_typer, "MAX_LISTED_TABLE_ENTRIES", 2048)
    monkeypatch.setattr(api_typer, "MAX_DECLARATION_CHARS", 10)
    (table,) = resolve(api)["data"]["tables"]
    assert table["declaration"] is None and table["truncated"] is True and len(table["entries"]) == 2
    monkeypatch.setattr(api_typer, "MAX_DECLARATION_CHARS", 262_144)
    full = resolve(api)["data"]["tables"][0]
    assert full["entry_count"] == 2 and full["conflict_count"] == 0 and full["truncated"] is False


def test_explicit_utf16_byte_order_overrides_the_view(api):
    document = analysis(
        calls=[call("0x401010", "LoadLibraryW", [const("0x402000")], {"kind": "global", "address": "0x404000"})],
        strings=[{"address": "0x402000", "value": "user32.dll", "encoding": "UTF-16BE"}],
    )
    little = resolve(api, analysis=document)["data"]["module_loads"]  # big-endian text read little-endian
    assert [item["module"] for item in little] != ["user32"]
    big = resolve(api, analysis=dict(document, big_endian=True))["data"]
    assert big["module_loads"] == [{"call_site": "0x401010", "module": "user32"}]
    document["strings"][0]["encoding"] = "utf16le"
    swapped = resolve(api, analysis=dict(document, big_endian=True))["data"]["module_loads"]
    assert [item["module"] for item in swapped] != ["user32"]
    assert resolve(api, analysis=document)["data"]["module_loads"][0]["module"] == "user32"


@pytest.mark.parametrize(
    "document",
    [
        analysis(functions=[{"address": "0x401000", "blocks": [{"block": 0, "successors": [7, 9]}]}]),
        analysis(functions=[{"address": "0x401000", "blocks": [{"block": 0, "successors": [0, 1]},
                                                                {"block": 1, "successors": [0, 1]}]}]),
        {"calls": [{"address": "0x401010", "function": "0x401000", "callee": "w", "target": "0x401000",
                    "args": [{"kind": "param", "value": 0}], "dest": {"kind": "return"}},
                   {"address": "0x401020", "function": "0x401000", "callee": "GetProcAddress",
                    "args": [{"kind": "param", "value": 1}, {"kind": "param", "value": 0}], "dest": {"kind": "return"}}],
         "functions": [{"address": "0x401000", "returns": [{"kind": "call", "value": "0x401010"}]}]},
        analysis(pointer_size=4, calls=[call("0x401030", "GetProcAddress", [const("0xffffffffffffffff"), const(-5)],
                                             {"kind": "global", "address": "0xffffffffffff0000"})]),
        analysis(calls=[call("0x401030", "\ud800GetProcAddress"), call("0x401040", "LdrGetProcedureAddress",
                                                                       [{"kind": "unknown"}])]),
        analysis(strings=[{"address": "0x402010", "value": "\ud800\udfff\ud800", "encoding": "utf16"},
                          {"address": "0x403010", "value": "\ud800"}]),
        analysis(export_names=[{"module": "...", "names": ["", "\u65e5\u672c"]}],
                 own_exports=[{"ordinal": 1, "name": "\ud800"}]),
        analysis(calls=[call("0x401030", "GetProcAddress", [const(0), {"kind": "table", "value": "0x600000", "offset": 8}],
                             {"kind": "table", "address": "0x700000", "offset": 8})],
                 memory=[{"address": "0x600000", "data_hex": "0000600000000000" * 512}]),
        analysis(calls=[call("0x401030", "LdrGetProcedureAddress",
                             [const(0), const("0x500000"), const(0), {"kind": "addr_of", "value": "o"}])],
                 memory=[{"address": "0x500000", "data_hex": "ffff0100" + "00000000" + "ffffffffffffffff"}]),
    ],
)
def test_hostile_but_schema_valid_analyses_get_an_answer(api, document):
    result = resolve(api, analysis=document)
    assert result["ok"] is True, result["error"]
    assert set(result["data"]["summary"]) >= {"calls", "resolved", "unresolved"}


# ---------------------------------------------------------------------------------------------------------
# api-typer.compute_hash and api-typer.resolve_hashes
# ---------------------------------------------------------------------------------------------------------

def test_compute_hash(api):
    result = api("compute_hash", names=["LoadLibraryA", "GetProcAddress"], algorithm="ror13")
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["hashes"][0] == {"name": "LoadLibraryA", "hash": "0xec0e4e8e"}
    assert data["bits"] == 32 and data["uses_module"] is False and data["module_hash"] is None
    module = api("compute_hash", names=["LoadLibraryA"], algorithm="ror13_module", module="kernel32.dll")["data"]
    assert module["hashes"][0]["hash"] == "0x726774c" and module["uses_module"] is True
    assert module["module_hash"] == "0x92af16da"
    varied = api("compute_hash", names=["LoadLibraryA"], algorithm="CRC32", case="lower", wide=True, seed="0x10",
                 xor=255)["data"]
    assert varied["algorithm"] == "crc32, lower, utf16, seed 0x10, xor 0xff"
    assert api("compute_hash", names=["a"], algorithm="fnv1a_64", module="x.dll")["data"]["bits"] == 64


@pytest.mark.parametrize(
    "arguments, fragment",
    [
        ({"names": ["A"], "algorithm": "md5"}, "unknown hash algorithm 'md5'"),
        ({"names": ["A"], "algorithm": "ror13_module"}, "pass module"),
        ({"names": ["A"], "algorithm": "ror13", "seed": "0x1ffffffff"}, "seed must be an integer"),
        ({"names": [], "algorithm": "ror13"}, "$.names"),
        ({"names": ["A"], "algorithm": "ror13", "case": "title"}, "$.case"),
    ],
)
def test_compute_hash_input_errors(api, arguments, fragment):
    error = error_of(api("compute_hash", **arguments))
    assert error["code"] == "invalid_input" and fragment in error["message"]


def test_compute_hash_translates_core_argument_errors(plugin_registry, monkeypatch):
    registry = plugin_registry("api-typer")

    def compute_hash(spec, name, module=None):
        raise ValueError("name must be a non-empty string")

    with_stand_in(monkeypatch, "hashes", compute_hash=compute_hash)
    error = error_of(registry.dispatch("api-typer.compute_hash", {"names": ["A"], "algorithm": "ror13"}))
    assert error == {"code": "invalid_input", "message": "name must be a non-empty string"}


CANDIDATES = [{"module": "kernel32.dll", "names": ["LoadLibraryA", "GetProcAddress", "VirtualAlloc"]},
              {"module": "ntdll.dll", "names": ["NtClose"]}]


def test_resolve_hashes(api):
    result = api("resolve_hashes", hashes=["0xec0e4e8e", "0x726774c", 1, "0xffffffffffffffff"], candidates=CANDIDATES)
    assert result["ok"] is True, result["error"]
    rows = result["data"]["results"]
    assert rows[0]["matches"] == [{"algorithm": "ror13", "module": "kernel32.dll", "name": "LoadLibraryA"}]
    assert rows[1]["matches"] == [{"algorithm": "ror13_module", "module": "kernel32.dll", "name": "LoadLibraryA"}]
    assert rows[2] == {"hash": "0x1", "matches": [], "module_matches": []}
    assert len(result["data"]["algorithms"]) == 12 and result["data"]["names"] == 4 and result["data"]["modules"] == 2
    one = api("resolve_hashes", hashes=["0xec0e4e8e"], candidates=CANDIDATES, algorithms=["djb2", "djb2"])
    assert one["data"]["algorithms"] == ["djb2"] and one["data"]["results"][0]["matches"] == []
    assert any("no hash matched" in item for item in one["warnings"])
    folded = api("resolve_hashes", hashes=["0xec0e4e8e"], candidates=CANDIDATES, algorithms=["ROR13", "ror13"])
    assert folded["data"]["algorithms"] == ["ror13"] and len(folded["data"]["results"][0]["matches"]) == 1


def test_resolve_hashes_finds_module_hashes(api):
    module_hash = api("compute_hash", names=["x"], algorithm="crc32", module="ntdll.dll")["data"]["module_hash"]
    result = api("resolve_hashes", hashes=[module_hash], candidates=CANDIDATES, algorithms=["crc32"])
    assert result["data"]["results"][0]["module_matches"] == [{"algorithm": "crc32", "module": "ntdll.dll"}]


def test_resolve_hashes_limits_and_errors(api, monkeypatch):
    error = error_of(api("resolve_hashes", hashes=[1], candidates=CANDIDATES, algorithms=["sha1"]))
    assert error["code"] == "invalid_input" and "unknown hash algorithm" in error["message"]
    assert error_of(api("resolve_hashes", hashes=["0xzz"], candidates=CANDIDATES))["code"] == "invalid_input"
    monkeypatch.setattr(api_typer, "MAX_HASH_WORK", 10)
    error = error_of(api("resolve_hashes", hashes=[1], candidates=CANDIDATES))
    assert error["code"] == "limit_exceeded" and "4 candidate names x 12 algorithms" in error["message"]
    monkeypatch.setattr(api_typer, "MAX_CANDIDATE_NAMES", 3)
    error = error_of(api("resolve_hashes", hashes=[1], candidates=CANDIDATES))
    assert error["code"] == "limit_exceeded" and "more than 3" in error["message"]
    monkeypatch.setattr(api_typer, "MAX_CANDIDATE_NAMES", 100)
    monkeypatch.setattr(api_typer, "MAX_HASH_WORK", 1000)
    monkeypatch.setattr(api_typer, "MAX_HASH_CHARS", 80)
    error = error_of(api("resolve_hashes", hashes=[1], candidates=CANDIDATES, algorithms=["ror13", "crc32"]))
    assert error["code"] == "limit_exceeded" and "45 characters of candidate names x 2 algorithms" in error["message"]


def test_resolve_hashes_caps_the_matches(api, monkeypatch):
    monkeypatch.setattr(api_typer, "MAX_HASH_MATCH_ROWS", 2)
    many = [{"module": f"m{index}.dll", "names": ["LoadLibraryA"]} for index in range(3)]
    result = api("resolve_hashes", hashes=["0xec0e4e8e", "0xec0e4e8e"], candidates=many, algorithms=["ror13"])
    assert result["ok"] is True and result["meta"]["truncated"] is True
    rows = result["data"]["results"]
    assert len(rows[0]["matches"]) == 2 and rows[1]["matches"] == [] and rows[1]["module_matches"] == []
    assert any("only the first 2 matches are listed" in item for item in result["warnings"])


# ---------------------------------------------------------------------------------------------------------
# api-typer.resolve_ordinals, classify_names, list_resolvers
# ---------------------------------------------------------------------------------------------------------

def test_resolve_ordinals(api):
    result = api("resolve_ordinals", items=[{"module": "WS2_32.dll", "ordinal": 115},
                                            {"module": "mfc42.dll", "ordinal": 5},
                                            {"module": "nothing.dll", "ordinal": 3}],
                 ordinal_tables=[{"module": "MFC42.DLL", "entries": [{"ordinal": 5, "name": "AfxFive"}]}])
    assert result["ok"] is True, result["error"]
    rows = result["data"]["results"]
    # the plugin bundles no ordinal tables: a well-known ordinal without a supplied table has no name
    assert rows[0] == {"module": "WS2_32.dll", "canonical_module": "ws2_32", "ordinal": 115, "name": None,
                       "source": None, "placeholder": "Ordinal_ws2_32_115"}
    assert rows[1]["name"] == "AfxFive" and rows[1]["source"] == "supplied"
    assert rows[2]["name"] is None and rows[2]["source"] is None and rows[2]["placeholder"] == "Ordinal_nothing_3"
    assert set(result["data"]) == {"results"}
    assert any("no known name" in item and "bundles no ordinal tables" in item for item in result["warnings"])
    assert error_of(api("resolve_ordinals", items=[{"module": "a", "ordinal": 0}]))["code"] == "invalid_input"
    known = api("resolve_ordinals", items=[{"module": "oleaut32", "ordinal": 2}],
                ordinal_tables=[{"module": "OLEAUT32.dll", "entries": [{"ordinal": 2, "name": "SysAllocString"}]}])
    assert known["data"]["results"][0]["name"] == "SysAllocString" and known["warnings"] == []
    assert known["data"]["results"][0]["source"] == "supplied"


def test_classify_names(api):
    result = api("classify_names", names=["__imp__GetProcAddress@8", "KERNEL32!LoadLibraryW", "ZwClose",
                                          "CreateFileW", "my_resolve", "1nvalid name"],
                 modules=["C:\\Windows\\System32\\KERNEL32.DLL", "libc.so.6", ""],
                 resolvers=["my_resolve:1:-"])
    assert result["ok"] is True, result["error"]
    rows = {row["name"]: row for row in result["data"]["names"]}
    gpa = rows["__imp__GetProcAddress@8"]
    assert gpa["undecorated"] == "GetProcAddress" and gpa["resolver"]["role"] == "resolve"
    assert gpa["resolver"]["name_index"] == 1 and gpa["resolver"]["module_index"] == 0
    assert rows["KERNEL32!LoadLibraryW"]["module"] == "kernel32"
    assert rows["KERNEL32!LoadLibraryW"]["resolver"]["encoding"] == "utf16"
    assert rows["ZwClose"]["canonical"] == "NtClose" and rows["ZwClose"]["resolver"] is None
    assert rows["CreateFileW"]["family"] == "CreateFile"
    assert rows["my_resolve"]["resolver"]["module_index"] is None
    assert rows["1nvalid name"]["plausible"] is False
    modules = result["data"]["modules"]
    assert [row["canonical"] for row in modules] == ["kernel32", "libc", None]
    assert modules[2]["plausible"] is False
    empty = api("classify_names")
    assert empty["data"] == {"names": [], "modules": []} and empty["warnings"] == ["no names or modules were given"]
    assert error_of(api("classify_names", names=["x"], resolvers=["a:b:c:d:e"]))["code"] == "invalid_input"


def test_list_resolvers(api):
    everything = api("list_resolvers")
    assert everything["ok"] is True, everything["error"]
    builtin = {row["name"]: row for row in everything["data"]["builtin"]}
    assert builtin["LdrGetProcedureAddress"]["out_index"] == 3
    assert builtin["LdrGetProcedureAddress"]["encoding"] == "ansi_string"
    assert builtin["dlsym"]["pseudo_handles"] == "dl"
    assert builtin["MmGetSystemRoutineAddress"]["fixed_module"] == "ntoskrnl"
    assert everything["data"]["user"] == [] and everything["data"]["errors"] == []
    loaders = api("list_resolvers", role="load", resolvers=["name=get_mod, role=load, arg=1", "my_resolve:1:-",
                                                            "name=h, role=hash, hash=1, algo=crc32, addr=0x401000",
                                                            "bad::::"])
    data = loaders["data"]
    assert {row["role"] for row in data["builtin"]} == {"load"}
    assert [row["name"] for row in data["user"]] == ["get_mod"]
    assert len(data["errors"]) == 1 and any("invalid" in item for item in loaders["warnings"])
    hashed = api("list_resolvers", role="resolve", resolvers=["name=h, role=hash, hash=1, algo=crc32, addr=0x401000"])
    (user,) = hashed["data"]["user"]
    assert user["hashing"] == "crc32" and user["address"] == "0x401000" and user["hash_index"] == 0


# ---------------------------------------------------------------------------------------------------------
# real system binary (opt-in): names read from the real bytes of notepad.exe
# ---------------------------------------------------------------------------------------------------------

def _pe_import(path):
    """(image base, pointer size, DLL name VA, DLL name bytes, function name VA, function name bytes) of the first
    by-name import of a PE file (a small, bounds-checked reader for this test only)."""
    with open(path, "rb") as handle:
        data = handle.read()
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[e_lfanew:e_lfanew + 4] == b"PE\0\0"
    sections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    optional_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    optional = e_lfanew + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    wide = magic == 0x20B
    image_base = struct.unpack_from("<Q" if wide else "<I", data, optional + (24 if wide else 28))[0]
    directories = optional + (112 if wide else 96)
    import_rva = struct.unpack_from("<I", data, directories + 8)[0]
    table = optional + optional_size
    spans = [struct.unpack_from("<IIII", data, table + 40 * index + 8) for index in range(sections)]

    def offset(rva):
        for virtual_size, virtual_address, raw_size, raw_offset in spans:
            if virtual_address <= rva < virtual_address + max(virtual_size, raw_size):
                return raw_offset + rva - virtual_address
        raise AssertionError(f"rva {rva:#x} is not in a section")

    def c_string(rva):
        start = offset(rva)
        return data[start:data.index(b"\0", start) + 1]

    descriptor = offset(import_rva)
    while True:
        lookup, _stamp, _chain, name_rva, first_thunk = struct.unpack_from("<IIIII", data, descriptor)
        assert name_rva, "no by-name import found"
        thunk = offset(lookup or first_thunk)
        entry = struct.unpack_from("<Q" if wide else "<I", data, thunk)[0]
        if entry and not entry >> (63 if wide else 31):
            hint_name = entry & 0x7FFFFFFF
            return (image_base, 8 if wide else 4, image_base + name_rva, c_string(name_rva),
                    image_base + hint_name + 2, c_string(hint_name + 2))
        descriptor += 20


@requires_real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="reads notepad.exe")
def test_real_notepad_bytes_feed_the_resolver(api):
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")
    if not os.path.isfile(path):
        pytest.skip("notepad.exe is not present")
    _base, size, dll_va, dll, name_va, name = _pe_import(path)
    document = {
        "pointer_size": size,
        "platform": "windows",
        "calls": [
            call("0x1000", "LoadLibraryA", [const(hex(dll_va))], {"kind": "local", "variable": "h"}),
            call("0x1010", "GetProcAddress", [{"kind": "call", "value": "0x1000"}, const(hex(name_va))],
                 {"kind": "global", "address": "0x2000"}),
        ],
        "memory": [{"address": hex(dll_va), "data_hex": dll.hex()}, {"address": hex(name_va), "data_hex": name.hex()}],
    }
    result = api("resolve_calls", analysis=document)
    assert result["ok"] is True, result["error"]
    (item,) = result["data"]["resolved"]["items"]
    assert item["name"] == name[:-1].decode("ascii")
    assert item["module"] == dll[:-1].decode("ascii").lower().rsplit(".", 1)[0]


def _pe_image(path):
    """(image base, pointer size, mapped sections [(va, bytes)], imports [(dll VA, dll name, [(name VA, name)])])
    of a PE file, as Binary Ninja maps it (a small, bounds-checked reader for this test only)."""
    with open(path, "rb") as handle:
        data = handle.read()
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[e_lfanew:e_lfanew + 4] == b"PE\0\0"
    sections = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    optional_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    optional = e_lfanew + 24
    wide = struct.unpack_from("<H", data, optional)[0] == 0x20B
    image_base = struct.unpack_from("<Q" if wide else "<I", data, optional + (24 if wide else 28))[0]
    import_rva = struct.unpack_from("<I", data, optional + (112 if wide else 96) + 8)[0]
    table = optional + optional_size
    spans = [struct.unpack_from("<IIII", data, table + 40 * index + 8) for index in range(sections)]
    mapped = [(image_base + va, data[raw:raw + min(vsize or rsize, rsize)]) for vsize, va, rsize, raw in spans if rsize]

    def offset(rva):
        for virtual_size, virtual_address, raw_size, raw_offset in spans:
            if virtual_address <= rva < virtual_address + max(virtual_size, raw_size):
                return raw_offset + rva - virtual_address
        raise AssertionError(f"rva {rva:#x} is not in a section")

    def c_string(rva):
        start = offset(rva)
        return data[start:data.index(b"\0", start)].decode("ascii")

    imports = []
    descriptor = offset(import_rva)
    while True:
        lookup, _stamp, _chain, name_rva, first_thunk = struct.unpack_from("<IIIII", data, descriptor)
        if not name_rva:
            break
        thunk, names = offset(lookup or first_thunk), []
        while True:
            entry = struct.unpack_from("<Q" if wide else "<I", data, thunk)[0]
            if not entry:
                break
            if not entry >> (63 if wide else 31):
                hint_name = entry & 0x7FFFFFFF
                names.append((image_base + hint_name + 2, c_string(hint_name + 2)))
            thunk += 8 if wide else 4
        imports.append((image_base + name_rva, c_string(name_rva), names))
        descriptor += 20
    return image_base, 8 if wide else 4, mapped, imports


@requires_real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="reads notepad.exe and cmd.exe")
@pytest.mark.parametrize("program", ["notepad.exe", "cmd.exe"])
def test_real_import_names_match_the_plugin_core_on_the_mapped_image(api, program):
    """LoadLibraryA(dll) + GetProcAddress(h, name) for the real imports of a system program, the names read through
    the program's mapped sections: the adapter's answer equals the plugin core run directly on the same image the
    plugin's bn_adapter reads through ViewMemory (same ResolutionEngine / detect_pointer_table settings)."""
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", program)
    if not os.path.isfile(path):
        pytest.skip(f"{program} is not present")
    _base, size, mapped, imports = _pe_image(path)
    imports = [item for item in imports if item[2]][:8]
    assert imports, "no by-name imports"
    calls, expected, slot, site = [], [], 0x7FF000000000 if size == 8 else 0x70000000, 0x1000
    for dll_va, dll, names in imports:
        loader = site
        calls.append(call(hex(loader), "LoadLibraryA", [const(hex(dll_va))], {"kind": "local", "variable": f"h{loader:x}"}))
        site += 0x10
        for name_va, name in names[:16]:
            calls.append(call(hex(site), "GetProcAddress", [{"kind": "call", "value": hex(loader)}, const(hex(name_va))],
                              {"kind": "global", "address": hex(slot)}))
            expected.append((hex(site), name, dll.lower().rsplit(".", 1)[0]))
            site, slot = site + 0x10, slot + size
        slot += 0x100
    memory = [{"address": hex(va + start), "data_hex": blob[start:start + 65536].hex()}
              for va, blob in mapped for start in range(0, len(blob), 65536)]
    document = {"pointer_size": size, "platform": "windows", "calls": calls, "memory": memory}
    result = api("resolve_calls", analysis=document, limit=1000)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    got = [(item["call_site"], item["name"], item["module"]) for item in data["resolved"]["items"]]
    assert got == expected and data["unresolved"] == []
    assert len(data["module_loads"]) == len(imports) and data["tables"]

    # The plugin's own path: core models built the way bn_adapter.record() builds them, read through the image.
    models = plugins.import_core("api-typer", "api_typer", "models")
    reader = plugins.import_core("api-typer", "api_typer", "reader")
    resolver = plugins.import_core("api-typer", "api_typer", "resolver")
    struct_builder = plugins.import_core("api-typer", "api_typer", "struct_builder")
    report = plugins.import_core("api-typer", "api_typer", "report")
    core_calls = []
    for item in calls:
        args = tuple(models.Value.call(int(arg["value"], 16)) if arg["kind"] == "call"
                     else models.Value.const(int(arg["value"], 16)) for arg in item["args"])
        dest = item["dest"]
        core_calls.append(models.ResolutionCall(
            addr=int(item["address"], 16), func_name=item["callee"], args=args, function=0x401000,
            dest_var=models.Dest.global_(int(dest["address"], 16)) if dest["kind"] == "global"
            else models.Dest.local(dest["variable"]),
            target_value=models.Value.load(int(item["target_value"]["value"], 16)) if "target_value" in item else None))
    engine = resolver.ResolutionEngine(reader.MemoryImage(mapped), pointer_size=size, big_endian=False, ordinal_tables={},
                                       extra_specs={}, limits=resolver.EngineLimits(max_wrapper_depth=4),
                                       platform="windows", export_names=None, own_exports={})
    direct = engine.resolve(core_calls, ())
    tables = struct_builder.detect_pointer_table(direct.resolved, pointer_size=size, min_entries=2, max_gap=2,
                                                 min_field_entries=1, calls=core_calls)
    assert [(hex(item.call_site), item.name, item.module, item.confidence, report.format_comment(item))
            for item in direct.resolved] == [(item["call_site"], item["name"], item["module"], item["confidence"],
                                              item["comment"]) for item in data["resolved"]["items"]]
    assert [table.to_c() for table in tables] == [table["declaration"] for table in data["tables"]]
