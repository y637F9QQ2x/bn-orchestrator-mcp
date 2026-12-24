"""magic-strings adapter tests (need a magic-strings checkout; see the ``ms_registry`` fixture).

The registry is built from this adapter's tools only, through ``Registry.dispatch`` exactly as the server
calls them, so these tests do not depend on which other adapters exist.  All inputs are synthetic and built
here; the tests that read real system binaries are gated behind ``BN_ORCH_REAL_BINARIES``.
"""

from __future__ import annotations

import ast
import dataclasses
import json
import os
import re
import sys
import threading
import time

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import magic_strings as ms
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from realbin import requires_real_binaries

TESTS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES_DIR = os.path.join(TESTS_DIR, "fixtures")
TINY_PE = os.path.join(FIXTURES_DIR, "tiny_pe.bin")
MANIFEST = os.path.join(os.path.dirname(TESTS_DIR), "bn_orchestrator", "manifest", "magic-strings.json")
PLUGIN_ROOTS = plugins.search_paths_from_env(dict(os.environ))
REQUIRE_PLUGINS = bool(os.environ.get("BN_ORCH_REQUIRE_PLUGINS"))

RESOLVE = "magic-strings.resolve_names"
CLASSIFY = "magic-strings.classify_strings"
DECODE = "magic-strings.decode_string"


@pytest.fixture
def ms_registry(tmp_path):
    """``ms_registry(**config)`` -> a registry of this adapter's tools whose plugin roots hold magic-strings."""

    def build(**overrides) -> Registry:
        if plugins.PluginManager(PLUGIN_ROOTS).package_dir(ms.PLUGIN_ID) is None:
            message = "plugin checkout not found: magic-strings (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(ms.TOOLS, config)

    return build


def write(tmp_path, name: str, content: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


# ---------------------------------------------------------------------------
# synthetic Binary Ninja data, shaped as the Binary Ninja MCP server reports it
# ---------------------------------------------------------------------------

def sample_analysis() -> dict:
    """Seven functions and their strings.

    * 0x1000 references "parse_header: bad magic %x" and "/src/net/parser.c"
    * 0x2000 passes "connect_peer" to log_error("%s: connection reset", "connect_peer")
    * 0x3000 references "Net::Socket::send" (and an address that is no string)
    * 0xa000..0xd000 pass their own identifier to the unnamed sub_9000(fmt, name), an inferred logger
    * 0xe000 (a user name) references the inner address 0x5302 of "xxparse_body: eof"
    """
    strings = [
        {"address": "0x5000", "value": "parse_header: bad magic %x", "encoding": "AsciiString"},
        {"address": "0x5020", "value": "%s: connection reset"},
        {"address": "0x5040", "value": "connect_peer"},
        {"address": "0x5060", "value": "Net::Socket::send"},
        {"address": "0x5080", "value": "/src/net/parser.c"},
        {"address": "0x50a0", "value": "%s: failed with %d"},
        {"address": "0x5300", "value": "xxparse_body: eof"},
    ]
    xrefs = [
        {"from": "0x1010", "to": "0x5000", "function": "0x1000"},
        {"from": "0x1020", "to": "0x5080", "function": "0x1000"},
        {"from": "0x2010", "to": "0x5020", "function": "0x2000"},
        {"from": "0x2014", "to": "0x5040", "function": "0x2000"},
        {"from": "0x3010", "to": "0x5060", "function": "0x3000"},
        {"from": "0x3020", "to": "0x9999", "function": "0x3000"},
        {"from": "0xe010", "to": "0x5302", "function": "0xe000"},
    ]
    call_sites = [
        {"caller": "0x2000", "address": "0x2018", "callee": "0x4000", "callee_names": ["log_error"],
         "args": ["0x5020", "0x5040"]},
    ]
    functions = [
        {"address": "0x1000", "name": "sub_1000"},
        {"address": "0x2000", "name": "sub_2000"},
        {"address": "0x3000", "name": "sub_3000"},
        {"address": "0x4000", "name": "log_error", "auto": False},
        {"address": "0x9000", "name": "sub_9000"},
        {"address": "0xe000", "name": "user_named", "auto": False},
    ]
    for index, (caller, name) in enumerate(((0xA000, "do_alpha"), (0xB000, "do_beta"), (0xC000, "do_gamma"),
                                            (0xD000, "do_delta"))):
        address = 0x5200 + index * 0x20
        strings.append({"address": hex(address), "value": name})
        xrefs.append({"from": hex(caller + 0x10), "to": hex(address), "function": hex(caller)})
        xrefs.append({"from": hex(caller + 0x14), "to": "0x50a0", "function": hex(caller)})
        call_sites.append({"caller": hex(caller), "address": hex(caller + 0x30), "callee": "0x9000",
                           "callee_names": ["sub_9000"], "args": ["0x50a0", hex(address), None]})
        functions.append({"address": hex(caller), "name": f"sub_{caller:x}"})
    return {"strings": strings, "xrefs": xrefs, "functions": functions, "call_sites": call_sites,
            "reserved_names": ["printf"]}


def resolve(registry, analysis=None, **arguments):
    arguments["analysis"] = sample_analysis() if analysis is None else analysis
    return registry.dispatch(RESOLVE, arguments)


def renames_of(result) -> dict:
    return {item["address"]: item["new_name"] for item in result["data"]["renames"]["items"]}


# ---------------------------------------------------------------------------
# specs and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid_and_match_the_manifest():
    assert [spec.name for spec in ms.TOOLS] == [RESOLVE, CLASSIFY, DECODE]
    for spec in ms.TOOLS:
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.input_schema["additionalProperties"] is False
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        assert len(spec.name) <= 40
    assert {spec.name: spec.requirement for spec in ms.TOOLS} == {
        RESOLVE: "bn_analysis", CLASSIFY: "bn_analysis", DECODE: "raw_bytes"}
    with open(MANIFEST, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == ms.PLUGIN_ID and fragment["package"] == ms.PACKAGE
    assert fragment["source"] == {"repo": "y637F9QQ2x/magic-strings", "ref": "1.0.5"}
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in ms.TOOLS}


def test_adapter_module_imports_no_plugin_code():
    """The core is imported lazily through ctx.import_core; the module itself imports only the framework."""
    with open(ms.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add("." * node.level + (node.module or ""))
    assert imported == {"__future__", "bisect", "typing", "..errors", ".base"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    registry = Registry(ms.TOOLS, Config(allowed_roots=(FIXTURES_DIR,), include_timing=False))
    assert registry.get(RESOLVE) is not None
    for name, arguments in (
        (RESOLVE, {"analysis": {"strings": [], "xrefs": []}}),
        (CLASSIFY, {"analysis": {"strings": []}}),
        (DECODE, {"path": TINY_PE, "file_offset": 0}),
    ):
        result = registry.dispatch(name, arguments)
        assert result["ok"] is False and result["error"]["code"] == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# magic-strings.resolve_names
# ---------------------------------------------------------------------------

def test_resolve_names(ms_registry):
    result = resolve(ms_registry())
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert renames_of(result) == {
        "0x1000": "parse_header",
        "0x2000": "connect_peer",
        "0x3000": "Net::Socket::send",
        "0xa000": "do_alpha",
        "0xb000": "do_beta",
        "0xc000": "do_gamma",
        "0xd000": "do_delta",
    }
    first = data["renames"]["items"][0]
    assert first["old_name"] == "sub_1000" and first["score"] == pytest.approx(0.85)
    assert first["evidence"] == {"string_address": "0x5000", "excerpt": "parse_header: bad magic %x",
                                 "kind": "log_prefix", "confidence": pytest.approx(0.85), "role": None,
                                 "via_data": False, "shared_by": 1}
    assert first["alternatives"] == [{"name": "parser", "score": pytest.approx(0.2325)}]
    connect = data["renames"]["items"][1]
    assert connect["evidence"]["role"] == "name_arg" and connect["score"] == pytest.approx(0.72)
    assert data["inferred_loggers"] == [
        {"address": "0x9000", "name": "sub_9000", "callers": 4,
         "description": "function name in argument 2, format string in argument 1"}
    ]
    rejections = data["rejections"]
    assert rejections["counts"] == {"already_named": 1, "below_threshold": 1}
    by_name = {item["name"]: item for item in rejections["items"]}
    assert by_name["parse_body"]["address"] == "0xe000" and by_name["parse_body"]["reason"] == "already_named"
    assert by_name["parse_body"]["meaning"] == "the function already has a name"
    stats = data["stats"]
    assert stats["referencing_functions"] == 8 and stats["xrefs_ignored"] == 1 and stats["log_functions"] == 2
    assert stats["call_sites_examined"] == 5 and stats["truncated"] is False
    assert data["options"]["threshold"] == 0.5 and data["options"]["kinds"] == sorted(ms.KINDS)
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["truncated"] is False
    assert result["warnings"] == ["1 cross-reference(s) do not point at or into a supplied string and were ignored"]


def test_calls_in_other_functions_are_ignored(ms_registry):
    """As in the plugin, only the call sites of the functions that reference a string are analysed."""
    analysis = sample_analysis()
    analysis["call_sites"].append({"caller": "0x7777", "address": "0x7778", "callee": "0x9000", "args": ["0x50a0"]})
    result = resolve(ms_registry(), analysis)
    assert result["data"]["stats"]["call_sites_examined"] == 5
    assert len(renames_of(result)) == 7


def test_resolve_names_pages_the_renames(ms_registry):
    result = resolve(ms_registry(), limit=2, offset=1)
    page = result["data"]["renames"]
    assert page["returned"] == 2 and page["total"] == 7 and page["next_offset"] == 3
    assert [item["address"] for item in page["items"]] == ["0x2000", "0x3000"]
    assert result["meta"]["truncated"] is True


def test_threshold_and_kinds_reach_the_core(ms_registry):
    registry = ms_registry()
    strict = resolve(registry, threshold=0.8)
    assert renames_of(strict) == {"0x1000": "parse_header"}
    only_paths = resolve(registry, kinds=["file_path"], threshold=0.1)
    assert renames_of(only_paths) == {"0x1000": "parser"}
    assert only_paths["data"]["options"]["kinds"] == ["file_path"]


def test_without_call_sites_the_role_bonus_is_missing(ms_registry):
    analysis = sample_analysis()
    del analysis["call_sites"]
    result = resolve(ms_registry(), analysis)
    assert "0x2000" not in renames_of(result)  # "connect_peer" alone scores 0.45 < 0.5
    assert any("analysis.call_sites was not supplied" in item for item in result["warnings"])
    assert result["data"]["stats"]["call_sites_examined"] == 0
    disabled = resolve(ms_registry(), detect_log_calls=False)
    assert "0x2000" not in renames_of(disabled) and disabled["data"]["inferred_loggers"] == []


def test_extra_log_functions_mark_a_custom_logger(ms_registry):
    analysis = sample_analysis()
    analysis["call_sites"][0]["callee_names"] = ["emit_line"]
    analysis["call_sites"][0]["callee"] = "0x4400"
    plain = resolve(ms_registry(), analysis, infer_log_functions=False)
    assert plain["data"]["renames"]["items"][1]["evidence"]["role"] == "name_arg"  # the "%s:" slot names it
    analysis["call_sites"][0]["args"] = ["0x5040"]  # no format string: only the logger name helps
    unknown = resolve(ms_registry(), analysis, infer_log_functions=False)
    assert "0x2000" not in renames_of(unknown)
    known = resolve(ms_registry(), analysis, infer_log_functions=False, extra_log_functions=["emit_*", ""])
    assert renames_of(known)["0x2000"] == "connect_peer"


def test_inner_addresses_and_wide_strings(ms_registry):
    analysis = {
        "strings": [
            {"address": "0x7000", "value": "xxread_block: short read", "encoding": "AsciiString"},
            {"address": "0x7100", "value": "yywrite_block: failed", "encoding": "Utf16String"},
        ],
        "xrefs": [
            {"from": "0x1010", "to": "0x7002", "function": "0x1000"},
            {"from": "0x2010", "to": "0x7104", "function": "0x2000"},  # byte 4 = UTF-16 character 2
            {"from": "0x3010", "to": "0x7103", "function": "0x3000"},  # inside a code unit: no text
        ],
        "functions": [{"address": "0x1000", "name": "sub_1000"}, {"address": "0x2000", "name": "sub_2000"},
                      {"address": "0x3000", "name": "sub_3000"}],
    }
    result = resolve(ms_registry(), analysis)
    assert renames_of(result) == {"0x1000": "read_block", "0x2000": "write_block"}
    assert result["data"]["stats"]["xrefs_ignored"] == 1


def test_inner_addresses_follow_the_string_encoding(ms_registry):
    """Byte addresses map to characters through the string's encoding, as the plugin decodes view memory."""
    analysis = {
        "strings": [
            {"address": "0x7000", "value": "ééopen_file: denied", "encoding": "Utf8String"},  # 2 bytes each
            {"address": "0x7100", "value": "ééclose_file: denied", "encoding": "AsciiString"},  # latin-1
            {"address": "0x7200", "value": "😀seek_file: denied", "encoding": "Utf32String"},
            {"address": "0x7300", "value": "éxxflush_file: denied"},  # no type and not ASCII: exact only
            {"address": "0x7400", "value": "\u4e00\u4e00sync_file: denied", "encoding": "AsciiString"},  # not latin-1
            {"address": "0x7500", "value": "😀trim_file: denied", "encoding": "Utf16String"},  # a surrogate pair
        ],
        "xrefs": [
            {"from": "0x1010", "to": "0x7004", "function": "0x1000"},
            {"from": "0x1014", "to": "0x7001", "function": "0x1000"},  # a UTF-8 continuation byte
            {"from": "0x2010", "to": "0x7102", "function": "0x2000"},
            {"from": "0x3010", "to": "0x7204", "function": "0x3000"},
            {"from": "0x4010", "to": "0x7303", "function": "0x4000"},
            {"from": "0x5010", "to": "0x7402", "function": "0x5000"},
            {"from": "0x6010", "to": "0x7504", "function": "0x6000"},
            {"from": "0x6014", "to": "0x7502", "function": "0x6000"},  # the low surrogate: inside a character
        ],
        "functions": [{"address": hex(0x1000 * n), "name": f"sub_{n}000"} for n in range(1, 7)],
    }
    result = resolve(ms_registry(), analysis)
    assert renames_of(result) == {"0x1000": "open_file", "0x2000": "close_file", "0x3000": "seek_file",
                                  "0x6000": "trim_file"}
    assert result["data"]["stats"]["xrefs_ignored"] == 4


def test_inner_addresses_past_max_string_length(ms_registry):
    """A pointer deep inside a long string still decodes from there (the cap applies to the text handed out)."""
    analysis = {
        "strings": [{"address": "0x7000", "value": "x" * 300 + "parse_deep: bad"}],
        "xrefs": [{"from": "0x1010", "to": hex(0x7000 + 300), "function": "0x1000"}],
        "functions": [{"address": "0x1000", "name": "sub_1000"}],
    }
    result = resolve(ms_registry(), analysis, max_string_length=64)
    assert renames_of(result) == {"0x1000": "parse_deep"}


def test_pointer_length_slices_are_cut(ms_registry):
    """A (pointer, length) argument pair cuts a NUL-less literal, as Rust and Go pass them."""
    analysis = {
        "strings": [{"address": "0x7000", "value": "open_configfailed to open"},
                    {"address": "0x7100", "value": "wide_namexx", "encoding": "Utf16String"}],
        "xrefs": [{"from": "0x1010", "to": "0x7000", "function": "0x1000"},
                  {"from": "0x1014", "to": "0x7100", "function": "0x1000"}],
        "functions": [{"address": "0x1000", "name": "sub_1000"}],
        "call_sites": [{"caller": "0x1000", "address": "0x1020", "callee": "0x4000", "callee_names": ["log_error"],
                        "args": ["0x7000", 11, "0x7100", 9]}],
    }
    result = resolve(ms_registry(), analysis)
    assert result["ok"] is True, result["error"]
    assert result["data"]["stats"]["log_functions"] == 1


def test_data_references_and_source_location(ms_registry):
    analysis = {
        "strings": [
            {"address": "0x7000", "value": "load_settings", "data_ref_functions": ["0x1000"], "source_location": True},
            {"address": "0x7040", "value": "save_settings", "data_ref_functions": ["0x2000", "0x2000"]},
        ],
        "xrefs": [],
        "functions": [{"address": "0x1000", "name": "sub_1000"}, {"address": "0x2000", "name": "sub_2000"}],
    }
    # a repeated function counts once (no uniqueItems: checking it costs O(n^2) for lists mixing ints and strings)
    repeated = resolve(ms_registry(), analysis, threshold=0.3)
    assert repeated["ok"] is True, repeated["error"]
    analysis["strings"][1]["data_ref_functions"] = ["0x2000"]
    result = resolve(ms_registry(), analysis, threshold=0.3)
    assert result["ok"] is True, result["error"]
    assert repeated["data"] == result["data"]
    items = {item["address"]: item for item in result["data"]["renames"]["items"]}
    assert items["0x1000"]["new_name"] == "load_settings" and items["0x1000"]["evidence"]["via_data"] is True
    assert items["0x1000"]["score"] > items["0x2000"]["score"]  # a source_location record is not discounted
    ignored = resolve(ms_registry(), analysis, threshold=0.3, follow_data_refs=False)
    assert ignored["data"]["renames"]["items"] == []
    assert any("no supplied cross-reference" in item for item in ignored["warnings"])


def test_code_sections_drop_instruction_bytes(ms_registry):
    analysis = sample_analysis()
    analysis["code_sections"] = [{"start": "0x5000", "end": "0x5001"}]
    result = resolve(ms_registry(), analysis)
    assert "0x1000" not in renames_of(result)  # "parse_header: ..." lies in code; the path alone scores too low
    assert renames_of(result)["0x2000"] == "connect_peer"
    assert result["data"]["stats"]["strings_in_code_sections"] == 1 and result["data"]["stats"]["xrefs_ignored"] == 2
    analysis["code_sections"] = [{"start": "0x6000", "end": "0x5000"}]
    reversed_ = resolve(ms_registry(), analysis)
    assert reversed_["error"]["code"] == "invalid_input" and "code_sections[0]" in reversed_["error"]["message"]


def test_user_names_reserved_names_and_unknown_functions(ms_registry):
    analysis = sample_analysis()
    analysis["functions"] = [item for item in analysis["functions"] if item["address"] != "0x3000"]
    analysis["functions"][0]["auto"] = False  # sub_1000 was named by the user
    analysis["reserved_names"] = ["connect_peer"]
    result = resolve(ms_registry(), analysis)
    names = renames_of(result)
    assert "0x1000" not in names and "0x2000" not in names
    assert names["0x3000"] == "Net::Socket::send"
    counts = result["data"]["rejections"]["counts"]
    assert counts["name_taken"] == 1 and counts["already_named"] >= 2
    rename = next(item for item in result["data"]["renames"]["items"] if item["address"] == "0x3000")
    assert rename["old_name"] is None
    assert any("have no entry in analysis.functions (first: 0x3000)" in item for item in result["warnings"])


def test_empty_and_unreferenced_inputs_are_honest(ms_registry):
    registry = ms_registry()
    empty = resolve(registry, {"strings": [], "xrefs": []})
    assert empty["ok"] is True and empty["data"]["renames"]["total"] == 0
    assert any("there is nothing to name" in item for item in empty["warnings"])
    unreferenced = resolve(registry, {"strings": [{"address": 1, "value": "parse_header: x"}], "xrefs": []})
    assert any("no supplied cross-reference" in item for item in unreferenced["warnings"])
    weak = resolve(registry, {"strings": [{"address": 1, "value": "/a/tiny.c"}],
                              "xrefs": [{"from": 2, "to": 1, "function": 3}]})
    assert weak["data"]["renames"]["total"] == 0
    assert any("no rename is proposed" in item for item in weak["warnings"])


def test_a_slice_at_the_reference_cuts_an_unnamed_literal(ms_registry):
    """As bn_adapter._slice_length: a length passed next to the pointer at the referencing call cuts the text."""
    analysis = {
        "strings": [{"address": "0x7000", "value": "open_configfailed to open"}],
        "xrefs": [{"from": "0x1020", "to": "0x7000", "function": "0x1000"}],
        "functions": [{"address": "0x1000", "name": "sub_1000"}],
        "call_sites": [{"caller": "0x1000", "address": "0x1020", "callee": "0x4000", "callee_names": ["log_error"],
                        "args": ["0x7000", 11]}],
    }
    result = resolve(ms_registry(), analysis)
    assert renames_of(result) == {"0x1000": "open_config"}
    assert result["data"]["renames"]["items"][0]["evidence"]["excerpt"] == "open_config"
    elsewhere = dict(analysis, xrefs=[{"from": "0x1010", "to": "0x7000", "function": "0x1000"}])
    assert renames_of(resolve(ms_registry(), elsewhere)) == {}  # no call at the reference: the blob stays whole
    too_long = dict(analysis, call_sites=[dict(analysis["call_sites"][0], args=["0x7000", 99])])
    assert renames_of(resolve(ms_registry(), too_long)) == {}


def test_a_pointer_in_the_last_argument_slot_has_no_length(ms_registry):
    """Regression: a string pointer passed last (no argument after it) at the reference must not crash."""
    analysis = {
        "strings": [{"address": "0x7000", "value": "hello world"}, {"address": "0x7100", "value": "parse_header: bad"}],
        "xrefs": [{"from": "0x1020", "to": "0x7000", "function": "0x1000"},
                  {"from": "0x1030", "to": "0x7100", "function": "0x1000"}],
        "functions": [{"address": "0x1000", "name": "sub_1000"}],
        "call_sites": [{"caller": "0x1000", "address": "0x1020", "callee": "0x4000", "args": [None, "0x7000"]}],
    }
    result = resolve(ms_registry(), analysis)
    assert result["ok"] is True, result["error"]
    assert renames_of(result) == {"0x1000": "parse_header"}


def test_only_name_strings_select_the_functions(ms_registry):
    """As bn_adapter.collect: a function that references no name string is not a referencing function."""
    analysis = {
        "strings": [{"address": "0x5000", "value": "%s: failed with %d"}, {"address": "0x5100", "value": "parse_header: bad"}],
        "xrefs": [{"from": "0x1010", "to": "0x5000", "function": "0x1000"},
                  {"from": "0x2010", "to": "0x5100", "function": "0x2000"}],
        "functions": [{"address": "0x2000", "name": "sub_2000"}],
        "call_sites": [{"caller": "0x1000", "address": "0x1020", "args": ["0x5000"]},
                       {"caller": "0x2000", "address": "0x2020", "args": ["0x5100"]}],
    }
    result = resolve(ms_registry(), analysis)
    assert renames_of(result) == {"0x2000": "parse_header"}
    stats = result["data"]["stats"]
    assert stats["referencing_functions"] == 1 and stats["string_records"] == 1 and stats["call_sites_examined"] == 1
    assert result["warnings"] == []  # 0x1000 is not reported as a function without a name
    analysis["xrefs"].append({"from": "0x3010", "to": "0x5100", "function": "0x3000"})
    crowded = resolve(ms_registry(), analysis, max_refs_per_string=1)
    assert crowded["data"]["stats"]["referencing_functions"] == 0 and renames_of(crowded) == {}
    analysis["strings"].append({"address": "0x5200", "value": "load_settings", "data_ref_functions": ["0x4000", "0x5000"]})
    indirect = resolve(ms_registry(), analysis, max_refs_per_string=1, threshold=0.1)
    assert renames_of(indirect) == {} and indirect["data"]["stats"]["referencing_functions"] == 0
    analysis["strings"][-1]["value"] = "%d items"  # data references to a string that names nothing are ignored
    analysis["strings"][-1]["data_ref_functions"] = ["0x4000"]
    assert resolve(ms_registry(), analysis, threshold=0.1)["data"]["stats"]["referencing_functions"] == 2


def test_call_sites_per_function_are_capped(ms_registry, monkeypatch):
    monkeypatch.setattr(ms, "MAX_CALL_SITES_PER_FUNCTION", 1)
    analysis = sample_analysis()
    analysis["call_sites"].insert(0, {"caller": "0x2000", "address": "0x2004", "callee_names": ["", "x", "x"]})
    result = resolve(ms_registry(), analysis)
    assert result["data"]["stats"]["call_sites_examined"] == 5  # 0x2000's log_error call is past the cap
    assert "0x2000" not in renames_of(result)  # so "connect_peer" lacks its name_arg role (0.45 < 0.5)


def test_paging_offsets_are_bounded(ms_registry):
    registry = ms_registry()
    for name, analysis in ((RESOLVE, {"strings": [], "xrefs": []}), (CLASSIFY, {"strings": []})):
        huge = registry.dispatch(name, {"analysis": analysis, "offset": 10 ** 30})
        assert huge["error"]["code"] == "invalid_input" and "$.offset" in huge["error"]["message"], name
        edge = registry.dispatch(name, {"analysis": analysis, "offset": ms.MAX_OFFSET})
        assert edge["ok"] is True, name


def test_string_table_and_argument_texts(ms_registry):
    ms_registry()  # skips without a plugin checkout
    classifiers = plugins.import_core(ms.PLUGIN_ID, ms.PACKAGE, "classifiers")
    callsites = plugins.import_core(ms.PLUGIN_ID, ms.PACKAGE, "callsites")
    table = ms._StringTable({
        0x100: ("wide_namexx", True, ms._codec("Utf16String", "wide_namexx")),
        0x200: ("%s: bad %d", True, ms._codec(None, "%s: bad %d")),
        0x300: ("\u00e9t\u00e9_ok", True, ms._codec("utf8", "")),
        0x400: ("\ud800oops", True, ms._codec("Utf32String", "")),  # cannot be encoded
    }, 64)
    assert table.lookup(0x102) == ("ide_namexx", True) and table.lookup(0x101) is None
    assert table.lookup(0x400) == ("\ud800oops", True) and table.lookup(0x404) is None and table.lookup(0x50) is None
    assert table.cut(0x100, 8) == "wide" and table.cut(0x100, 7) is None and table.cut(0x100, 23) is None
    assert table.cut(0x300, 1) is None and table.cut(0x300, 3) == "\u00e9t"
    assert table.remaining(0x104) == 18 and table.remaining(0x50) == 0 and table.unit(0x100) == 2 and table.unit(0x50) == 1
    assert ms._codec("Utf32String", "") == "utf-32-le" and ms._codec("wchar_t", "") == "utf-16-le"
    assert ms._codec("AsciiString", "\u00e9") == "latin-1" and ms._codec(None, "\u00e9") is None
    sites = [callsites.CallSite(1, 2, None, (), (0x100, 9, 0x200, 3, 0x300, 1, 0x999))]
    texts = ms._argument_texts(sites, table, classifiers)
    assert texts == {0x100: "wide_name", 0x200: "%s: bad %d", 0x300: "\u00e9t\u00e9_ok"}  # a cut character keeps the text
    assert ms._slice_length([5, 6, 7], {5: (0x100, 4), 6: (0x100,)}, 0x100, 64) == 4
    assert ms._slice_length([5], {5: (0x100, 0)}, 0x100, 64) is None


def test_truncated_strings_are_not_trusted(ms_registry):
    """A string cut by the listing (complete: false) or by max_string_length gives no bare-identifier name."""
    analysis = {
        "strings": [{"address": 1, "value": "connect_peer", "complete": False},
                    {"address": 2, "value": "x" * 40 + " " + "y" * 40}],
        "xrefs": [{"from": 10, "to": 1, "function": 100}, {"from": 11, "to": 2, "function": 200}],
        "call_sites": [{"caller": 100, "address": 12, "callee": 300, "callee_names": ["log_error"], "args": [1]}],
    }
    result = resolve(ms_registry(), analysis)
    assert result["ok"] is True and result["data"]["renames"]["total"] == 0
    cut = ms_registry().dispatch(CLASSIFY, {"analysis": {"strings": [{"address": 1, "value": "connect_peer" * 10}]},
                                            "max_string_length": 16, "include_unnamed": True})
    item = cut["data"]["results"]["items"][0]
    assert item["complete"] is False and item["length"] == 120 and item["names"] == []
    assert "cut off" in item["diagnosis"]


@pytest.mark.parametrize(
    "analysis, fragment",
    [
        ({"strings": "nope", "xrefs": []}, "$.analysis.strings"),
        ({"strings": [{"address": "zz", "value": "a"}], "xrefs": []}, "$.analysis.strings[0].address"),
        ({"strings": [], "xrefs": [{"from": 1, "to": 2}]}, "$.analysis.xrefs[0]"),
        ({"strings": [], "xrefs": [], "il": []}, "$.analysis"),
        ({"strings": [{"address": -1, "value": "a"}], "xrefs": []}, "$.analysis.strings[0].address"),
        ({"strings": [{"address": 1, "value": 7}], "xrefs": []}, "$.analysis.strings[0].value"),
        ({"xrefs": []}, "$.analysis"),
    ],
)
def test_garbage_analysis_is_rejected(ms_registry, analysis, fragment):
    result = ms_registry().dispatch(RESOLVE, {"analysis": analysis})
    assert result["ok"] is False and result["error"]["code"] == "invalid_input"
    assert fragment in result["error"]["message"]


def test_duplicate_string_addresses_are_rejected(ms_registry):
    analysis = {"strings": [{"address": 16, "value": "a_b"}, {"address": "0x10", "value": "c_d"}], "xrefs": []}
    result = resolve(ms_registry(), analysis)
    assert result["error"]["code"] == "invalid_input"
    assert result["error"]["message"].startswith("analysis.strings[1] repeats the address 0x10")
    assert result["error"]["details"] == {"path": "$.analysis.strings[1].address"}


def test_long_lists_are_capped_and_marked(ms_registry, monkeypatch):
    monkeypatch.setattr(ms, "MAX_REJECTIONS_LISTED", 1)
    monkeypatch.setattr(ms, "MAX_LOGGERS_LISTED", 0)
    result = resolve(ms_registry())
    assert len(result["data"]["rejections"]["items"]) == 1 and result["data"]["rejections"]["total"] == 2
    assert result["data"]["inferred_loggers"] == []
    assert result["meta"]["truncated"] is True
    assert any("only the first 1 of 2 rejected candidates" in item for item in result["warnings"])
    assert any("only the first 0 of 1 inferred loggers" in item for item in result["warnings"])


class StandInCore:
    """The real core modules, with engine.plan_names replaced (to reach the cancellation and limit branches)."""

    def __init__(self, real_import, plan_names):
        self._real_import = real_import
        self._plan_names = plan_names

    def __call__(self, plugin_id, pkg, module=""):
        real = self._real_import(plugin_id, pkg, module)
        if module != "engine":
            return real
        stand_in = type("Engine", (), {})()
        for name in ("classify_for_naming", "classify_all_for_naming", "diagnose_string"):
            setattr(stand_in, name, getattr(real, name))
        stand_in.plan_names = lambda *args, **kwargs: self._plan_names(real, *args, **kwargs)
        return stand_in


def with_stand_in(monkeypatch, plan_names):
    monkeypatch.setattr(plugins, "import_core", StandInCore(plugins.import_core, plan_names))


def test_core_cancellation_becomes_a_timeout(ms_registry, monkeypatch):
    registry = ms_registry()

    def plan_names(real, *args, should_cancel, **kwargs):
        while not should_cancel():
            time.sleep(0.01)
        return real.plan_names(*args, should_cancel=lambda: True, **kwargs)

    with_stand_in(monkeypatch, plan_names)
    arguments = {"analysis": sample_analysis()}
    result = registry.dispatch(RESOLVE, arguments, deadline=time.monotonic() + 0.3)
    assert result["error"]["code"] == "timeout"


def test_a_cancelled_plan_without_a_reason_is_a_defect(ms_registry, monkeypatch):
    registry = ms_registry()
    with_stand_in(monkeypatch, lambda real, *args, **kwargs: real.plan_names(*args, **dict(kwargs, should_cancel=lambda: True)))
    result = registry.dispatch(RESOLVE, {"analysis": sample_analysis()})
    assert result["error"]["code"] == "internal_error"


def test_a_core_limit_marks_the_result_truncated(ms_registry, monkeypatch):
    registry = ms_registry()
    with_stand_in(monkeypatch, lambda real, *args, **kwargs: dataclasses.replace(real.plan_names(*args, **kwargs),
                                                                                 truncated=True))
    result = registry.dispatch(RESOLVE, {"analysis": sample_analysis()})
    assert result["ok"] is True and result["meta"]["truncated"] is True
    assert result["data"]["stats"]["truncated"] is True
    assert any("stopped collecting candidates" in item for item in result["warnings"])


def test_a_wide_slice_at_the_reference_counts_code_units(ms_registry):
    """Regression: as bn_adapter.collect, the slice length of a wide string counts characters, not bytes."""
    analysis = {
        "strings": [{"address": "0x1000", "value": "Net::Socket::connect trailing", "encoding": "Utf16String"}],
        "xrefs": [{"from": "0x2000", "to": "0x1000", "function": "0x3000"}],
        "functions": [{"address": "0x3000", "name": "sub_3000"}],
        "call_sites": [{"caller": "0x3000", "address": "0x2000", "args": ["0x1000", 20]}],
    }
    result = resolve(ms_registry(), analysis, threshold=0.1)
    assert result["ok"] is True, result["error"]
    assert renames_of(result) == {"0x3000": "Net::Socket::connect"}  # 20 characters, not 20 bytes ("Net::Socke")
    assert result["data"]["renames"]["items"][0]["evidence"]["excerpt"] == "Net::Socket::connect"
    # The limit counts characters too: 40 exceeds the 29 characters of the string, so nothing is cut.
    too_long = dict(analysis, call_sites=[dict(analysis["call_sites"][0], args=["0x1000", 40])])
    assert renames_of(resolve(ms_registry(), too_long, threshold=0.1)) == {}


def test_a_function_text_before_a_small_integer_stays_whole(ms_registry):
    """Regression: as bn_adapter._argument_texts, __PRETTY_FUNCTION__ followed by __LINE__ is not cut."""
    ms_registry()  # skips without a plugin checkout
    classifiers = plugins.import_core(ms.PLUGIN_ID, ms.PACKAGE, "classifiers")
    callsites = plugins.import_core(ms.PLUGIN_ID, ms.PACKAGE, "callsites")
    signature = "void Net::Socket::connect(int)"
    table = ms._StringTable({
        0x500: (signature, True, ms._codec("AsciiString", signature)),
        0x600: ("open_configfailed to open", True, ms._codec(None, "open_configfailed to open")),
    }, 64)
    sites = [callsites.CallSite(1, 2, None, ("log_msg",), (0x500, 12, 0x600, 11))]
    texts = ms._argument_texts(sites, table, classifiers, callsites.is_function_text)
    assert texts == {0x500: signature, 0x600: "open_config"}  # a slice that stays a name is still cut
    analysis = {
        "strings": [{"address": "0x5000", "value": signature}, {"address": "0x5100", "value": "%s:%d: bad"}],
        "xrefs": [{"from": "0x1010", "to": "0x5000", "function": "0x1000"},
                  {"from": "0x1014", "to": "0x5100", "function": "0x1000"}],
        "functions": [{"address": "0x1000", "name": "sub_1000"}],
        "call_sites": [{"caller": "0x1000", "address": "0x1020", "callee": "0x4000", "callee_names": ["log_msg"],
                        "args": ["0x5100", "0x5000", 12]}],
    }
    result = resolve(ms_registry(), analysis, threshold=0.1)
    assert result["ok"] is True, result["error"]
    rename = result["data"]["renames"]["items"][0]
    assert rename["new_name"] == "Net::Socket::connect" and rename["evidence"]["role"] == "name_arg"


def test_data_references_poll_for_cancellation(ms_registry, monkeypatch):
    """Regression: the follow_data_refs loop polls the call's cancellation instead of running every string."""
    registry = ms_registry()
    event = threading.Event()
    calls = []

    class CancellingEngine:
        def __init__(self, real):
            self._real = real

        def __getattr__(self, name):
            return getattr(self._real, name)

        def classify_for_naming(self, *args, **kwargs):
            calls.append(None)
            event.set()  # the call is cancelled while the first data-referenced string is classified
            return self._real.classify_for_naming(*args, **kwargs)

    real_import = plugins.import_core

    def import_core(plugin_id, pkg, module=""):
        real = real_import(plugin_id, pkg, module)
        return CancellingEngine(real) if module == "engine" else real

    monkeypatch.setattr(plugins, "import_core", import_core)
    strings = [{"address": hex(0x10000 + 0x20 * index), "value": f"load_item_{index}", "data_ref_functions": ["0x1000"]}
               for index in range(600)]
    result = registry.dispatch(RESOLVE, {"analysis": {"strings": strings, "xrefs": []}}, cancel_event=event)
    assert result["error"]["code"] == "cancelled"
    assert len(calls) == 256  # stopped at the next poll, not after all 600 strings


# ---------------------------------------------------------------------------
# magic-strings.classify_strings
# ---------------------------------------------------------------------------

def classify(registry, strings, **arguments):
    arguments["analysis"] = {"strings": strings}
    return registry.dispatch(CLASSIFY, arguments)


def test_classify_strings(ms_registry):
    strings = sample_analysis()["strings"]
    result = classify(ms_registry(), strings)
    assert result["ok"] is True, result["error"]
    items = {item["address"]: item for item in result["data"]["results"]["items"]}
    assert set(items) == {"0x5000", "0x5040", "0x5060", "0x5080", "0x5300", "0x5200", "0x5220", "0x5240", "0x5260"}
    assert items["0x5000"]["names"] == [{"name": "parse_header", "kind": "log_prefix", "confidence": pytest.approx(0.85),
                                         "extracted": "parse_header", "full_name": None}]
    assert items["0x5000"]["diagnosis"] == "LOG_PREFIX: parse_header (confidence 0.85)"
    assert items["0x5080"]["names"][0]["kind"] == "file_path"
    assert result["data"]["summary"] == {"strings": 11, "named": 9, "unnamed": 2}
    everything = classify(ms_registry(), strings, include_unnamed=True)
    unnamed = {item["address"]: item for item in everything["data"]["results"]["items"] if not item["names"]}
    assert unnamed["0x5020"]["diagnosis"] == "a format string without a recognisable function name"
    assert everything["data"]["results"]["total"] == 11


def test_classify_strings_options_and_paging(ms_registry):
    registry = ms_registry()
    strings = [{"address": 1, "value": "Net::Socket::connect_with_a_rather_long_name: failed"},
               {"address": 2, "value": "/src/net/parser.c"}]
    result = classify(registry, strings, kinds=["log_prefix", "qualified_name"], keep_scope=False, max_name_length=16,
                      limit=1)
    page = result["data"]["results"]
    assert page["total"] == 1 and page["returned"] == 1 and result["meta"]["truncated"] is False
    name = page["items"][0]["names"][0]
    assert name["name"] == "Net_Socket_conne" and name["full_name"] == "Net_Socket_connect_with_a_rather_long_name"
    scoped = classify(registry, strings[:1], max_name_length=16)["data"]["results"]["items"][0]["names"][0]
    assert scoped["name"] == "connect_with_a_r" and scoped["full_name"] == "Net::Socket::connect_with_a_rather_long_name"
    paged = classify(registry, strings + [{"address": 3, "value": "parse_header: bad"}], limit=1, offset=1)
    assert paged["data"]["results"]["next_offset"] == 2 and paged["meta"]["truncated"] is True


def test_classify_strings_empty_and_nameless(ms_registry):
    empty = classify(ms_registry(), [])
    assert empty["ok"] is True and empty["data"]["summary"] == {"strings": 0, "named": 0, "unnamed": 0}
    assert empty["warnings"] == ["analysis.strings is empty: there is nothing to classify"]
    nameless = classify(ms_registry(), [{"address": 1, "value": "\x00\x01garbage\xff"}, {"address": 2, "value": ""}],
                        include_unnamed=True)
    assert nameless["ok"] is True and nameless["data"]["summary"]["named"] == 0
    assert nameless["data"]["results"]["items"][1]["diagnosis"] == "too short to carry a name"
    assert nameless["data"]["results"]["items"][0]["diagnosis"] == "no recognised debug or log string form"
    assert nameless["warnings"] == ["none of the supplied strings carries a usable function name under the selected kinds"]


def test_classify_strings_rejects_garbage(ms_registry):
    result = ms_registry().dispatch(CLASSIFY, {"analysis": {"strings": [{"address": "0x1"}]}})
    assert result["error"]["code"] == "invalid_input" and "$.analysis.strings[0]" in result["error"]["message"]
    result = ms_registry().dispatch(CLASSIFY, {"analysis": {"strings": []}, "kinds": ["nope"]})
    assert result["error"]["code"] == "invalid_input" and "$.kinds[0]" in result["error"]["message"]


# ---------------------------------------------------------------------------
# magic-strings.decode_string
# ---------------------------------------------------------------------------

def decode(registry, path, file_offset, **arguments):
    return registry.dispatch(DECODE, dict(arguments, path=path, file_offset=file_offset))


def test_decode_string(ms_registry, tmp_path):
    path = write(tmp_path, "blob.bin", b"\x00" * 16 + b"parse_header: bad magic\x00tail")
    result = decode(ms_registry(), path, 16)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["text"] == "parse_header: bad magic" and data["encoding"] == "utf-8"
    assert data["terminated"] is True and data["complete"] is True and data["length"] == 23
    assert data["names"][0]["name"] == "parse_header" and data["names"][0]["kind"] == "log_prefix"
    assert data["diagnosis"].startswith("LOG_PREFIX: parse_header")
    assert result["meta"]["bytes_read"] == 16 + 24 + 4 and result["meta"]["inputs"][0]["format"] == "raw"


def test_decode_string_in_the_bundled_pe(ms_registry):
    result = decode(ms_registry(), TINY_PE, 0, encoding="ascii")
    assert result["ok"] is True and result["data"]["text"] == "MZ"
    assert result["data"]["names"] == [] and result["data"]["diagnosis"] == "too short to carry a name"
    assert result["meta"]["inputs"][0]["format"] == "pe"


@pytest.mark.parametrize(
    "content, encoding, expected_encoding",
    [
        ("connect_peer".encode("utf-16-le") + b"\x00\x00", "utf-16", "utf-16-le"),
        ("connect_peer".encode("utf-16-be") + b"\x00\x00", "utf-16", "utf-16-be"),
        ("connect_peer".encode("utf-32-le") + bytes(4), "utf-32", "utf-32-le"),
        ("connect_peer".encode("utf-32-be") + bytes(4), "utf-32-be", "utf-32-be"),
        (b"connect_peer\x00", "latin-1", "latin-1"),
    ],
)
def test_decode_string_encodings(ms_registry, tmp_path, content, encoding, expected_encoding):
    path = write(tmp_path, "wide.bin", content)
    result = decode(ms_registry(), path, 0, encoding=encoding)
    assert result["ok"] is True, result["error"]
    assert result["data"]["encoding"] == expected_encoding and result["data"]["text"] == "connect_peer"
    assert result["data"]["names"][0]["kind"] == "identifier"


def test_decode_string_guesses_utf16_from_the_string_only(ms_registry, tmp_path):
    """Bytes after the terminator do not sway the byte-order guess (the plugin guesses from the string's bytes)."""
    content = "connect_peer".encode("utf-16-le") + b"\x00\x00" + b"\x00A" * 100
    result = decode(ms_registry(), write(tmp_path, "le_then_noise.bin", content), 0, encoding="utf-16")
    assert result["data"]["encoding"] == "utf-16-le" and result["data"]["text"] == "connect_peer"
    assert ms._before_nul_unit(b"ab\x00\x00cd", 2) == b"ab" and ms._before_nul_unit(b"abc", 2) == b"abc"


def test_decode_string_without_terminator_and_with_a_limit(ms_registry, tmp_path):
    path = write(tmp_path, "tail.bin", b"xx/src/net/parser.c")
    result = decode(ms_registry(), path, 2)
    assert result["data"]["terminated"] is False and result["data"]["complete"] is True  # it ends with the file
    assert result["data"]["names"][0]["name"] == "parser"
    cut = decode(ms_registry(), path, 2, max_chars=4)
    assert cut["data"]["text"] == "/src" and cut["data"]["complete"] is False


def test_decode_string_empty_and_out_of_range(ms_registry, tmp_path):
    registry = ms_registry()
    empty = decode(registry, write(tmp_path, "empty.bin", b""), 0)
    assert empty["error"]["code"] == "invalid_input"
    assert empty["error"]["message"] == "file_offset 0 is past the end of empty.bin (0 bytes)"
    past = decode(registry, write(tmp_path, "four.bin", b"abcd"), 4)
    assert past["error"]["details"] == {"file_size": 4}
    nul = decode(registry, write(tmp_path, "leading_zero.bin", b"\x00abc"), 0)
    assert nul["ok"] is True and nul["data"]["text"] == ""
    assert any("is empty" in item for item in nul["warnings"])
    negative = registry.dispatch(DECODE, {"path": str(tmp_path / "four.bin"), "file_offset": -1})
    assert negative["error"]["code"] == "invalid_input"


def test_decode_string_garbage_and_truncation(ms_registry, tmp_path):
    registry = ms_registry()
    garbage = write(tmp_path, "garbage.bin", b"\xff\xfe\xfd\xc3(\x00")
    strict = decode(registry, garbage, 0)
    assert strict["ok"] is False and strict["error"]["code"] == "invalid_input"
    assert "not a valid utf-8 string" in strict["error"]["message"] and "strict=false" in strict["error"]["message"]
    assert strict["error"]["details"] == {"file_offset": 0, "encoding": "utf-8"}
    lenient = decode(registry, garbage, 0, strict=False)
    assert lenient["ok"] is True and "\ufffd" in lenient["data"]["text"]
    odd = write(tmp_path, "odd.bin", "abc".encode("utf-16-le") + b"d")  # ends inside a UTF-16 code unit
    truncated = decode(registry, odd, 0, encoding="utf-16-le")
    assert truncated["error"]["code"] == "invalid_input" and "code unit" in truncated["error"]["message"]
    missing = registry.dispatch(DECODE, {"path": str(tmp_path / "missing.bin"), "file_offset": 0})
    assert missing["error"]["code"] == "file_not_found"


def test_decode_string_any_format(ms_registry, tmp_path):
    elf = write(tmp_path, "x.elf", b"\x7fELF" + bytes(12) + b"Foo::Bar::run\x00")
    result = decode(ms_registry(), elf, 16, kinds=["qualified_name"])
    assert result["ok"] is True and result["meta"]["inputs"][0]["format"] == "elf"
    assert result["data"]["names"][0]["name"] == "Foo::Bar::run"
    assert result["data"]["options"]["kinds"] == ["qualified_name"]


# ---------------------------------------------------------------------------
# real binaries (opt-in: BN_ORCH_REAL_BINARIES=1; never on CI)
# ---------------------------------------------------------------------------

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="Windows system binaries")
@pytest.mark.parametrize("name", ["notepad.exe", "cmd.exe"])
def test_real_windows_binaries(ms_registry, name):
    path = os.path.join(SYSTEM32, name)
    if not os.path.isfile(path):
        pytest.skip(f"{path} not found")
    registry = ms_registry(allowed_roots=(SYSTEM32,))
    stub = decode(registry, path, 0x4E, encoding="ascii")
    assert stub["ok"] is True, stub["error"]
    assert stub["data"]["text"].startswith("This program cannot be run in DOS mode")
    assert stub["data"]["names"] == [] and stub["meta"]["inputs"][0]["format"] == "pe"  # a message, not a name
    with open(path, "rb") as handle:
        data = handle.read()
    pdb = data.find(b".pdb\x00")
    if pdb > 0:
        start = data.rfind(b"\x00", 0, pdb) + 1
        found = decode(registry, path, start)
        assert found["ok"] is True and found["data"]["text"].lower().endswith(".pdb")
        assert found["data"]["terminated"] is True
    # A __FILE__ path compiled into the binary (WIL / source paths such as ...\notepad.cpp) names its module.
    source = re.search(rb"[A-Za-z0-9_\\]+\\([A-Za-z0-9_]+)\.cpp\x00", data)
    if source:
        found = decode(registry, path, source.start())
        assert found["ok"] is True, found["error"]
        assert found["data"]["names"][0]["kind"] == "file_path"
        assert found["data"]["names"][0]["name"] == source.group(1).decode("ascii")
    wide = re.search(rb"(?:[A-Za-z]\x00){8,}\x00\x00", data)
    if wide:
        found = decode(registry, path, wide.start(), encoding="utf-16")
        assert found["data"]["encoding"] == "utf-16-le"
        assert found["data"]["text"] == wide.group()[:-2].decode("utf-16-le") and found["data"]["terminated"] is True
    end = decode(registry, path, len(data))
    assert end["error"]["code"] == "invalid_input"
