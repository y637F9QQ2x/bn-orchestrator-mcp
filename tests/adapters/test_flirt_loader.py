"""flirt-loader adapter tests (need a flirt-loader checkout: see the plugin_registry fixture).

Every input is synthetic and built here: ``.pat`` text written by hand (the functions are the hand-assembled
x86-32 functions of the plugin's own test suite), ``.sig`` files produced by the plugin's own writer, and
Binary Ninja-shaped ``analysis`` objects.  Tests that read real system binaries are gated behind
BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import os
import struct
import time

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import flirt_loader as adapter
from bn_orchestrator.adapters.base import ToolSpec
from bn_orchestrator.manifest import load_fragments

from realbin import requires_real_binaries, system_binaries

PARSE = "flirt-loader.parse_signatures"
IDENTIFY = "flirt-loader.identify_functions"

# push ebp; mov ebp,esp; mov ecx,[ebp+8]; mov eax,ecx; cmp byte [eax],0; je +3; inc eax; jmp -8; sub eax,ecx; ...
STRLEN = bytes.fromhex("558BEC8B4D088BC1803800740340EBF82BC15DC3")
# push ebp; mov ebp,esp; push [ebp+8]; call _helper; add esp,4; pop ebp; ret
WRAPPER = bytes.fromhex("558BECFF7508E8DEADBEEF83C4045DC3")
# a copy loop that adds to the global _total_copied (absolute address 0x44332211 at offsets 42..45)
COPY = bytes.fromhex(
    "558BEC83EC085356578B7D088B750C8B4D1085C9741E"
    "8A06880746474975F78B45088945FC8B4510010511223344"
    "8B45FC9090905F5E5B8BE55DC3"
)
KNOWN_PAT = (
    "558BEC8B4D088BC1803800740340EBF82BC15DC3........................ 00 0000 0014 :0000 _my_strlen\n"
    "558BECFF7508E8........83C4045DC3................................ 00 0000 0010 :0000 _wrapper ^0007 _helper\n"
    "558BEC83EC085356578B7D088B750C8B4D1085C9741E8A06880746474975F78B 0A D80E 003B :0000 _copy_bytes "
    "^002A _total_copied ........8B45FC9090905F5E5B8BE55DC3\n"
    "---\n"
)
# two modules with the same bytes (a collision), and one module defining two names 0x10 bytes apart
ONE = bytes.fromhex("B8010000005DC3")
PAIR = bytes.fromhex("31C0405DC3909090909090909090909033DB435DC390909090909090909090CC")
EXTRA_PAT = (
    "B8010000005DC3.................................................. 00 0000 0007 :0000 _one_a\n"
    "B8010000005DC3.................................................. 00 0000 0007 :0000 _one_b\n"
    + PAIR.hex().upper() + " 00 0000 0020 :0000 _first :0010@ _second\n"
)

STRLEN_AT, WRAPPER_AT, COPY_AT, ONE_AT, PAIR_AT = 0x401000, 0x401100, 0x401200, 0x401300, 0x401400


def write(tmp_path, name, content):
    path = tmp_path / name
    path.write_bytes(content.encode("latin-1") if isinstance(content, str) else content)
    return str(path)


def function(address, data=None, name=None, **extra):
    item = {"address": hex(address), "name": name or f"sub_{address:x}"}
    if data is not None:
        item["bytes_hex"] = data.hex()
    item.update(extra)
    return item


def known_functions():
    return [function(STRLEN_AT, STRLEN), function(WRAPPER_AT, WRAPPER), function(COPY_AT, COPY)]


def core(module):
    return plugins.import_core("flirt-loader", "flirt_loader", module)


def build_sig(text, **options):
    """A .sig file made by the plugin's own writer from .pat text."""
    entries = core("pat_parser").parse_pat(text)
    features = options.pop("features", 0)
    sig = core("sig_writer").sig_from_patterns(entries, **options)
    sig.header.features |= features
    return core("sig_writer").write_sig(sig)


@pytest.fixture
def flirt(plugin_registry):
    return plugin_registry("flirt-loader")


@pytest.fixture
def pat_file(tmp_path):
    return write(tmp_path, "known.pat", KNOWN_PAT + "")


def test_signature_files_beyond_the_document_limit_are_refused(plugin_registry, tmp_path, tiny_pe):
    registry = plugin_registry("flirt-loader", max_document_bytes=64 * 1024)
    lines = KNOWN_PAT.split("---")[0]
    big = write(tmp_path, "big.pat", lines * (70_000 // len(lines) + 1) + "---\n")
    result = registry.dispatch(PARSE, {"path": big})
    assert result["error"]["code"] == "limit_exceeded", result["error"]
    assert "BN_ORCH_MAX_DOCUMENT_BYTES" in result["error"]["message"]
    assert registry.dispatch(PARSE, {"path": tiny_pe})["error"]["code"] == "unsupported_binary"  # format first
    assert registry.dispatch(PARSE, {"path": write(tmp_path, "small.pat", KNOWN_PAT)})["ok"] is True


def identify(registry, signature_path, analysis, **arguments):
    arguments.update(analysis=analysis, signature_path=signature_path)
    return registry.dispatch(IDENTIFY, arguments)


# ---------------------------------------------------------------------------
# tool specifications and the manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    assert [spec.name for spec in adapter.TOOLS] == [PARSE, IDENTIFY]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec)
        assert spec.data_schema["type"] == "object"
        assert spec.input_schema["additionalProperties"] is False
        # rebuilding the spec runs every registration check again
        ToolSpec(name=spec.name, title=spec.title, description=spec.description, requirement=spec.requirement,
                 input_schema=spec.input_schema, handler=spec.handler, data_schema=spec.data_schema,
                 bn_sources=spec.bn_sources)
    parse, ident = adapter.TOOLS
    assert parse.requirement == "raw_bytes" and parse.bn_sources == ()
    assert ident.requirement == "bn_analysis" and "bn_functions" in ident.bn_sources
    assert ident.input_schema["required"] == ["analysis", "signature_path"]


def test_manifest_lists_exactly_the_tools():
    fragment = next(item for item in load_fragments() if item["plugin_id"] == "flirt-loader")
    assert fragment["package"] == adapter.PACKAGE
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}


def test_missing_plugin_still_lists_the_tools(registry, tmp_path, pat_file):
    assert registry.get(PARSE) is not None and registry.get(IDENTIFY) is not None
    assert registry.dispatch(PARSE, {"path": pat_file})["error"]["code"] == "plugin_unavailable"
    result = identify(registry, pat_file, {"functions": known_functions()})
    assert result["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# flirt-loader.parse_signatures
# ---------------------------------------------------------------------------

def test_parse_a_pat_file(flirt, pat_file):
    result = flirt.dispatch(PARSE, {"path": pat_file})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    signatures = data["signatures"]
    assert signatures["format"] == "pat" and signatures["modules"] == 3
    assert signatures["processor"] is None and signatures["version"] is None and signatures["compressed"] is None
    assert signatures["needed_length"] == 32 + 10 + 17  # pattern + CRC block + the 17-byte tail
    names = data["names"]
    assert [item["name"] for item in names["items"]] == ["_my_strlen", "_wrapper", "_copy_bytes"]
    assert names["items"][1] == {"name": "_wrapper", "offset": 0, "module_length": 16, "crc_length": 0,
                                 "local": False, "collision": False, "reference_count": 1}
    assert names["total"] == 3 and names["truncated"] is False and result["meta"]["truncated"] is False
    assert result["meta"]["inputs"][0]["format"] == "raw"


def test_parse_a_compressed_sig_file(flirt, tmp_path):
    data = build_sig(KNOWN_PAT + "", library_name="Test library", arch_id=0, file_types=0x800, os_types=0x2,
                     app_types=0x0101, compress=True)
    result = flirt.dispatch(PARSE, {"path": write(tmp_path, "test.sig", data)})
    assert result["ok"] is True, result["error"]
    signatures = result["data"]["signatures"]
    assert signatures == {
        "name": "test.sig", "format": "sig", "version": 10, "library": "Test library", "processor": "386",
        "processor_id": 0, "file_types": ["PE"], "os_types": ["Windows"], "app_types": ["console", "32-bit"],
        "features": ["compressed"], "startup": False, "compressed": True, "modules": 3, "modules_announced": 3,
        "needed_length": signatures["needed_length"], "trailing_bytes": 0,
    }
    assert {item["name"] for item in result["data"]["names"]["items"]} == {"_my_strlen", "_wrapper", "_copy_bytes"}
    assert result["warnings"] == []


def test_parse_pages_the_names(flirt, tmp_path):
    path = write(tmp_path, "extra.pat", EXTRA_PAT + KNOWN_PAT)
    result = flirt.dispatch(PARSE, {"path": path, "offset": 1, "limit": 2})
    names = result["data"]["names"]
    assert [item["name"] for item in names["items"]] == ["_one_b", "_first"]
    assert names["total"] == 7 and names["next_offset"] == 3 and names["truncated"] is True
    assert result["meta"]["truncated"] is True
    local = flirt.dispatch(PARSE, {"path": path, "offset": 3, "limit": 1})["data"]["names"]["items"][0]
    assert local["name"] == "_second" and local["offset"] == 0x10 and local["local"] is True


def test_parse_checks_for_cancellation_while_listing(flirt, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "_CHECK_EVERY", 1)
    result = flirt.dispatch(PARSE, {"path": write(tmp_path, "known.pat", KNOWN_PAT)})
    assert result["ok"] is True and result["data"]["names"]["total"] == 3


def test_parse_flags_a_startup_file(flirt, tmp_path):
    data = build_sig(KNOWN_PAT, features=0x01)
    result = flirt.dispatch(PARSE, {"path": write(tmp_path, "startup.sig", data)})
    assert result["data"]["signatures"]["startup"] is True
    assert any("startup signature file" in item for item in result["warnings"])


def test_parse_reports_skipped_pattern_lines(flirt, tmp_path):
    text = KNOWN_PAT.replace("---\n", "") + "ZZZZ 00 0000 0010 :0000 _bad\n---\n"
    result = flirt.dispatch(PARSE, {"path": write(tmp_path, "partly.pat", text)})
    assert result["ok"] is True and result["data"]["signatures"]["modules"] == 3
    assert "skipped 1 malformed pattern line(s)" in result["warnings"]


def test_parse_an_empty_pattern_file(flirt, tmp_path):
    result = flirt.dispatch(PARSE, {"path": write(tmp_path, "empty.pat", "---\n")})
    assert result["ok"] is True and result["data"]["signatures"]["modules"] == 0
    assert result["data"]["names"]["items"] == [] and "the pattern file contains no patterns" in result["warnings"]


def test_parse_a_truncated_sig_file(flirt, tmp_path):
    data = build_sig(KNOWN_PAT)
    result = flirt.dispatch(PARSE, {"path": write(tmp_path, "cut.sig", data[: len(data) - 12])})
    assert result["ok"] is False and result["error"]["code"] == "analysis_failed"
    assert "IDASGN magic" in result["error"]["message"]
    header_only = flirt.dispatch(PARSE, {"path": write(tmp_path, "header.sig", b"IDASGN\x0a\x00")})
    assert header_only["error"]["code"] == "analysis_failed"


@pytest.mark.parametrize(
    "name, content, fragment",
    [
        ("empty.sig", b"", "is empty"),
        ("garbage.bin", bytes(range(256)) * 4, "binary data without the IDASGN magic"),
        ("readme.txt", b"hello world\nthis is not a pattern file\n", "neither a FLIRT .sig file nor a .pat"),
        ("x.elf", b"\x7fELF\x02\x01\x01" + bytes(57), "is an executable (elf)"),
    ],
)
def test_parse_refuses_other_files(flirt, tmp_path, name, content, fragment):
    result = flirt.dispatch(PARSE, {"path": write(tmp_path, name, content)})
    assert result["ok"] is False and result["error"]["code"] == "unsupported_binary"
    assert fragment in result["error"]["message"]
    assert result["data"] is None


def test_parse_refuses_a_pe_file(flirt, tiny_pe):
    result = flirt.dispatch(PARSE, {"path": tiny_pe})
    assert result["error"]["code"] == "unsupported_binary" and "is an executable (pe)" in result["error"]["message"]


def test_parse_refuses_a_sig_file_above_the_core_limit(flirt, tmp_path, monkeypatch):
    class Limits:
        max_input = 16

    monkeypatch.setattr(core("sig_parser"), "SigLimits", Limits)
    result = flirt.dispatch(PARSE, {"path": write(tmp_path, "big.sig", build_sig(KNOWN_PAT))})
    assert result["error"]["code"] == "limit_exceeded"


def test_parse_refuses_a_pat_file_above_the_plugin_read_limit(flirt, tmp_path, monkeypatch):
    # runner.load_signature_file caps every signature file (not only .sig) with fileio.read_file_capped
    monkeypatch.setattr(core("fileio"), "MAX_SIGNATURE_FILE_BYTES", 16)
    result = flirt.dispatch(PARSE, {"path": write(tmp_path, "big.pat", KNOWN_PAT)})
    assert result["ok"] is False and result["error"]["code"] == "limit_exceeded"
    assert result["error"]["details"]["max_bytes"] == 16
    assert identify(flirt, write(tmp_path, "big2.pat", KNOWN_PAT),
                    {"functions": known_functions()})["error"]["code"] == "limit_exceeded"


@pytest.mark.parametrize("tool", [PARSE, IDENTIFY])
def test_offsets_beyond_the_safe_integer_range_are_invalid_input(flirt, pat_file, tool):
    arguments = {"path": pat_file} if tool == PARSE else {"signature_path": pat_file,
                                                          "analysis": {"functions": known_functions()}}
    result = flirt.dispatch(tool, dict(arguments, offset=10 ** 30))
    assert result["ok"] is False and result["error"]["code"] == "invalid_input"
    edge = flirt.dispatch(tool, dict(arguments, offset=adapter.MAX_OFFSET))
    assert edge["ok"] is True, edge["error"]
    page = edge["data"]["names" if tool == PARSE else "renames"]
    assert page["items"] == [] and page["offset"] == adapter.MAX_OFFSET and page["truncated"] is True


def test_parse_rejects_bad_arguments(flirt, pat_file):
    assert flirt.dispatch(PARSE, {"path": pat_file, "limit": 0})["error"]["code"] == "invalid_input"
    assert flirt.dispatch(PARSE, {})["error"]["code"] == "invalid_input"
    assert flirt.dispatch(PARSE, {"path": "/definitely/not/allowed.pat"})["ok"] is False


# ---------------------------------------------------------------------------
# flirt-loader.identify_functions
# ---------------------------------------------------------------------------

def test_identify_known_functions(flirt, pat_file):
    result = identify(flirt, pat_file, {"functions": known_functions()})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    renames = {item["address"]: item for item in data["renames"]["items"]}
    assert renames[hex(STRLEN_AT)] == {"address": hex(STRLEN_AT), "old_name": f"sub_{STRLEN_AT:x}",
                                       "new_name": "_my_strlen", "confidence": 0.625, "kind": "signature_match",
                                       "matched_at": hex(STRLEN_AT)}
    assert renames[hex(COPY_AT)]["new_name"] == "_copy_bytes" and renames[hex(COPY_AT)]["confidence"] == 1.0
    # _wrapper verified 12 bytes only (its call target is a wildcard): 0.375 is below the default 0.5
    assert [item["candidates"] for item in data["near_misses"]] == [["_wrapper"]]
    assert data["summary"]["functions"] == 3 and data["summary"]["scanned"] == 3
    assert data["summary"]["matched"] == 3 and data["summary"]["renames"] == 2
    assert data["summary"]["below_threshold"] == 1 and data["summary"]["reference_passes"] == 1
    assert data["compatibility"] == {"checked": False, "mismatches": [], "warnings": []}
    assert data["settings"] == {"min_confidence": 0.5, "rename_named": False, "apply_module_names": True,
                                "verify_references": True}
    assert result["meta"]["analysis_source"] == "caller_supplied"
    assert any("analysis.view was not supplied" in item for item in result["warnings"])


def test_identify_with_a_sig_file_and_view_facts(flirt, tmp_path):
    path = write(tmp_path, "lib.sig", build_sig(KNOWN_PAT, arch_id=0, app_types=0x0100, file_types=0x800,
                                                os_types=0x2, compress=True))
    view = {"arch": "x86", "address_size": 4, "view_type": "PE", "platform": "windows-x86"}
    result = identify(flirt, path, {"functions": known_functions(), "view": view})
    assert result["ok"] is True, result["error"]
    assert result["data"]["compatibility"] == {"checked": True, "mismatches": [], "warnings": []}
    assert {item["new_name"] for item in result["data"]["renames"]["items"]} == {"_my_strlen", "_copy_bytes"}
    wrong = {"arch": "x86_64", "address_size": 8, "view_type": "ELF", "platform": "linux-x86_64"}
    other = identify(flirt, path, {"functions": known_functions(), "view": wrong})
    compatibility = other["data"]["compatibility"]
    assert len(compatibility["mismatches"]) == 1 and "64-bit" in compatibility["mismatches"][0]
    assert len(compatibility["warnings"]) == 2
    assert any(item.startswith("the signatures may not fit this binary") for item in other["warnings"])


def test_identify_pages_the_renames(flirt, pat_file):
    result = identify(flirt, pat_file, {"functions": known_functions()}, limit=1, offset=1)
    page = result["data"]["renames"]
    assert page["total"] == 2 and page["returned"] == 1 and page["offset"] == 1 and page["next_offset"] is None
    assert result["meta"]["truncated"] is True


def test_identify_honours_the_settings(flirt, pat_file):
    functions = [function(STRLEN_AT, STRLEN, "my_own_strlen"), function(COPY_AT, COPY, "_copy_bytes"),
                 function(WRAPPER_AT, WRAPPER)]
    result = identify(flirt, pat_file, {"functions": functions}, min_confidence=0.3)
    data = result["data"]
    assert data["kept"] == [{"address": hex(STRLEN_AT), "current_name": "my_own_strlen",
                             "proposed_name": "_my_strlen", "confidence": 0.625}]
    assert data["summary"]["unchanged"] == 1 and data["summary"]["kept"] == 1
    assert [item["new_name"] for item in data["renames"]["items"]] == ["_wrapper"]
    renamed = identify(flirt, pat_file, {"functions": functions}, rename_named=True, min_confidence=0.9)
    assert [item["new_name"] for item in renamed["data"]["renames"]["items"]] == []
    assert renamed["data"]["summary"]["below_threshold"] == 2


def test_identify_reports_collisions_and_module_names(flirt, tmp_path):
    path = write(tmp_path, "extra.pat", EXTRA_PAT)
    analysis = {"functions": [function(ONE_AT, ONE), function(PAIR_AT, PAIR)]}
    result = identify(flirt, path, analysis, min_confidence=0.1)
    data = result["data"]
    assert data["collisions"] == [{"address": hex(ONE_AT), "current_name": f"sub_{ONE_AT:x}",
                                   "candidates": ["_one_a", "_one_b"], "candidate_count": 2,
                                   "confidence": 0.21875, "reason": "collision"}]
    assert [item["new_name"] for item in data["renames"]["items"]] == ["_first"]
    assert data["dropped"] == [{"address": hex(PAIR_AT + 0x10), "name": "_second", "matched_at": hex(PAIR_AT)}]
    assert any("module name(s) point at addresses" in item for item in result["warnings"])
    # a supplied function at the second name gets it as a module name
    analysis["functions"].append(function(PAIR_AT + 0x10))
    named = identify(flirt, path, analysis, min_confidence=0.1)["data"]
    module = next(item for item in named["renames"]["items"] if item["new_name"] == "_second")
    assert module["kind"] == "module_name" and module["matched_at"] == hex(PAIR_AT)
    assert named["dropped"] == []
    off = identify(flirt, path, analysis, min_confidence=0.1, apply_module_names=False)["data"]
    assert [item["new_name"] for item in off["renames"]["items"]] == ["_first"]


def test_module_names_beyond_the_address_space_are_ignored(flirt, tmp_path):
    top = (1 << 64) - 0x10  # _second would lie at 2**64
    path = write(tmp_path, "extra.pat", EXTRA_PAT)
    result = identify(flirt, path, {"functions": [function(top, PAIR)]}, min_confidence=0.1)
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert [item["new_name"] for item in data["renames"]["items"]] == ["_first"]
    assert data["dropped"] == [] and data["summary"]["dropped"] == 0
    assert "1 module name(s) would lie beyond the 64-bit address space and were ignored" in result["warnings"]


def test_identify_collision_below_the_threshold_is_a_near_miss(flirt, tmp_path):
    path = write(tmp_path, "extra.pat", EXTRA_PAT)
    result = identify(flirt, path, {"functions": [function(ONE_AT, ONE)]})
    assert result["data"]["near_misses"] == [{"address": hex(ONE_AT), "current_name": f"sub_{ONE_AT:x}",
                                              "candidates": ["_one_a", "_one_b"], "candidate_count": 2,
                                              "confidence": 0.21875}]


def test_identify_caps_secondary_lists(flirt, tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_LISTED", 1)
    path = write(tmp_path, "extra.pat", EXTRA_PAT)
    functions = [function(ONE_AT + 0x1000 * index, ONE) for index in range(3)]
    result = identify(flirt, path, {"functions": functions}, min_confidence=0.1)
    assert len(result["data"]["collisions"]) == 1 and result["data"]["summary"]["collisions"] == 3
    assert result["meta"]["truncated"] is True
    assert "only the first 1 of 3 collisions are listed" in result["warnings"]


def test_identify_asks_for_more_bytes(flirt, pat_file):
    functions = [function(COPY_AT, COPY[:40]), function(STRLEN_AT), function(STRLEN_AT + 0x40, STRLEN)]
    result = identify(flirt, pat_file, {"functions": functions})
    data = result["data"]
    assert data["needs_more_bytes"] == [{"address": hex(COPY_AT), "supplied": 40, "needed": 59}]
    assert data["summary"]["without_bytes"] == 1 and data["summary"]["scanned"] == 2
    assert any("fewer bytes than some module needs" in item for item in result["warnings"])
    assert any("without bytes_hex were not matched" in item for item in result["warnings"])


def test_identify_with_no_match_says_so(flirt, pat_file):
    result = identify(flirt, pat_file, {"functions": [function(0x1000, b"\x90" * 64)]})
    assert result["ok"] is True and result["data"]["summary"]["matched"] == 0
    assert result["data"]["renames"]["items"] == []
    assert any("no supplied function matched" in item for item in result["warnings"])


def wrapper_analysis(**extra):
    analysis = {"functions": [function(WRAPPER_AT, WRAPPER)]}
    analysis.update(extra)
    return analysis


HELPER_AT = 0x402000


def test_references_with_a_length_verify_a_name(flirt, pat_file):
    analysis = wrapper_analysis(references=[{"from": hex(WRAPPER_AT + 6), "to": hex(HELPER_AT), "length": 5}],
                                symbols=[{"address": hex(HELPER_AT), "name": "__imp__helper"}])
    result = identify(flirt, pat_file, analysis)
    assert [(item["new_name"], item["confidence"]) for item in result["data"]["renames"]["items"]] == [
        ("_wrapper", 0.625)]


def test_references_with_a_length_reject_a_contradicting_module(flirt, pat_file):
    analysis = wrapper_analysis(references=[{"from": hex(WRAPPER_AT + 6), "to": hex(HELPER_AT), "length": 5}],
                                symbols=[{"address": hex(HELPER_AT), "name": "_other"}])
    result = identify(flirt, pat_file, analysis, min_confidence=0.1)
    assert result["data"]["summary"]["matched"] == 0
    unverified = identify(flirt, pat_file, analysis, min_confidence=0.1, verify_references=False)
    assert [item["confidence"] for item in unverified["data"]["renames"]["items"]] == [0.375]


def test_references_without_a_length_only_confirm(flirt, pat_file):
    contradicting = wrapper_analysis(references=[{"from": hex(WRAPPER_AT + 6), "to": hex(HELPER_AT)},
                                                 {"from": hex(WRAPPER_AT + 3), "to": hex(HELPER_AT), "length": 3}],
                                     symbols=[{"address": hex(HELPER_AT), "name": "_other"}])
    result = identify(flirt, pat_file, contradicting, min_confidence=0.1)
    assert [item["confidence"] for item in result["data"]["renames"]["items"]] == [0.375]
    confirming = wrapper_analysis(references=[{"from": hex(WRAPPER_AT + 6), "to": hex(HELPER_AT),
                                               "function": hex(WRAPPER_AT)}],
                                  symbols=[{"address": hex(HELPER_AT), "name": "_helper"},
                                           {"address": hex(HELPER_AT), "name": "_helper"},
                                           {"address": hex(HELPER_AT), "name": "data_402000"}])
    result = identify(flirt, pat_file, confirming, min_confidence=0.1)
    assert [item["confidence"] for item in result["data"]["renames"]["items"]] == [0.625]


def test_reference_targets_are_capped_per_site(flirt, pat_file):
    # 16 unnamed targets (one listed twice) fill the plugin's per-instruction budget: the named 17th is not read
    targets = [HELPER_AT + 0x10 * index for index in range(16)]
    references = [{"from": hex(WRAPPER_AT + 6), "to": hex(target), "length": 5} for target in targets]
    references.insert(3, dict(references[0]))
    references.append({"from": hex(WRAPPER_AT + 6), "to": hex(HELPER_AT + 0x1000), "length": 5})
    references.append({"from": hex(WRAPPER_AT - 0x100), "to": hex(HELPER_AT + 0x1000), "length": 5})
    symbols = [{"address": hex(HELPER_AT + 0x1000), "name": "_helper"}]
    result = identify(flirt, pat_file, wrapper_analysis(references=references, symbols=symbols), min_confidence=0.1)
    assert [item["confidence"] for item in result["data"]["renames"]["items"]] == [0.375]
    references.insert(0, references.pop())  # within the budget the name verifies the reference
    references.insert(0, references.pop())
    result = identify(flirt, pat_file, wrapper_analysis(references=references, symbols=symbols), min_confidence=0.1)
    assert [item["confidence"] for item in result["data"]["renames"]["items"]] == [0.625]


def test_reading_many_targets_of_one_site_keeps_only_the_followed_ones():
    # the resolver never follows more than MAX_REFERENCE_TARGETS distinct targets per site, so the rest are not
    # kept (100,000 targets of one site once cost a quadratic duplicate check before any cancellation check)
    count = 4 * adapter.MAX_REFERENCE_TARGETS
    references = [{"from": "0x1000", "to": hex(0x100000 + index), "length": 5} for index in range(count)]
    references.insert(1, dict(references[0]))
    starts, sites = adapter._read_sites({"references": references})
    assert starts == [0x1000] and len(sites) == 1
    assert sites[0].targets == [0x100000 + index for index in range(adapter.MAX_REFERENCE_TARGETS)]


def test_reading_many_names_of_one_symbol_address_is_capped():
    capped = set()
    count = 4 * adapter.MAX_NAMES_PER_ADDRESS
    symbols = [{"address": "0x2000", "name": f"_n{index}"} for index in range(count)]
    symbols.insert(1, dict(symbols[0]))
    symbols.append({"address": "0x3000", "name": "_only"})
    table = adapter._read_symbols({"symbols": symbols}, [], lambda name: False, capped)
    assert table[0x2000] == ([f"_n{index}" for index in range(adapter.MAX_NAMES_PER_ADDRESS)], True)
    assert table[0x3000] == (["_only"], True)
    assert capped == {0x2000}
    assert adapter.MAX_NAMES_PER_ADDRESS >= 4  # the plugin's _names_at yields 3 names plus a planned one


def test_resolver_answers_each_address_once(monkeypatch):
    from types import SimpleNamespace

    site = adapter._Site(0x1006, 0x100B)
    site.targets = [0x2000]
    job = SimpleNamespace(symbols={0x2000: (["_helper"], True)}, site_starts=[0x1006], sites=[site],
                          consulted=set(), address_size=4, big_endian=False, rel32=False,
                          matcher_module=SimpleNamespace(RefTarget=lambda names, trusted: (names, trusted)))
    calls = []
    real_names_at = adapter._Resolver.names_at

    def names_at(self, address):
        calls.append(address)
        return real_names_at(self, address)

    monkeypatch.setattr(adapter._Resolver, "names_at", names_at)
    resolver = adapter._Resolver(job, adapter._Function(0x1000, "sub_1000", None, b"\x90" * 16), {})
    first = resolver(6)
    assert first == (("_helper",), True)
    assert resolver(6) is first and resolver(7) == first
    assert calls == [0x2000, 0x2000] and resolver.used and job.consulted == {0x2000}


def test_identify_warns_about_capped_symbol_names(flirt, pat_file):
    # the verifying name past the per-address cap is not used; within the cap it verifies the reference
    filler = [{"address": hex(HELPER_AT), "name": f"_filler{index}"} for index in range(adapter.MAX_NAMES_PER_ADDRESS)]
    references = [{"from": hex(WRAPPER_AT + 6), "to": hex(HELPER_AT), "length": 5}]
    late = filler + [{"address": hex(HELPER_AT), "name": "_helper"}]
    result = identify(flirt, pat_file, wrapper_analysis(references=references, symbols=late), min_confidence=0.1)
    assert result["data"]["summary"]["matched"] == 0
    assert any("more than" in item and "distinct names" in item for item in result["warnings"])
    early = [{"address": hex(HELPER_AT), "name": "_helper"}] + filler
    result = identify(flirt, pat_file, wrapper_analysis(references=references, symbols=early), min_confidence=0.1)
    assert [item["confidence"] for item in result["data"]["renames"]["items"]] == [0.625]
    assert any("distinct names" in item for item in result["warnings"])


def test_generated_symbol_names_cannot_reject(flirt, pat_file):
    analysis = wrapper_analysis(references=[{"from": hex(WRAPPER_AT + 6), "to": hex(HELPER_AT), "length": 5}],
                                symbols=[{"address": hex(HELPER_AT), "name": "_other", "authoritative": False}])
    result = identify(flirt, pat_file, analysis, min_confidence=0.1)
    assert [item["confidence"] for item in result["data"]["renames"]["items"]] == [0.375]


def test_decoded_rel32_and_pointer_targets_confirm_names(flirt, pat_file):
    # the call displacement (a wildcard in the pattern) points at HELPER_AT
    calling = WRAPPER[:7] + struct.pack("<i", HELPER_AT - (WRAPPER_AT + 11)) + WRAPPER[11:]
    analysis = {"functions": [function(WRAPPER_AT, calling), function(COPY_AT, COPY)],
                "symbols": [{"address": hex(HELPER_AT), "name": "_helper"},
                            {"address": "0x44332211", "name": "_total_copied"}],
                "view": {"arch": "x86", "address_size": 4, "endianness": "little"}}
    result = identify(flirt, pat_file, analysis)
    renames = {item["new_name"]: item["confidence"] for item in result["data"]["renames"]["items"]}
    assert renames == {"_wrapper": 0.625, "_copy_bytes": 1.0}
    big = dict(analysis, view={"arch": "ppc", "address_size": 4, "endianness": "big"})
    renames = {item["new_name"]: item["confidence"] for item in identify(flirt, pat_file, big)["data"]["renames"]["items"]}
    assert renames == {"_copy_bytes": 1.0}  # no rel32 decoding off x86; the big-endian pointer names nothing
    wild = dict(analysis, functions=[function(WRAPPER_AT, WRAPPER)])
    assert identify(flirt, pat_file, wild)["data"]["near_misses"][0]["candidates"] == ["_wrapper"]


def test_reference_passes_use_the_planned_names(flirt, tmp_path):
    text = KNOWN_PAT.replace("_my_strlen", "_helper")
    path = write(tmp_path, "helper.pat", text)
    analysis = {"functions": [function(HELPER_AT, STRLEN), function(WRAPPER_AT, WRAPPER)],
                "references": [{"from": hex(WRAPPER_AT + 6), "to": hex(HELPER_AT), "length": 5}]}
    result = identify(flirt, path, analysis)
    data = result["data"]
    assert data["summary"]["reference_passes"] == 2
    assert {item["new_name"]: item["confidence"] for item in data["renames"]["items"]} == {
        "_helper": 0.625, "_wrapper": 0.625}
    single = identify(flirt, path, analysis, verify_references=False)["data"]
    assert single["summary"]["reference_passes"] == 1 and len(single["near_misses"]) == 1


def test_reference_passes_drop_matches_that_planned_names_contradict(flirt, tmp_path):
    # pass 1: the call target is unnamed, so _wrapper matches; the plan names the target _my_strlen, which a
    # later pass offers as a confirming name only: it never contradicts, so the match survives every pass
    path = write(tmp_path, "known.pat", KNOWN_PAT)
    analysis = {"functions": [function(HELPER_AT, STRLEN), function(WRAPPER_AT, WRAPPER)],
                "references": [{"from": hex(WRAPPER_AT + 6), "to": hex(HELPER_AT), "length": 5}]}
    data = identify(flirt, path, analysis, min_confidence=0.3)["data"]
    assert data["summary"]["reference_passes"] == 2
    assert {item["new_name"] for item in data["renames"]["items"]} == {"_my_strlen", "_wrapper"}


def test_reference_rescan_can_remove_a_match(flirt, tmp_path, monkeypatch):
    calls = []
    real_match = adapter._Job.match

    def match(self, func, overlay):
        calls.append(dict(overlay))
        results, short, used = real_match(self, func, overlay)
        if overlay and func.address == WRAPPER_AT:
            return [], short, used
        return results, short, used

    monkeypatch.setattr(adapter._Job, "match", match)
    path = write(tmp_path, "h.pat", KNOWN_PAT.replace("_my_strlen", "_helper"))
    analysis = {"functions": [function(HELPER_AT, STRLEN), function(WRAPPER_AT, WRAPPER)],
                "references": [{"from": hex(WRAPPER_AT + 6), "to": hex(HELPER_AT), "length": 5}]}
    data = identify(flirt, path, analysis, min_confidence=0.3)["data"]
    assert any(calls) and [item["new_name"] for item in data["renames"]["items"]] == ["_helper"]


def test_startup_signatures_need_entry_points(flirt, tmp_path):
    path = write(tmp_path, "startup.sig", build_sig(KNOWN_PAT, features=0x01))
    missing = identify(flirt, path, {"functions": known_functions()})
    assert missing["error"]["code"] == "invalid_input" and "entry_points" in missing["error"]["message"]
    result = identify(flirt, path, {"functions": known_functions(), "entry_points": [hex(COPY_AT)]})
    assert result["ok"] is True and result["data"]["summary"]["scanned"] == 1
    assert [item["new_name"] for item in result["data"]["renames"]["items"]] == ["_copy_bytes"]
    assert any("startup signature file" in item for item in result["warnings"])


def test_identify_rejects_inconsistent_analysis(flirt, pat_file):
    duplicate = identify(flirt, pat_file, {"functions": [function(STRLEN_AT, STRLEN), function(STRLEN_AT, STRLEN)]})
    assert duplicate["error"]["code"] == "invalid_input"
    assert "analysis.functions[1] repeats the function at 0x401000" in duplicate["error"]["message"]
    no_bytes = identify(flirt, pat_file, {"functions": [function(STRLEN_AT)]})
    assert no_bytes["error"]["code"] == "invalid_input" and "bytes_hex" in no_bytes["error"]["message"]
    empty = identify(flirt, pat_file, {"functions": []})
    assert empty["error"]["code"] == "invalid_input"
    odd = identify(flirt, pat_file, {"functions": [{"address": "0x10", "name": "f", "bytes_hex": "abc"}]})
    assert odd["error"]["code"] == "invalid_input"
    extra = identify(flirt, pat_file, {"functions": known_functions(), "il": []})
    assert extra["error"]["code"] == "invalid_input"
    too_long = identify(flirt, pat_file, {"functions": [function(1, b"\x90" * (adapter.MAX_FUNCTION_READ + 1))]})
    assert too_long["error"]["code"] == "invalid_input"


def test_identify_refuses_a_signature_path_that_is_no_signature_file(flirt, tiny_pe, tmp_path):
    result = identify(flirt, tiny_pe, {"functions": known_functions()})
    assert result["error"]["code"] == "unsupported_binary"
    damaged = write(tmp_path, "cut.sig", build_sig(KNOWN_PAT)[:40])
    assert identify(flirt, damaged, {"functions": known_functions()})["error"]["code"] == "analysis_failed"


def test_identify_times_out_between_functions(flirt, pat_file, monkeypatch):
    real_match = adapter._Job.match

    def slow(self, func, overlay):
        time.sleep(0.3)
        return real_match(self, func, overlay)

    monkeypatch.setattr(adapter._Job, "match", slow)
    result = flirt.dispatch(IDENTIFY, {"analysis": {"functions": known_functions()}, "signature_path": pat_file},
                            deadline=time.monotonic() + 0.2)
    assert result["error"]["code"] == "timeout"


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

def pe_entry(data):
    """(image base, entry RVA, file offset of the entry) of a PE image, from its headers."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    sections = struct.unpack_from("<H", data, pe + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    entry = struct.unpack_from("<I", data, optional + 16)[0]
    base = struct.unpack_from("<Q", data, optional + 24)[0] if magic == 0x20B else struct.unpack_from("<I", data,
                                                                                                    optional + 28)[0]
    table = optional + optional_size
    for index in range(sections):
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", data, table + 40 * index + 8)
        if virtual_address <= entry < virtual_address + max(virtual_size, raw_size):
            return base, entry, raw_pointer + entry - virtual_address
    raise AssertionError("the entry point lies in no section")


@requires_real_binaries
def test_real_system_binaries_are_not_signature_files(plugin_registry):
    binaries = system_binaries()
    if not binaries:
        pytest.skip("no system binaries on this platform")
    registry = plugin_registry("flirt-loader", allowed_roots=tuple({os.path.dirname(path) for path in binaries}))
    for path in binaries:
        result = registry.dispatch(PARSE, {"path": path})
        assert result["ok"] is False and result["error"]["code"] == "unsupported_binary", path
        assert "is an executable" in result["error"]["message"]


@requires_real_binaries
def test_real_entry_function_is_identified_by_its_own_pattern(plugin_registry, tmp_path):
    notepad = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")
    if not os.path.isfile(notepad):
        pytest.skip("notepad.exe not found")
    with open(notepad, "rb") as handle:
        image = handle.read()
    base, entry, offset = pe_entry(image)
    code = image[offset:offset + 64]
    path = write(tmp_path, "entry.pat", f"{code[:32].hex().upper()} 00 0000 0040 :0000 _entry_stub\n---\n")
    registry = plugin_registry("flirt-loader", allowed_roots=(str(tmp_path), os.path.dirname(notepad)))
    analysis = {"functions": [function(base + entry, code), function(base + entry + 0x1000, image[0x400:0x440])],
                "entry_points": [hex(base + entry)],
                "view": {"arch": "x86_64", "address_size": 8, "view_type": "PE", "platform": "windows-x86_64"}}
    result = identify(registry, path, analysis)
    assert result["ok"] is True, result["error"]
    assert [item["new_name"] for item in result["data"]["renames"]["items"]][:1] == ["_entry_stub"]
    assert result["data"]["renames"]["items"][0]["confidence"] == 1.0
    assert registry.dispatch(PARSE, {"path": notepad})["error"]["code"] == "unsupported_binary"


def real_windows_binary(name):
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", name)
    if not os.path.isfile(path):
        pytest.skip(f"{name} not found")
    return path


@requires_real_binaries
@pytest.mark.parametrize("name", ["notepad.exe", "cmd.exe"])
def test_real_binaries_match_what_the_plugin_core_computes(plugin_registry, tmp_path, name):
    """Patterns cut from a real binary's entry code: the adapter agrees with the plugin's own core path.

    parse_signatures is cross-checked against runner.load_signature_file + report._name_rows (the plugin's info
    command); identify_functions against Matcher.match_detailed + planner.plan_renames as bn_adapter.scan_functions
    and runner.run call them.
    """
    binary = real_windows_binary(name)
    with open(binary, "rb") as handle:
        image = handle.read()
    base, entry, offset = pe_entry(image)
    code = image[offset:offset + 96]
    other = image[offset + 0x200:offset + 0x260]
    text = (f"{code[:32].hex().upper()} 00 0000 0060 :0000 _real_entry :0040@ _real_inner\n"
            f"{other[:32].hex().upper()} 00 0000 0060 :0000 _real_other\n---\n")
    registry = plugin_registry("flirt-loader", allowed_roots=(str(tmp_path), os.path.dirname(binary)))
    # the binary itself is never a signature file
    refused = registry.dispatch(PARSE, {"path": binary})
    assert refused["error"]["code"] == "unsupported_binary" and "is an executable (pe)" in refused["error"]["message"]

    pat_path = write(tmp_path, "real.pat", text)
    parsed = registry.dispatch(PARSE, {"path": pat_path})
    assert parsed["ok"] is True, parsed["error"]
    runner_signatures = core("loader").load_signatures(core("fileio").read_file_capped(pat_path), source="real.pat")
    rows, total = core("report")._name_rows(runner_signatures)
    names = parsed["data"]["names"]
    assert names["total"] == total == 3
    assert [(item["name"], f"0x{item['offset']:x}", f"0x{item['module_length']:x}", str(item["crc_length"]))
            for item in names["items"]] == [row[:4] for row in rows]
    assert parsed["data"]["signatures"]["modules"] == runner_signatures.module_count == 2
    assert parsed["data"]["signatures"]["needed_length"] == runner_signatures.needed_length

    entry_at = base + entry
    analysis = {"functions": [function(entry_at, code), function(entry_at + 0x40),
                              function(entry_at + 0x200, other), function(entry_at + 0x1000, b"\xcc" * 96)],
                "view": {"arch": "x86_64", "address_size": 8, "view_type": "PE", "platform": "windows-x86_64"}}
    result = identify(registry, pat_path, analysis)
    assert result["ok"] is True, result["error"]
    planner = core("planner")
    states = {}
    matches = {}
    for item in analysis["functions"]:
        address = int(item["address"], 16)
        states[address] = planner.FunctionState(address, item["name"], True)
    starts = sorted(states)
    for item in analysis["functions"]:
        if "bytes_hex" not in item:
            continue
        address = int(item["address"], 16)
        others = tuple(start - address for start in starts if start > address)
        found, _truncated = runner_signatures.matcher.match_detailed(
            bytes.fromhex(item["bytes_hex"]), extent=core("matcher").FunctionExtent(None, others))
        if found:
            matches[address] = found
    plan = planner.plan_renames(states, matches, min_confidence=0.5, apply_module_names=True)
    expected = [(hex(item.address), item.new_name, item.confidence, item.via_module) for item in plan.renames]
    got = [(item["address"], item["new_name"], item["confidence"], item["kind"] == "module_name")
           for item in result["data"]["renames"]["items"]]
    assert got == expected
    assert {name for _, name, _, _ in got} == {"_real_entry", "_real_inner", "_real_other"}
    assert result["data"]["compatibility"]["checked"] is True and result["data"]["compatibility"]["mismatches"] == []
