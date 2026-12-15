"""anti-analysis-seeker adapter tests (need an anti-analysis-seeker checkout: see the ``seeker`` fixture).

The registry used here holds the built-in tools and this adapter's tools only, so these tests do not
depend on which other adapters exist.  Every input is synthetic and built in the test; the tests that
read real system binaries are gated behind BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import json
import os
import sys
import time

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import anti_analysis_seeker as adapter
from bn_orchestrator.adapters.base import StrictValidator, ToolSpec
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import load_fragments
from bn_orchestrator.registry import Registry

from fixtures.builders import build_elf_header, build_tiny_pe
from realbin import NATIVE_FORMATS, requires_real_binaries, system_binaries

TESTS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES_DIR = os.path.join(TESTS_DIR, "fixtures")
PLUGIN_ROOTS = plugins.search_paths_from_env(dict(os.environ))
REQUIRE_PLUGINS = bool(os.environ.get("BN_ORCH_REQUIRE_PLUGINS"))

SCAN = "anti-analysis-seeker.scan"
SCAN_BN = "anti-analysis-seeker.scan_bn_analysis"
LIST = "anti-analysis-seeker.list_rules"

# Code placed in the .text section of the synthetic PE (file offset 0x200), with the expected matches.
CODE = (
    b"\x0f\x31"  # 0x200 rdtsc                      -> ins_rdtsc
    b"\x90\x90"
    b"\xcd\x2d"  # 0x204 int 0x2d                   -> ins_int2d
    b"\xb8\x68\x58\x4d\x56"  # 0x206 mov eax, 'VMXh'   -> ins_vmware_magic
    b"\x66\xba\x58\x56\xed"  # 0x20b in eax, dx (0x5658) -> ins_vmware_backdoor
    b"\x0f\x31"  # 0x210 rdtsc                      -> ins_rdtsc
    b"\xc3"
)
STRINGS_AT = 0x300
STRINGS = b"IsDebuggerPresent\x00\x00\x00SYSTEM\\CurrentControlSet\\Services\\VBoxGuest\x00"


def build_seeker_pe() -> bytes:
    """The bundled tiny PE with anti-analysis code and strings in its .text section."""
    image = bytearray(build_tiny_pe())
    image[0x200 : 0x200 + len(CODE)] = CODE
    image[STRINGS_AT : STRINGS_AT + len(STRINGS)] = STRINGS
    return bytes(image)


def write(tmp_path, name: str, content: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


@pytest.fixture
def seeker(tmp_path):
    """Factory: a registry with this adapter whose plugin roots hold anti-analysis-seeker.

    A missing checkout skips the test -- or fails it when BN_ORCH_REQUIRE_PLUGINS is set (CI).
    """

    def build(**overrides) -> Registry:
        if plugins.PluginManager(PLUGIN_ROOTS).package_dir(adapter.PLUGIN_ID) is None:
            message = "plugin checkout not found: anti-analysis-seeker (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry(builtin_tools() + list(adapter.TOOLS), config)

    return build


@pytest.fixture
def no_plugin(tmp_path) -> Registry:
    """A registry with this adapter but no plugin roots (the autouse fixture configures none)."""
    return Registry(builtin_tools() + list(adapter.TOOLS), Config(allowed_roots=(FIXTURES_DIR, str(tmp_path)),
                                                                 include_timing=False))


def rule_offsets(result, key="file_offset"):
    return sorted((item[key], item["rule_id"]) for item in result["data"]["detections"]["items"])


# ---------------------------------------------------------------------------
# the tool specifications and the manifest fragment
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid_and_match_the_manifest():
    assert [spec.name for spec in adapter.TOOLS] == [SCAN, SCAN_BN, LIST]
    assert [spec.requirement for spec in adapter.TOOLS] == ["raw_bytes", "bn_analysis", "none"]
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        for name, schema in spec.input_schema["properties"].items():
            assert schema["description"].strip(), name
    assert adapter.TOOLS[1].bn_sources and not adapter.TOOLS[0].bn_sources and not adapter.TOOLS[2].bn_sources
    fragment = {item["plugin_id"]: item for item in load_fragments()}[adapter.PLUGIN_ID]
    assert fragment["package"] == adapter.PACKAGE == plugins.KNOWN_PLUGINS[adapter.PLUGIN_ID]
    listed = [(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]]
    assert listed == [(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS]
    manifest = os.path.join(os.path.dirname(TESTS_DIR), "bn_orchestrator", "manifest", "anti-analysis-seeker.json")
    with open(manifest, "rb") as handle:
        assert b"\r" not in handle.read()


def test_missing_plugin_still_lists_the_tools(no_plugin, tiny_pe):
    for name, arguments in ((SCAN, {"path": tiny_pe}), (SCAN_BN, {"analysis": {"strings": [{"address": 1, "value": "x"}]}}),
                            (LIST, {})):
        assert no_plugin.get(name) is not None
        assert no_plugin.dispatch(name, arguments)["error"]["code"] == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# anti-analysis-seeker.scan (raw_bytes)
# ---------------------------------------------------------------------------

def test_scan_finds_the_synthetic_checks(seeker, tmp_path):
    path = write(tmp_path, "seeker.exe", build_seeker_pe())
    result = seeker().dispatch(SCAN, {"path": path})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert rule_offsets(result) == [
        (0x200, "ins_rdtsc"),
        (0x204, "ins_int2d"),
        (0x206, "ins_vmware_magic"),
        (0x20B, "ins_vmware_backdoor"),
        (0x210, "ins_rdtsc"),
        (STRINGS_AT, "api_is_debugger_present"),
        (STRINGS_AT + 20, "str_virtualbox"),
    ]
    first = data["detections"]["items"][0]
    assert first == {
        "file_offset": 0x200, "rule_id": "ins_rdtsc", "rule_name": "RDTSC/RDTSCP timing", "category": "anti_debug",
        "detection_type": "instruction", "severity": 2, "severity_label": "low", "confidence": 0.4,
        "evidence": "bytes", "detail": "bytes 0F 31 match 0F 31",
    }
    api = [item for item in data["detections"]["items"] if item["rule_id"] == "api_is_debugger_present"][0]
    assert api["evidence"] == "string" and api["confidence"] == pytest.approx(0.63)
    assert data["file"]["name"] == "seeker.exe" and data["file"]["size"] == 1024 and data["file"]["format"] == "pe"
    assert data["summary"] == {
        "total": 7,
        "by_category": {"anti_debug": 4, "anti_vm": 3, "anti_sandbox": 0},
        "by_severity": {"info": 0, "low": 2, "medium": 1, "high": 3, "critical": 1},
        "max_severity": 5,
        "dropped": 0,
    }
    assert data["by_rule"][0]["rule_id"] == "ins_vmware_backdoor"
    assert {row["rule_id"]: row["count"] for row in data["by_rule"]}["ins_rdtsc"] == 2
    assert data["rule_set"] == {"builtin": True, "custom_rules": 0, "rules": 33, "active_rules": 33}
    assert data["stats"]["regions"] == 1 and data["stats"]["bytes"] == 1024 and data["stats"]["immediates"] == 0
    assert any("CONSTANT rules" in text for text in data["limitations"])
    assert result["warnings"] == [] and result["meta"]["truncated"] is False and result["meta"]["bytes_read"] == 1024


def test_scan_equals_the_cores_scan_buffer(seeker, tmp_path):
    registry = seeker()
    content = build_seeker_pe()
    scanner = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "scanner")
    expected = [(d.offset, d.rule.id, d.confidence, d.detail) for d in scanner.scan_buffer(content).detections]
    result = registry.dispatch(SCAN, {"path": write(tmp_path, "a.exe", content), "limit": 1000})
    got = [(i["file_offset"], i["rule_id"], i["confidence"], i["detail"]) for i in result["data"]["detections"]["items"]]
    assert got == expected


def test_scan_of_the_bundled_tiny_pe_is_clean(seeker, tiny_pe):
    result = seeker().dispatch(SCAN, {"path": tiny_pe})
    assert result["ok"] is True and result["data"]["summary"]["total"] == 0
    assert result["data"]["detections"]["items"] == [] and result["data"]["by_rule"] == []
    assert result["data"]["summary"]["max_severity"] is None


def test_scan_pages_the_detections(seeker, tmp_path):
    path = write(tmp_path, "seeker.exe", build_seeker_pe())
    result = seeker().dispatch(SCAN, {"path": path, "limit": 2, "offset": 1})
    page = result["data"]["detections"]
    assert [item["file_offset"] for item in page["items"]] == [0x204, 0x206]
    assert page["total"] == 7 and page["next_offset"] == 3 and result["meta"]["truncated"] is True


def test_scan_filters(seeker, tmp_path):
    registry = seeker()
    path = write(tmp_path, "seeker.exe", build_seeker_pe())
    vm = registry.dispatch(SCAN, {"path": path, "categories": ["anti_vm"]})
    assert {item["category"] for item in vm["data"]["detections"]["items"]} == {"anti_vm"}
    assert vm["data"]["rule_set"]["active_rules"] == 12
    severe = registry.dispatch(SCAN, {"path": path, "min_severity": 4})
    assert rule_offsets(severe) == [(0x204, "ins_int2d"), (0x206, "ins_vmware_magic"), (0x20B, "ins_vmware_backdoor"),
                                    (STRINGS_AT, "api_is_debugger_present")]
    confident = registry.dispatch(SCAN, {"path": path, "min_confidence": 0.8})
    assert all(item["confidence"] >= 0.8 for item in confident["data"]["detections"]["items"])
    assert confident["data"]["summary"]["total"] == 3


def test_scan_reports_the_core_limits(seeker, tmp_path):
    path = write(tmp_path, "seeker.exe", build_seeker_pe())
    result = seeker().dispatch(SCAN, {"path": path, "max_per_rule": 1})
    assert result["ok"] is True and result["meta"]["truncated"] is True
    assert result["data"]["summary"]["dropped"] == 1
    assert {row["rule_id"]: row["dropped"] for row in result["data"]["by_rule"]}["ins_rdtsc"] == 1
    assert any("dropped by the scan limits" in text for text in result["warnings"])
    capped = seeker().dispatch(SCAN, {"path": path, "max_detections": 2})
    assert capped["data"]["summary"]["total"] == 2 and capped["data"]["summary"]["dropped"] == 5
    assert {item["severity"] for item in capped["data"]["detections"]["items"]} == {5, 4}


def test_scan_of_a_truncated_file(seeker, tmp_path):
    registry = seeker()
    cut = build_seeker_pe()[: 0x200 + 7]  # headers, rdtsc, nops, int 2d and the first byte of the mov
    result = registry.dispatch(SCAN, {"path": write(tmp_path, "cut.exe", cut)})
    assert result["ok"] is True, result["error"]
    assert rule_offsets(result) == [(0x200, "ins_rdtsc"), (0x204, "ins_int2d")]
    tiny = registry.dispatch(SCAN, {"path": write(tmp_path, "one.bin", b"\x0f")})
    assert tiny["ok"] is True and tiny["data"]["summary"]["total"] == 0


def test_scan_of_an_empty_file_is_refused(seeker, tmp_path):
    result = seeker().dispatch(SCAN, {"path": write(tmp_path, "empty.bin", b"")})
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == "unsupported_binary" and "empty" in result["error"]["message"]


def test_scan_of_garbage_and_other_formats(seeker, tmp_path):
    registry = seeker()
    garbage = bytes((index * 37 + 11) & 0xFF for index in range(4096))
    result = registry.dispatch(SCAN, {"path": write(tmp_path, "noise.bin", garbage)})
    assert result["ok"] is True and result["data"]["file"]["format"] == "raw"
    assert any("not a recognised executable format" in text for text in result["warnings"])
    shellcode = b"\x90" * 8 + b"\x64\xa1\x30\x00\x00\x00" + b"\xc3"
    sc = registry.dispatch(SCAN, {"path": write(tmp_path, "sc.bin", shellcode)})
    assert rule_offsets(sc) == [(8, "ins_peb_access")]
    elf = registry.dispatch(SCAN, {"path": write(tmp_path, "x.elf", build_elf_header() + b"VMware Tools\x00")})
    assert elf["ok"] is True and elf["warnings"] == [] and elf["data"]["file"]["format"] == "elf"
    assert [item["rule_id"] for item in elf["data"]["detections"]["items"]] == ["str_vmware"]


def test_scan_input_errors(seeker, tmp_path):
    registry = seeker()
    missing = registry.dispatch(SCAN, {"path": str(tmp_path / "missing.exe")})
    assert missing["error"]["code"] == "file_not_found"
    for bad in ({"path": str(tmp_path / "x"), "limit": 0}, {"path": str(tmp_path / "x"), "categories": ["anti_cat"]},
                {"path": str(tmp_path / "x"), "min_confidence": 2}, {"path": str(tmp_path / "x"), "unknown": 1}, {}):
        assert registry.dispatch(SCAN, bad)["error"]["code"] == "invalid_input", bad


CUSTOM_RULES = {
    "version": 1,
    "rules": [
        {"id": "custom_marker", "name": "Custom marker", "category": "anti-sandbox", "description": "A test marker.",
         "detection_type": "INSTRUCTION", "patterns": ["90 90 CD 2D"], "severity": 5, "confidence": 0.95},
        {"id": "ins_rdtsc", "name": "RDTSC (stricter)", "category": "ANTI_DEBUG", "description": "Replaced.",
         "detection_type": "INSTRUCTION", "patterns": ["0F 31 C3"], "severity": 3},
    ],
}


def test_scan_with_custom_rules(seeker, tmp_path):
    registry = seeker()
    path = write(tmp_path, "seeker.exe", build_seeker_pe())
    merged = registry.dispatch(SCAN, {"path": path, "rules_json": json.dumps(CUSTOM_RULES)})
    assert merged["ok"] is True, merged["error"]
    assert merged["data"]["rule_set"] == {"builtin": True, "custom_rules": 2, "rules": 34, "active_rules": 34}
    found = rule_offsets(merged)
    assert (0x202, "custom_marker") in found and (0x210, "ins_rdtsc") in found and (0x200, "ins_rdtsc") not in found
    only = registry.dispatch(SCAN, {"path": path, "rules_json": json.dumps(CUSTOM_RULES), "builtin_rules": False})
    assert rule_offsets(only) == [(0x202, "custom_marker"), (0x210, "ins_rdtsc")]
    assert only["data"]["by_rule"][0]["category"] == "anti_sandbox"


@pytest.mark.parametrize(
    "arguments, message",
    [
        ({"rules_json": "{not json"}, "rules_json is not a valid rules document: invalid JSON"),
        ({"rules_json": '{"version": 2, "rules": []}'}, "unsupported rules format version"),
        ({"rules_json": '[{"id": "x"}]'}, "rules_json is not a valid rules document"),
        ({"rules_json": "[]", "builtin_rules": False}, "the rule set is empty"),
        ({"builtin_rules": False}, "no rules_json was given"),
    ],
)
def test_bad_rules_are_input_errors(seeker, tmp_path, arguments, message):
    registry = seeker()
    path = write(tmp_path, "seeker.exe", build_seeker_pe())
    for name, base in ((SCAN, {"path": path}), (LIST, {})):
        result = registry.dispatch(name, dict(base, **arguments))
        assert result["error"]["code"] == "invalid_input", name
        assert message in result["error"]["message"], result["error"]["message"]


# ---------------------------------------------------------------------------
# anti-analysis-seeker.scan_bn_analysis (bn_analysis)
# ---------------------------------------------------------------------------

BN_ANALYSIS = {
    "code": [{"start": "0x140001000", "data_hex": "65488b042560000000" "0fb64002" "84c0" "0f31" "cd2d" "c3"}],
    "strings": [
        {"address": "0x140005000", "value": "SYSTEM\\ControlSet001\\Services\\VBoxService", "encoding": "AsciiString"},
        {"address": "0x140005100", "value": "SbieDll.dll", "encoding": "Utf16String"},
        {"address": "0x140005200", "value": "Hello, world"},
        {"address": "0x140005300", "value": "Microsoft Hv", "encoding": "EBCDIC"},
    ],
    "imports": [
        {"address": "0x140003000", "name": "NtQueryInformationProcess"},
        {"address": "0x140003008", "name": "__imp_IsDebuggerPresent"},
        {"address": "0x140003010", "name": "CreateFileW"},
        {"address": "0x140003018", "name": "GetTickCount"},
    ],
    "functions": [{"address": "0x140001000", "name": "check_debugger"}, {"address": 5368717312, "name": "sub_140002000"}],
    "xrefs": [
        {"from": "0x140001040", "to": "0x140003000", "function": "0x140001000"},
        {"from": "0x140001050", "to": "0x140003008"},
        {"from": "0x140001070", "to": "0x140003010"},
        {"from": "0x140001080", "to": "0x140002000"},
    ],
    "instructions": [
        {"address": "0x140001000", "text": "mov     rax, qword [gs:0x60]"},
        {"address": "0x140001009", "text": "movzx   eax, byte [rax+0x2]"},
        {"address": "0x14000100d", "text": "test    al, al"},
        {"address": "0x14000100f", "text": "rdtsc"},
        {"address": "0x140001011", "text": "int     0x2d"},
        {"address": "0x140001013", "text": "retn"},
        {"address": "0x140001030", "text": "mov     edx, 0x7", "function": "0x140001000"},
        {"address": "0x140001035", "text": "mov     rcx, -0x1"},
        {"address": "0x140001040", "text": "call    qword [rel NtQueryInformationProcess]"},
        {"address": "0x140001060", "text": "mov     rax, qword [gs:0x60]"},
        {"address": "0x140001069", "text": "mov     eax, dword [rax+0xbc]"},
        {"address": "0x14000106f", "text": "and     eax, 0x70"},
    ],
}


def test_scan_bn_analysis_finds_the_checks(seeker):
    result = seeker().dispatch(SCAN_BN, {"analysis": BN_ANALYSIS, "align_to_instructions": True})
    assert result["ok"] is True, result["error"]
    assert rule_offsets(result, "address") == [
        ("0x140001000", "ins_peb_access"),
        ("0x140001009", "const_peb_being_debugged"),
        ("0x14000100f", "ins_rdtsc"),
        ("0x140001011", "ins_int2d"),
        ("0x140001030", "const_process_debug_port"),
        ("0x140001040", "api_nt_query_information_process"),
        ("0x140001050", "api_is_debugger_present"),
        ("0x14000106f", "const_nt_global_flag"),
        ("0x140003018", "api_get_tick_count"),
        ("0x140005000", "str_virtualbox"),
        ("0x140005100", "str_sandboxie"),
        ("0x140005300", "str_hyperv"),
    ]
    items = {item["rule_id"]: item for item in result["data"]["detections"]["items"]}
    assert items["const_process_debug_port"]["detail"] == "0x7 (mov) 16 bytes before call to NtQueryInformationProcess at 0x140001040"
    assert items["const_peb_being_debugged"]["evidence"] == "immediate"
    assert items["api_is_debugger_present"]["evidence"] == "call"
    assert items["api_get_tick_count"]["evidence"] == "import"
    assert result["data"]["inputs"] == {"code_regions": 1, "code_bytes": 20, "strings": 4, "imports": 4, "functions": 2,
                                        "xrefs": 4, "instructions": 12, "aligned_to_instructions": True}
    assert result["data"]["stats"]["immediates"] == 8 and result["data"]["summary"]["total"] == 12
    assert result["warnings"] == []
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["bytes_read"] == 0


def test_scan_bn_analysis_alignment(seeker):
    registry = seeker()
    # mov eax, 0x0000310f hides "0F 31" (rdtsc) inside an immediate operand.
    analysis = {"code": [{"start": 0x1000, "data_hex": "b80f310000c3"}],
                "instructions": [{"address": 0x1000, "text": "mov eax, 0x310f"}, {"address": 0x1005, "text": "retn"}]}
    loose = registry.dispatch(SCAN_BN, {"analysis": analysis})
    assert rule_offsets(loose, "address") == [("0x1001", "ins_rdtsc")]
    assert any("not checked against instruction boundaries" in text for text in loose["warnings"])
    strict = registry.dispatch(SCAN_BN, {"analysis": analysis, "align_to_instructions": True})
    assert strict["ok"] is True and strict["data"]["detections"]["items"] == []
    assert any("no anti-analysis indicator was found in the supplied data" in text for text in strict["warnings"])


def test_scan_bn_analysis_warns_about_missing_data(seeker):
    registry = seeker()
    strings_only = registry.dispatch(SCAN_BN, {"analysis": {"strings": [{"address": 16, "value": "VMware SVGA"}]}})
    assert rule_offsets(strings_only, "address") == [("0x10", "str_vmware")]
    warnings = " ".join(strings_only["warnings"])
    assert "INSTRUCTION rules" in warnings and "CONSTANT rules" in warnings
    no_calls = registry.dispatch(SCAN_BN, {"analysis": {"instructions": [{"address": 1, "text": "push 0x7"}]}})
    assert any("nearby API call" in text for text in no_calls["warnings"])
    debug_only = registry.dispatch(SCAN_BN, {"analysis": {"instructions": [{"address": 1, "text": "push 0x7"}]},
                                             "categories": ["anti_vm"]})
    assert not any("nearby API call" in text for text in debug_only["warnings"])
    duplicate = {"address": 8, "name": "IsDebuggerPresent"}  # listed twice: one piece of evidence
    empty_region = registry.dispatch(SCAN_BN, {"analysis": {"code": [{"start": 0, "data_hex": ""}],
                                                            "imports": [duplicate, dict(duplicate)]}})
    assert empty_region["data"]["inputs"]["code_regions"] == 0 and empty_region["data"]["stats"]["api_refs"] == 1
    assert rule_offsets(empty_region, "address") == [("0x8", "api_is_debugger_present")]


def test_scan_bn_analysis_pages_and_limits(seeker):
    registry = seeker()
    result = registry.dispatch(SCAN_BN, {"analysis": BN_ANALYSIS, "limit": 5, "offset": 10})
    page = result["data"]["detections"]
    assert page["returned"] == 2 and page["total"] == 12 and page["next_offset"] is None
    assert result["meta"]["truncated"] is True  # offset 10 skips the first ten
    capped = registry.dispatch(SCAN_BN, {"analysis": BN_ANALYSIS, "max_detections": 3})
    assert capped["data"]["summary"]["total"] == 3 and capped["data"]["summary"]["dropped"] == 9
    assert capped["meta"]["truncated"] is True


@pytest.mark.parametrize(
    "analysis, fragment",
    [
        ({}, "the supplied analysis holds no data"),
        ({"code": [], "strings": [], "imports": [], "functions": [], "instructions": []}, "holds no data"),
        ({"xrefs": [{"from": 1, "to": 2}]}, "xrefs alone refer to nothing"),
        ({"imports": [{"address": 8, "name": "IsDebuggerPresent"}], "xrefs": [{"from": 1, "to": 9}]},
         "analysis.xrefs[0].to (0x9) is not the address of a supplied import or function"),
        ({"strings": "VBoxService"}, "invalid arguments at $.analysis.strings"),
        ({"strings": [{"address": "0xZZ", "value": "x"}]}, "invalid arguments at $.analysis.strings[0].address"),
        ({"strings": [{"address": 1, "value": ""}]}, "invalid arguments at $.analysis.strings[0].value"),
        ({"code": [{"start": 0, "data_hex": "0f3"}]}, "invalid arguments at $.analysis.code[0].data_hex"),
        ({"instructions": [{"address": 1}]}, "invalid arguments at $.analysis.instructions[0]"),
        ({"il": []}, "invalid arguments at $.analysis"),
    ],
)
def test_scan_bn_analysis_rejects_bad_data(seeker, analysis, fragment):
    result = seeker().dispatch(SCAN_BN, {"analysis": analysis})
    assert result["ok"] is False and result["error"]["code"] == "invalid_input"
    assert fragment in result["error"]["message"], result["error"]["message"]


def test_scan_bn_analysis_rejects_code_past_the_address_space(seeker):
    registry = seeker()
    result = registry.dispatch(SCAN_BN, {"analysis": {"code": [{"start": "0xfffffffffffffffe", "data_hex": "cd2d0f31"}]}})
    assert result["error"]["code"] == "invalid_input" and "runs past the end of the 64-bit address space" in \
        result["error"]["message"]
    last = registry.dispatch(SCAN_BN, {"analysis": {"code": [{"start": "0xfffffffffffffffe", "data_hex": "cd2d"}]}})
    assert rule_offsets(last, "address") == [("0xfffffffffffffffe", "ins_int2d")]


def test_scan_bn_analysis_uses_every_symbol_name_at_an_xref_target(seeker):
    analysis = {
        "imports": [{"address": 0x3000, "name": "sub_3000"}, {"address": 0x3000, "name": "__imp_IsDebuggerPresent"}],
        "functions": [{"address": 0x3000, "name": "sub_3000"}, {"address": 0x3000, "name": "j_NtSetInformationThread"}],
        "xrefs": [{"from": 0x1010, "to": 0x3000}],
    }
    result = seeker().dispatch(SCAN_BN, {"analysis": analysis})
    assert rule_offsets(result, "address") == [("0x1010", "api_is_debugger_present"),
                                               ("0x1010", "api_nt_set_information_thread")]
    assert {item["evidence"] for item in result["data"]["detections"]["items"]} == {"call"}


def test_scan_bn_analysis_bounds_the_api_references(seeker, monkeypatch):
    registry = seeker()
    monkeypatch.setattr(adapter, "MAX_API_REFS", 3)
    analysis = {"imports": [{"address": 8, "name": "IsDebuggerPresent"}],
                "xrefs": [{"from": index, "to": 8} for index in range(16, 20)]}
    result = registry.dispatch(SCAN_BN, {"analysis": analysis})
    assert result["error"]["code"] == "limit_exceeded" and "more than 3 API references" in result["error"]["message"]


def test_scan_bn_analysis_bounds_the_xref_walk(seeker, monkeypatch):
    registry = seeker()
    monkeypatch.setattr(adapter, "MAX_XREF_NAME_VISITS", 6)
    names = ["IsDebuggerPresent", "__imp_IsDebuggerPresent", "j_IsDebuggerPresent"]
    # The same (from, to) pair repeated is walked once: 3 names, not 3 x 50.
    repeated = {"functions": [{"address": 0x1000, "name": name} for name in names],
                "xrefs": [{"from": 0x2000, "to": 0x1000}] * 50}
    result = registry.dispatch(SCAN_BN, {"analysis": repeated})
    assert result["ok"] is True, result["error"]
    assert result["data"]["stats"]["api_refs"] == 6 and result["data"]["inputs"]["xrefs"] == 50
    # Distinct pairs that only revisit known (call site, name) pairs still count against the bound.
    spread = {"functions": [{"address": address, "name": name} for address in (0x1000, 0x1008, 0x1010)
                            for name in names],
              "xrefs": [{"from": 0x2000, "to": address} for address in (0x1000, 0x1008, 0x1010)]}
    result = registry.dispatch(SCAN_BN, {"analysis": spread})
    assert result["error"]["code"] == "limit_exceeded"
    assert "more than 6 (call site, name) pairs" in result["error"]["message"]
    assert "analysis.xrefs[2]" in result["error"]["message"]


def test_scan_bn_analysis_checks_the_deadline_in_long_xref_lists(seeker, monkeypatch):
    registry = seeker()
    warm = registry.dispatch(SCAN_BN, {"analysis": {"imports": [{"address": 8, "name": "IsDebuggerPresent"}]}})
    assert warm["ok"] is True, warm["error"]
    count = 2000
    analysis = {"imports": [{"address": 8, "name": "IsDebuggerPresent"}],
                "xrefs": [{"from": 0x100 + index, "to": 8} for index in range(count)]}
    deadline = time.monotonic() + 0.5
    parsed = []
    real_parse = adapter.parse_address

    def parse_address(value, where):
        if where.startswith("analysis.xrefs[") and where.endswith("].to"):
            index = int(where[len("analysis.xrefs["):-len("].to")])
            parsed.append(index)
            if index == 10:  # the call runs out of time in the middle of the xrefs
                time.sleep(max(0.0, deadline - time.monotonic()) + 0.05)
        return real_parse(value, where)

    monkeypatch.setattr(adapter, "parse_address", parse_address)
    result = registry.dispatch(SCAN_BN, {"analysis": analysis}, deadline=deadline)
    assert result["error"]["code"] == "timeout"
    assert max(parsed, default=-1) < count - 1  # stopped inside the loop, not after walking every xref


def test_scan_bn_analysis_joins_contiguous_code(seeker):
    registry = seeker()
    # One segment read in two chunks, supplied out of order: RDTSC (0F 31) straddles the chunk boundary.
    split = {"code": [{"start": 0x1003, "data_hex": "31c3"}, {"start": 0x1000, "data_hex": "90900f"}]}
    result = registry.dispatch(SCAN_BN, {"analysis": split})
    assert result["ok"] is True, result["error"]
    assert rule_offsets(result, "address") == [("0x1002", "ins_rdtsc")]
    assert result["data"]["inputs"]["code_regions"] == 2 and result["data"]["inputs"]["code_bytes"] == 5
    assert result["data"]["stats"]["regions"] == 1 and result["data"]["stats"]["bytes"] == 5
    # Pieces with a gap between them are not joined.
    gap = {"code": [{"start": 0x2000, "data_hex": "0f"}, {"start": 0x2002, "data_hex": "31"}]}
    result = registry.dispatch(SCAN_BN, {"analysis": gap})
    assert result["ok"] is True and result["data"]["detections"]["items"] == []
    assert result["data"]["stats"]["regions"] == 2


def test_scan_bn_analysis_reports_exactly_the_byte_caps_the_core_hit(seeker):
    registry = seeker()
    limits = {"max_per_rule": 100_000, "max_detections": 100_000}
    # 2 x 5000 RDTSC matches in two regions: no region reaches a cap, so nothing is missing.
    half = "0f31" * (adapter.MAX_BYTE_MATCHES_PER_RULE // 2)
    two = {"code": [{"start": 0x1000, "data_hex": half}, {"start": 0x100000, "data_hex": half}]}
    result = registry.dispatch(SCAN_BN, dict(limits, analysis=two))
    assert result["ok"] is True, result["error"]
    counts = {row["rule_id"]: row["count"] for row in result["data"]["by_rule"]}
    assert counts["ins_rdtsc"] == adapter.MAX_BYTE_MATCHES_PER_RULE
    assert not any("may have more matches" in text for text in result["warnings"])
    # Aligned to a single instruction: few detections, but the core stopped examining raw matches.
    core_matchers = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "matchers")
    many = {"code": [{"start": 0x1000, "data_hex": "0f31" * (core_matchers.RAW_MATCH_LIMIT + 1)}],
            "instructions": [{"address": 0x1000, "text": "rdtsc"}]}
    result = registry.dispatch(SCAN_BN, dict(limits, analysis=many, align_to_instructions=True))
    assert result["ok"] is True, result["error"]
    assert rule_offsets(result, "address") == [("0x1000", "ins_rdtsc")]
    assert result["meta"]["truncated"] is True
    assert any("may have more matches than counted: ins_rdtsc" in text and "were not examined" in text
               for text in result["warnings"])


def test_scan_reports_the_cores_own_caps(seeker, tmp_path):
    registry = seeker()
    core_matchers = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "matchers")
    assert adapter.MAX_BYTE_MATCHES_PER_RULE == core_matchers.DEFAULT_MAX_MATCHES_PER_RULE
    assert adapter.MAX_EXTRACTED_STRINGS == core_matchers.MAX_EXTRACTED_STRINGS
    # More RDTSC matches than the core's byte matcher reports: the rest is not even counted as dropped.
    many = write(tmp_path, "rdtsc.bin", b"\x0f\x31" * (adapter.MAX_BYTE_MATCHES_PER_RULE + 5))
    result = registry.dispatch(SCAN, {"path": many, "max_per_rule": 100_000, "max_detections": 100_000})
    assert result["ok"] is True and result["data"]["summary"]["total"] == adapter.MAX_BYTE_MATCHES_PER_RULE
    assert result["meta"]["truncated"] is True
    assert any("may have more matches than counted: ins_rdtsc" in text for text in result["warnings"])
    # More strings than the core extracts.
    strings = write(tmp_path, "strings.bin", b"a\n" * (adapter.MAX_EXTRACTED_STRINGS + 1))
    result = registry.dispatch(SCAN, {"path": strings, "min_string_length": 1})
    assert result["ok"] is True and result["data"]["stats"]["strings"] == adapter.MAX_EXTRACTED_STRINGS
    assert result["meta"]["truncated"] is True and any("string extraction stopped" in text for text in result["warnings"])


def test_paging_offsets_are_bounded(seeker, tmp_path):
    registry = seeker()
    path = write(tmp_path, "seeker.exe", build_seeker_pe())
    huge = registry.dispatch(SCAN, {"path": path, "offset": 10**30})
    assert huge["error"]["code"] == "invalid_input" and "$.offset" in huge["error"]["message"]
    last = registry.dispatch(SCAN, {"path": path, "offset": adapter.MAX_DETECTIONS})
    assert last["ok"] is True and last["data"]["detections"]["returned"] == 0
    assert registry.dispatch(LIST, {"offset": adapter.MAX_RULES + 1})["error"]["code"] == "invalid_input"
    assert registry.dispatch(LIST, {"offset": adapter.MAX_RULES})["data"]["rules"]["returned"] == 0


def test_scan_bn_analysis_alignment_needs_instructions(seeker):
    result = seeker().dispatch(SCAN_BN, {"analysis": {"strings": [{"address": 1, "value": "QEMU"}]},
                                         "align_to_instructions": True})
    assert result["error"]["code"] == "invalid_input" and "needs instructions" in result["error"]["message"]


def test_scan_bn_analysis_code_size_limit(seeker, monkeypatch):
    registry = seeker()
    monkeypatch.setattr(adapter, "MAX_TOTAL_CODE_BYTES", 4)
    result = registry.dispatch(SCAN_BN, {"analysis": {"code": [{"start": 0, "data_hex": "0f31"},
                                                               {"start": 8, "data_hex": "0f310f31"}]}})
    assert result["error"]["code"] == "limit_exceeded" and "analysis.code[1]" in result["error"]["message"]


def test_scan_bn_analysis_checks_the_deadline_in_long_instruction_lists(seeker):
    instructions = [{"address": 0x1000 + index, "text": "nop"} for index in range(4100)]
    result = seeker().dispatch(SCAN_BN, {"analysis": {"instructions": instructions}})
    assert result["ok"] is True and result["data"]["inputs"]["instructions"] == 4100


@pytest.mark.parametrize(
    "text, tokens",
    [
        ("mov     rax, qword [gs:0x60]", [("instruction", "mov", 0), ("register", "rax", 0), ("separator", ",", 0),
                                          ("text", "qword", 0), ("begin_mem", "[", 0), ("register", "gs", 0),
                                          ("text", ":", 0), ("integer", "0x60", 0x60), ("end_mem", "]", 0)]),
        ("cmp dword [RBP-8], 30h", [("instruction", "cmp", 0), ("text", "dword", 0), ("begin_mem", "[", 0),
                                    ("register", "rbp", 0), ("text", "-", 0), ("integer", "8", 8), ("end_mem", "]", 0),
                                    ("separator", ",", 0), ("integer", "30h", 0x30)]),
        ("rep stosb byte [rdi], al", [("text", "rep", 0), ("instruction", "stosb", 0), ("text", "byte", 0),
                                      ("begin_mem", "[", 0), ("register", "rdi", 0), ("end_mem", "]", 0),
                                      ("separator", ",", 0), ("register", "al", 0)]),
        ("lea r8d, [rbx+r12*4+0x10]  ", [("instruction", "lea", 0), ("register", "r8d", 0), ("separator", ",", 0),
                                        ("begin_mem", "[", 0), ("register", "rbx", 0), ("text", "+", 0),
                                        ("register", "r12", 0), ("text", "*", 0), ("integer", "4", 4), ("text", "+", 0),
                                        ("integer", "0x10", 0x10), ("end_mem", "]", 0)]),
        ("call sub_401000", [("instruction", "call", 0), ("text", "sub_401000", 0)]),
        ("   ", []),
    ],
)
def test_tokenize_instruction(text, tokens):
    assert adapter.tokenize_instruction(text) == tokens


def test_tokens_feed_the_cores_immediate_parser(seeker):
    seeker()
    disasm = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "disasm")
    (immediate,) = disasm.parse_instruction_tokens(0x10, adapter.tokenize_instruction("movzx eax, byte [rax+0x2]"))
    assert (immediate.value, immediate.memory, immediate.base, immediate.dest, immediate.mnemonic) == (2, True, "rax", "rax", "movzx")
    (negative,) = disasm.parse_instruction_tokens(0x10, adapter.tokenize_instruction("mov ecx, dword [rbp-0x8]"))
    assert negative.value == (1 << 64) - 8 and negative.segment is None
    (segment,) = disasm.parse_instruction_tokens(0x10, adapter.tokenize_instruction("mov eax, dword [fs:0x30]"))
    assert segment.segment == "fs" and segment.value == 0x30


# ---------------------------------------------------------------------------
# cancellation (stand-in core)
# ---------------------------------------------------------------------------

class StandInScanner:
    """The real scanner module, with ``scan`` replaced."""

    def __init__(self, real, scan):
        self.ScanOptions = real.ScanOptions
        self.scan = scan


def with_stand_in_scan(monkeypatch, scan):
    real_import = plugins.import_core
    errors = real_import(adapter.PLUGIN_ID, adapter.PACKAGE, "errors")
    scanner = real_import(adapter.PLUGIN_ID, adapter.PACKAGE, "scanner")

    def import_core(plugin_id, pkg, module=""):
        if module == "scanner":
            return StandInScanner(scanner, scan)
        return real_import(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", import_core)
    return errors


def test_core_cancellation_becomes_a_timeout(seeker, monkeypatch, tmp_path):
    registry = seeker()
    path = write(tmp_path, "seeker.exe", build_seeker_pe())

    def scan(snapshot, ruleset, options, cancelled):
        while not cancelled():
            time.sleep(0.01)
        raise errors.ScanCancelled("scan cancelled")

    errors = with_stand_in_scan(monkeypatch, scan)
    result = registry.dispatch(SCAN, {"path": path}, deadline=time.monotonic() + 0.3)
    assert result["error"]["code"] == "timeout"
    analysis = {"strings": [{"address": 1, "value": "QEMU"}]}
    result = registry.dispatch(SCAN_BN, {"analysis": analysis}, deadline=time.monotonic() + 0.3)
    assert result["error"]["code"] == "timeout"


def test_an_unrequested_core_cancellation_is_a_defect(seeker, monkeypatch, tmp_path):
    registry = seeker()

    def scan(snapshot, ruleset, options, cancelled):
        raise errors.ScanCancelled("scan cancelled")

    errors = with_stand_in_scan(monkeypatch, scan)
    result = registry.dispatch(SCAN, {"path": write(tmp_path, "a.bin", b"abcd")})
    assert result["error"]["code"] == "internal_error"


# ---------------------------------------------------------------------------
# anti-analysis-seeker.list_rules (none)
# ---------------------------------------------------------------------------

def test_list_rules(seeker):
    registry = seeker()
    result = registry.dispatch(LIST, {})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["rule_set"] == {"builtin": True, "custom_rules": 0, "rules": 33}
    assert data["by_category"] == {"anti_debug": 19, "anti_vm": 12, "anti_sandbox": 2}
    assert data["by_detection_type"] == {"api_call": 7, "instruction": 11, "constant": 6, "string": 9}
    first = data["rules"]["items"][0]
    assert first["id"] == "api_is_debugger_present" and first["patterns"] is None and first["pattern_count"] == 1
    assert data["rules"]["total"] == 33 and result["meta"]["truncated"] is False
    constants = registry.dispatch(LIST, {"detection_types": ["constant"], "min_severity": 5, "include_patterns": True})
    (rule,) = constants["data"]["rules"]["items"]
    assert rule["id"] == "const_thread_hide_from_debugger" and rule["severity_label"] == "critical"
    assert rule["patterns"][0]["near_api"] == ["NtSetInformationThread", "ZwSetInformationThread"]
    every = registry.dispatch(LIST, {"include_patterns": True, "limit": 1000})
    assert len(every["data"]["rules"]["items"]) == 33
    paged = registry.dispatch(LIST, {"limit": 10, "offset": 30, "categories": ["anti_vm", "anti_sandbox"]})
    assert paged["data"]["rules"]["total"] == 14 and paged["data"]["rules"]["returned"] == 0


def test_list_rules_with_custom_rules_and_64_bit_constants(seeker):
    rules = [{"id": "const_all_ones", "name": "All ones", "category": "anti_vm", "description": "",
              "detection_type": "constant", "patterns": [0xFFFFFFFFFFFFFFFF, {"value": 0x30, "segment": "fs"}],
              "severity": 2}]
    result = seeker().dispatch(LIST, {"rules_json": json.dumps(rules), "builtin_rules": False, "include_patterns": True})
    assert result["ok"] is True, result["error"]
    (rule,) = result["data"]["rules"]["items"]
    assert rule["patterns"] == ["0xffffffffffffffff", {"value": 48, "segment": "fs"}]
    assert rule["confidence"] == 0.7 and result["data"]["rule_set"] == {"builtin": False, "custom_rules": 1, "rules": 1}


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

@requires_real_binaries
@pytest.mark.real_binaries
def test_scan_real_system_binaries(seeker):
    binaries = system_binaries()
    if not binaries:
        pytest.skip("no system binaries found on this platform")
    platform = "linux" if sys.platform.startswith("linux") else sys.platform
    for path in binaries:
        registry = seeker(allowed_roots=(os.path.dirname(path),))
        result = registry.dispatch(SCAN, {"path": path, "min_confidence": 0.3, "limit": 20})
        assert result["ok"] is True, (path, result["error"])
        data = result["data"]
        assert data["file"]["format"] in NATIVE_FORMATS.get(platform, (data["file"]["format"],))
        assert data["stats"]["bytes"] == data["file"]["size"] and data["stats"]["strings"] > 0
        assert all(item["detection_type"] != "constant" for item in data["detections"]["items"])
        assert all(item["confidence"] >= 0.3 for item in data["detections"]["items"])


@requires_real_binaries
@pytest.mark.real_binaries
@pytest.mark.skipif(not sys.platform.startswith("win"), reason="notepad.exe exists on Windows only")
def test_scan_notepad(seeker):
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")
    if not os.path.isfile(path):
        pytest.skip("notepad.exe not found")
    result = seeker(allowed_roots=(os.path.dirname(path),)).dispatch(SCAN, {"path": path, "min_confidence": 0.3})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["file"]["name"].lower() == "notepad.exe" and data["file"]["format"] == "pe"
    assert result["warnings"] == []  # a recognised executable format
    # A clean application: its anti-analysis "evidence" is at most weak (no severity-5 VM backdoor, no sandbox strings).
    assert data["summary"]["by_severity"]["critical"] == 0 and data["summary"]["by_category"]["anti_sandbox"] == 0
    assert {item["evidence"] for item in data["detections"]["items"]} <= {"bytes", "string"}
