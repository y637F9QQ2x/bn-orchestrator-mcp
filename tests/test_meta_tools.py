"""The orchestration meta-tools: orchestrator.list_capabilities, orchestrator.analyze, orchestrator.run_pipeline.

Most tests use stand-ins for the battery tools that return canned data shaped
like the real tools' results, so the aggregation, deduplication, synthesis,
bounding and failure isolation are tested deterministically without any plugin
checkout.  The tests at the end run the real battery (they need the plugin
checkouts; see the plugin_registry fixture).
"""

from __future__ import annotations

import copy
import dataclasses
import threading
import time

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import _orchestrator as meta
from bn_orchestrator.adapters.base import (
    BN_ANALYSIS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    address_schema,
    define_tool,
    limit_schema,
    object_schema,
)
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.envelope import to_json
from bn_orchestrator.errors import InternalError, UnsupportedBinaryError
from bn_orchestrator.loader import LoadPolicy, load_binary
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, make_plugin
from fixtures.builders import TINY_PE_SHA256, build_elf_header, build_tiny_pe

FOLLOW_UPS = ["upx-unpacker.unpack", "go-recover.scan", "driver-triage.find_ioctl_tables",
              "container-pack.list_entries", "byte-atlas.compute_entropy"]


def page(items, total=None):
    total = len(items) if total is None else total
    return {"items": list(items), "total": total, "offset": 0, "limit": max(1, len(items)), "returned": len(items),
            "truncated": total > len(items), "next_offset": len(items) if total > len(items) else None}


def driver_scan(args, ctx):
    imports = [{"dll": "ntoskrnl.exe", "name": f"Fn{index}"} for index in range(25)]
    return {
        "driver": {"model": "wdm", "kernel": True, "reasons": ["imports ntoskrnl.exe functions"],
                   "kernel_only_imports": 3},
        "import_risk": {"level": "high", "score": 70, "findings": [
            {"severity": "high", "category": "memory", "title": "MmMapIoSpace", "detail": "maps physical memory"},
        ]},
        "imports": ctx.page(imports, 0, args["limit"]),
    }


def canned():
    """Battery tool -> (result, stand-in options): data shaped like each real tool's result."""
    return {
        "container-pack.identify": ({"detected": True, "format": "zip", "message": "ZIP archive (2 members)"},
                                    {"paged": False}),
        "byte-atlas.find_regions": ({"summary": {"regions": 1, "high_entropy_fraction": 0.25}, "regions": page([
            {"file_offset": 512, "length": 256, "randomness": {"verdict": "likely encrypted or random"}}])}, {}),
        "symbol-exporter.identify": ({"matchable": True, "gdb_build_id": None, "codeview": {
            "guid": "3A948121-747C-B385-E78F-A83B9DAE2A69", "symbol_server_key": "3A948121747CB385E78FA83B9DAE2A691"}},
            {"paged": False}),
        "entry-finder.parse_header": ({"header": {
            "format": "pe", "description": "PE 64-bit x86_64 exe (subsystem console)", "machine": "x86_64", "bits": 64,
            "image_type": "exe", "subsystem": "console", "entry": "0x140001000", "dotnet": True}}, {"paged": False}),
        "entry-finder.identify_runtimes": ({"runtimes": ["go", "rust", "zig", 7]}, {"paged": False}),
        "pe-triage.scan": ({
            "score": 55,
            "anomalies": page([
                {"name": "no_imports", "severity": "medium", "detail": "the image imports no functions"},
                {"name": "wx_section", "severity": "high", "detail": "a section is writable and executable"},
            ]),
            "detections": [
                {"name": "UPX", "category": "packer", "confidence": 0.9, "evidence": ["UPX x64 stub"]},
                {"name": "Clang/LLVM", "category": "compiler", "confidence": 0.5, "evidence": []},
                {"name": "NSIS", "category": "installer", "confidence": 0.7, "evidence": ["NSIS installer data"]},
                {"name": "Odd Tool", "category": "", "confidence": 0.2, "evidence": "not a list"},
            ],
            "pe": {"machine": "x64", "dll": False, "subsystem": "Windows console", "dotnet": True},
        }, {"now": True}),
        "pe-triage.list_imports": ({"dll_count": 3, "function_count": 42, "delay_dll_count": 0, "imphash": "f" * 32},
                                   {}),
        "pe-triage.parse_rich_header": ({"found": True, "checksum_valid": False, "richhash": "a" * 32},
                                        {"paged": False}),
        "driver-triage.scan": (driver_scan, {}),
        "exception-flow.scan": ({"summary": {"regions": 3, "by_kind": {"except": 2, "catch": 1}},
                                 "handler_routines": [{"address": "0x1"}, {"address": "0x2"}]}, {}),
        "upx-unpacker.identify_packer": ({"packed": True, "confidence": 95, "summary": "UPX 3.96 (NRV2E), unpackable"},
                                         {"paged": False}),
        "go-recover.identify": ({"is_go": True, "go_version": "go1.21.5"}, {"paged": False}),
        "lib-fingerprint.scan": ({"matches": page([
            {"name": "zlib", "version": "1.2.13", "category": "compression", "confidence": 0.9},
            {"name": "SQLite", "version": None, "category": "database", "confidence": 0.6},
        ])}, {"limit_max": 500}),
        "anti-analysis-seeker.scan": ({
            "summary": {"total": 4, "by_category": {"anti_debug": 3, "anti_vm": 1}},
            "by_rule": [
                {"rule_id": "api_is_debugger_present", "rule_name": "IsDebuggerPresent", "category": "anti_debug",
                 "severity": 4, "count": 1, "max_confidence": 0.63},
                {"rule_id": "ins_rdtsc", "rule_name": None, "category": "anti_debug", "severity": 2, "count": None,
                 "max_confidence": 0.4},
                {"rule_id": "vm_cpuid", "rule_name": "CPUID hypervisor bit", "category": "anti_vm", "severity": 3,
                 "count": 2, "max_confidence": 0.5},
            ],
        }, {"extra": {"min_severity": {"type": "integer", "minimum": 1, "maximum": 5, "description": "Severity."}}}),
        "syscall-resolver.scan": ({"summary": {"findings": 2}, "findings": page([
            {"name": "NtOpenProcess", "ssn": 38, "address": "0x140001200", "kind": "direct_syscall", "confidence": 0.9},
            {"name": None, "ssn": 85, "address": "0x140001300", "kind": "direct_syscall", "confidence": 0.5},
        ])}, {}),
        "com-guid-resolver.find_guids": ({"counts": {"total": 2, "by_kind": {"clsid": 1, "guid": 1}}, "matches": page([
            {"symbol": "CLSID_FileOpenDialog", "kind": "clsid", "guid": "{DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7}"},
            {"symbol": None, "kind": "guid", "guid": "{00000000-0000-0000-0000-000000000001}"},
        ])}, {}),
        "string-recognizers.scan": ({"kind_counts": {"delphi": 2}, "strings": page([
            {"kind": "delphi", "value": "TForm1"}, {"kind": "delphi", "value": "TButton"}])}, {"limit_max": 30}),
        "ioc-harvester.scan": ({"total": 2, "counts": {"url": 1, "ipv4": 1, "md5": 0}, "iocs": page([
            {"type": "url", "value": "http://malware.example/payload", "defanged": "hxxp://malware[.]example/payload",
             "confidence": 0.9},
            {"type": "ipv4", "value": "203.0.113.7", "defanged": "203.0.113[.]7", "confidence": 0.6},
        ])}, {}),
    }


def fake_tool(name, result, seen, *, paged=True, now=False, extra=None, limit_max=1000):
    """A raw_bytes stand-in that records (name, arguments, loaded file) and returns ``result``."""
    properties = {"path": dict(PATH_SCHEMA)}
    if paged:
        properties["limit"] = limit_schema(20, limit_max)
    if now:
        properties["now"] = {"type": "integer", "minimum": 0, "description": "Reference time."}
    properties.update(extra or {})

    def impl(args, ctx):
        seen.append((name, dict(args), ctx.binary))
        return result(args, ctx) if callable(result) else copy.deepcopy(result)

    return define_tool(name=name, title="Stand-in", description=f"Stand-in for {name}.", requirement=RAW_BYTES,
                       input_schema=object_schema(properties, ["path"]), impl=impl)


def bn_tool():
    analysis = object_schema({"edges": {"type": "array", "maxItems": 10,
                                        "description": "Call edges, from bn_callees."}}, ["edges"],
                             description="Call graph data from Binary Ninja.")
    return define_tool(
        name="call-paths.find_paths", title="Find paths", description="Find call paths.", requirement=BN_ANALYSIS,
        bn_sources=["bn_functions", "bn_callees"],
        input_schema=object_schema({
            "analysis": analysis,
            "source": address_schema("Start function."),
            "mode": {"type": "string", "enum": ["a", "b"], "description": "Mode."},
            "kinds": {"type": "array", "items": {"enum": ["x", "y"]}, "default": ["x"], "description": "Kinds."},
            "many": {"type": "string", "enum": [str(index) for index in range(50)], "description": "Too many values."},
            "blob": {"type": "array", "default": ["v" * 300], "description": "A large default."},
        }, ["analysis", "source"]),
        impl=lambda args, ctx: {"paths": []},
    )


def none_tool(name="hashforge.compute_hash", impl=None):
    return define_tool(name=name, title="Hash", description="Hash text.", requirement=NONE,
                       input_schema=object_schema({"text": {"type": "string", "description": "Text."}}),
                       impl=impl or (lambda args, ctx: {"text": args.get("text")}))


def stand_in_registry(config, overrides=None, omit=()):
    seen = []
    tools = []
    for name, (result, options) in canned().items():
        if name in omit:
            continue
        if overrides and name in overrides:
            result = overrides[name]
        tools.append(fake_tool(name, result, seen, **options))
    tools += [fake_tool(name, {}, [], paged=False) for name in FOLLOW_UPS]
    tools += [bn_tool(), none_tool()]
    return Registry(builtin_tools() + list(meta.TOOLS) + tools, config), seen


@pytest.fixture
def stand_ins(config):
    return stand_in_registry(config)


def by_tool(report):
    return {record["tool"]: record for record in report["steps"]}


def finding(report, kind, name):
    matches = [item for item in report["findings"]["items"] if item["kind"] == kind and item["name"] == name]
    assert len(matches) == 1, (kind, name, report["findings"]["items"])
    return matches[0]


def wait_for_stop(args, ctx):
    while not ctx.should_stop():
        time.sleep(0.01)
    ctx.check()


class _ShiftedTime:
    """The ``time`` module with a monotonic clock that can jump ahead (``offset`` seconds)."""

    def __init__(self):
        self.offset = 0.0

    def monotonic(self):
        return _REAL_TIME.monotonic() + self.offset

    def __getattr__(self, name):
        return getattr(_REAL_TIME, name)


_REAL_TIME = time


@pytest.fixture
def shifted_clock(monkeypatch):
    """Make the server's clock jump past a call's overall deadline on demand, so a budget test does not depend
    on how long setup takes on a loaded machine: the call gets a generous deadline, and the first step moves
    the clock past it while it runs."""
    from bn_orchestrator import registry as registry_module
    from bn_orchestrator.adapters import base as base_module

    clock = _ShiftedTime()
    for module in (base_module, meta, registry_module):
        monkeypatch.setattr(module, "time", clock)
    return clock


def expire_then_wait(clock):
    """A step that moves the clock past every deadline when it starts, then waits for its own stop."""

    def step(args, ctx):
        clock.offset = 3600.0
        return wait_for_stop(args, ctx)

    return step


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

def test_meta_tools_and_battery():
    assert [spec.name for spec in meta.TOOLS] == list(meta.META_TOOL_NAMES)
    assert {spec.requirement for spec in meta.TOOLS} == {NONE, RAW_BYTES}
    assert meta.ANALYZE_TOOL.requirement == RAW_BYTES and meta.RUN_PIPELINE_TOOL.requirement == NONE
    assert meta.battery_tools() == [probe.tool for probe in meta.BATTERY] and len(meta.BATTERY) == 18
    assert all(probe.tool.split(".")[0] in plugins.KNOWN_PLUGINS for probe in meta.BATTERY)
    with pytest.raises(InternalError, match="distinct tools"):
        meta._check_battery(meta.BATTERY + meta.BATTERY[:1])
    with pytest.raises(InternalError, match="known categories"):
        meta._check_battery([dataclasses.replace(meta.BATTERY[0], category="bogus")])


def test_battery_tools_are_real_raw_bytes_tools_that_need_only_a_path():
    from bn_orchestrator.registry import discover_adapter_specs

    specs = {spec.name: spec for spec in discover_adapter_specs()}
    for probe in meta.BATTERY:
        spec = specs[probe.tool]
        assert spec.requirement == RAW_BYTES, probe.tool
        assert spec.input_schema["required"] == ["path"], probe.tool
        arguments = probe.build_arguments(spec, "/x/y.bin", meta.MAX_ANALYZE_LIMIT, 0)
        assert set(arguments) <= set(spec.input_schema["properties"]), probe.tool
        spec.validate(arguments)  # what the battery passes is valid for the real tool


def test_meta_tools_need_the_registry():
    for spec, arguments in ((meta.LIST_CAPABILITIES_TOOL, {}),
                            (meta.RUN_PIPELINE_TOOL, {"steps": [{"tool": "orchestrator.status"}]})):
        result = spec.handler(arguments)
        assert result["error"]["code"] == "internal_error"
        assert "through the tool registry" in result["error"]["message"]


# ---------------------------------------------------------------------------
# orchestrator.list_capabilities
# ---------------------------------------------------------------------------

@pytest.fixture
def capability_registry(tmp_path):
    make_plugin(str(tmp_path), "pe-triage", manifest={"name": "PE Anomaly Triage", "version": "1.2.0"})
    make_plugin(str(tmp_path), "go-recover", core={"__init__.py": "raise ImportError('broken on purpose')\n"})
    config = Config(extension_paths=(str(tmp_path),), include_timing=False)
    plugins.configure(config.extension_paths)
    tools = [fake_tool("pe-triage.scan", {}, [], now=True), fake_tool("go-recover.identify", {}, [], paged=False),
             bn_tool()]
    return Registry(builtin_tools() + list(meta.TOOLS) + tools, config)


def test_list_capabilities(capability_registry):
    result = capability_registry.dispatch("orchestrator.list_capabilities", {})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["server"]["name"] == "bn-orchestrator-mcp" and data["file_access"] == "disabled"
    assert set(data["requirements"]) == {"raw_bytes", "bn_analysis", "none"}
    summary = data["summary"]
    assert summary["tools"] == 9 == len(capability_registry.names())
    assert summary["by_requirement"] == {"raw_bytes": 4, "bn_analysis": 1, "none": 4}
    assert summary["by_availability"] == {"available": 7, "unavailable": 2, "not_probed": 0}
    assert summary["plugins_available"] == ["pe-triage"] and summary["plugins_not_probed"] == []
    assert "go-recover" in summary["plugins_unavailable"] and len(summary["plugins_unavailable"]) == 82
    rows = {row["plugin_id"]: row for row in data["plugins"]}
    assert len(rows) == 83
    assert rows["pe-triage"] == {"plugin_id": "pe-triage", "name": "PE Anomaly Triage", "version": "1.2.0",
                                 "state": "available", "reason": None, "tools": 1}
    assert rows["go-recover"]["state"] == "unavailable" and "broken on purpose" in rows["go-recover"]["reason"]
    assert rows["call-paths"]["tools"] == 1 and rows["xref-inspector"]["tools"] == 0
    tools = {row["name"]: row for row in data["tools"]["items"]}
    assert data["tools"]["total"] == 9 and set(tools) == set(capability_registry.names())
    assert tools["orchestrator.analyze"]["available"] is True and tools["pe-triage.scan"]["available"] is True
    assert tools["go-recover.identify"]["available"] is False and tools["call-paths.find_paths"]["available"] is False
    assert tools["orchestrator.analyze"]["description"] == meta.ANALYZE_TOOL.description
    assert any("plugin_unavailable on this host" in item and "go-recover" in item for item in result["warnings"])
    assert any("file access is disabled" in item for item in result["warnings"])
    assert result["meta"]["truncated"] is False


def test_list_capabilities_input_summaries(capability_registry):
    data = capability_registry.dispatch("orchestrator.list_capabilities", {"plugin": "call-paths"})["data"]
    (row,) = data["tools"]["items"]
    assert row["requirement"] == "bn_analysis" and row["bn_sources"] == ["bn_functions", "bn_callees"]
    inputs = row["inputs"]
    assert inputs["required"] == ["analysis", "source"]
    assert inputs["optional"] == ["blob", "kinds", "many", "mode"]
    arguments = {entry["name"]: entry for entry in inputs["arguments"]}
    assert [entry["name"] for entry in inputs["arguments"]] == ["analysis", "source", "mode", "kinds", "many", "blob"]
    assert arguments["analysis"]["fields"] == [{"name": "edges", "type": "array", "required": True,
                                                "description": "Call edges, from bn_callees.", "maxItems": 10}]
    source = arguments["source"]
    assert source["type"] == ["integer", "string"] and source["required"] is True
    assert source["minimum"] == 0 and source["maximum"] == (1 << 53) - 1  # larger addresses are strings
    assert arguments["mode"]["enum"] == ["a", "b"]
    assert arguments["kinds"]["items_enum"] == ["x", "y"] and arguments["kinds"]["default"] == ["x"]
    assert "enum" not in arguments["many"] and "default" not in arguments["blob"]  # too long to summarise


def test_list_capabilities_filters(capability_registry):
    def names(**arguments):
        result = capability_registry.dispatch("orchestrator.list_capabilities", arguments)
        assert result["ok"] is True, result["error"]
        return sorted(row["name"] for row in result["data"]["tools"]["items"])

    assert names(requirement="bn_analysis") == ["call-paths.find_paths"]
    assert len(names(plugin="orchestrator")) == 6
    assert names(available_only=True) == sorted(
        name for name in capability_registry.names() if name.startswith("orchestrator.") or name == "pe-triage.scan")
    lean = capability_registry.dispatch("orchestrator.list_capabilities", {"include_descriptions": False})
    assert all("description" not in row for row in lean["data"]["tools"]["items"])
    second = capability_registry.dispatch("orchestrator.list_capabilities", {"offset": 2, "limit": 3})
    tools = second["data"]["tools"]
    assert tools["returned"] == 3 and tools["offset"] == 2 and tools["next_offset"] == 5
    assert second["meta"]["truncated"] is True
    invalid = capability_registry.dispatch("orchestrator.list_capabilities", {"requirement": "bytes"})
    assert invalid["error"]["code"] == "invalid_input"


def test_list_capabilities_without_probing(capability_registry):
    result = capability_registry.dispatch("orchestrator.list_capabilities", {"probe_plugins": False})
    summary = result["data"]["summary"]
    assert summary["plugins_not_probed"] == ["go-recover", "pe-triage"]  # found, but not imported
    assert summary["plugins_available"] == []
    tools = {row["name"]: row for row in result["data"]["tools"]["items"]}
    assert tools["pe-triage.scan"]["available"] is None and tools["call-paths.find_paths"]["available"] is False
    assert summary["by_availability"] == {"available": 6, "unavailable": 1, "not_probed": 2}


def test_list_capabilities_fits_the_response_limit():
    wordy = [define_tool(name=f"hashforge.tool_{index}", title="Wordy", description="w" * 3500, requirement=NONE,
                         input_schema=object_schema({}), impl=lambda args, ctx: None) for index in range(40)]
    config = Config(include_timing=True, max_response_bytes=64 * 1024, allow_any_path=True)
    registry = Registry(builtin_tools() + list(meta.TOOLS) + wordy, config)
    result = registry.dispatch("orchestrator.list_capabilities", {"probe_plugins": False})
    assert result["ok"] is True, result["error"]
    tools = result["data"]["tools"]
    assert 1 <= tools["returned"] < tools["total"] == 46 and tools["next_offset"] == tools["returned"]
    assert any("page was shortened" in item for item in result["warnings"])
    assert result["meta"]["truncated"] is True and len(to_json(result).encode("utf-8")) <= 64 * 1024
    assert not any("file access" in item for item in result["warnings"])
    rest = registry.dispatch("orchestrator.list_capabilities", {"probe_plugins": False, "offset": tools["next_offset"]})
    assert rest["ok"] is True and rest["data"]["tools"]["offset"] == tools["next_offset"]


def test_list_capabilities_cancellation_stops_probing(monkeypatch):
    cancel_event = threading.Event()
    probed = []

    class SlowManager:
        """Each probe imports a core (slow); the client cancels during the first one."""

        def status(self, plugin_id, *, probe=True):
            probed.append(plugin_id)
            cancel_event.set()
            return plugins.PluginStatus(plugin_id, plugins.KNOWN_PLUGINS[plugin_id], plugins.STATE_NOT_PROBED)

        def statuses(self, *, probe=True):
            return [self.status(plugin_id, probe=probe) for plugin_id in sorted(plugins.KNOWN_PLUGINS)]

    monkeypatch.setattr(plugins, "default_manager", SlowManager)
    registry = Registry(builtin_tools() + list(meta.TOOLS), Config(include_timing=False))
    result = registry.dispatch("orchestrator.list_capabilities", {}, cancel_event=cancel_event)
    assert result["ok"] is False and result["error"]["code"] == "cancelled"
    assert probed == [sorted(plugins.KNOWN_PLUGINS)[0]]  # no further core is imported once the call is cancelled


# ---------------------------------------------------------------------------
# orchestrator.analyze with stand-ins
# ---------------------------------------------------------------------------

def test_analyze_aggregates_one_shared_read(stand_ins, tiny_pe):
    registry, seen = stand_ins
    result = registry.dispatch("orchestrator.analyze", {"path": tiny_pe, "now": 1234, "limit": 50})
    assert result["ok"] is True, result["error"]
    report = result["data"]
    assert report["file"]["sha256"] == TINY_PE_SHA256 and report["file"]["format"] == "pe"
    assert report["battery"] == {"planned": 18, "ran": 18, "ok": 18, "failed": 0, "not_applicable": 0, "skipped": 0}
    assert [record["tool"] for record in report["steps"]] == meta.battery_tools()
    assert all(record["status"] == "ok" and record["error"] is None for record in report["steps"])
    # one read of the file, shared by every tool
    assert len(seen) == 18 and len({id(binary) for _, _, binary in seen}) == 1
    assert result["meta"]["bytes_read"] == 1024 and len(result["meta"]["inputs"]) == 1
    assert all(record["envelope"]["meta"]["inputs"][0]["sha256"] == TINY_PE_SHA256 for record in report["steps"])
    arguments = {name: args for name, args, _ in seen}
    assert all(args["path"] == tiny_pe for args in arguments.values())
    assert arguments["pe-triage.scan"]["now"] == 1234 and "now" not in arguments["ioc-harvester.scan"]
    assert arguments["pe-triage.scan"]["limit"] == 50 and arguments["driver-triage.scan"]["limit"] == 10
    assert arguments["string-recognizers.scan"]["limit"] == 30 and "limit" not in arguments["go-recover.identify"]
    assert arguments["anti-analysis-seeker.scan"]["min_severity"] == 2
    assert by_tool(report)["driver-triage.scan"]["truncated"] is True and result["meta"]["truncated"] is False
    assert report["errors"] == [] and result["warnings"] == []


def test_analyze_deduplicates_findings(stand_ins, tiny_pe):
    registry, _ = stand_ins
    report = registry.dispatch("orchestrator.analyze", {"path": tiny_pe})["data"]
    upx = finding(report, "packer", "UPX")
    assert upx["sources"] == ["pe-triage.scan", "upx-unpacker.identify_packer"]
    assert upx["confidence"] == 0.95 and upx["detail"] == "UPX x64 stub"
    go = finding(report, "toolchain", "Go")
    assert go["sources"] == ["entry-finder.identify_runtimes", "go-recover.identify"]
    assert go["detail"] == "go1.21.5"
    dotnet = finding(report, "toolchain", ".NET")
    assert dotnet["sources"] == ["entry-finder.parse_header", "pe-triage.scan"]
    assert [item["name"] for item in report["findings"]["items"] if item["kind"] == "packer"] == ["UPX"]
    assert finding(report, "toolchain", "zig")["sources"] == ["entry-finder.identify_runtimes"]
    assert finding(report, "installer", "NSIS")["detail"] == "NSIS installer data"
    assert finding(report, "detection", "Odd Tool")["detail"] is None
    assert finding(report, "toolchain", "Clang/LLVM")["detail"] == "compiler"
    assert finding(report, "container", "zip")["detail"] == "ZIP archive (2 members)"
    assert finding(report, "format", "PE 64-bit x86_64 exe (subsystem console)")["sources"] == [
        "entry-finder.parse_header"]
    assert finding(report, "driver", "kernel-mode driver (wdm)")["detail"] == "imports ntoskrnl.exe functions"
    assert finding(report, "risky_import", "MmMapIoSpace")["severity"] == "high"
    assert finding(report, "anomaly", "rich_header_checksum_mismatch")["severity"] == "medium"
    assert finding(report, "anti_analysis", "IsDebuggerPresent")["severity"] == "high"
    assert finding(report, "anti_analysis", "ins_rdtsc")["detail"] == "anti_debug"
    assert finding(report, "syscall_stub", "SSN 85 at 0x140001300")["confidence"] == 0.5
    assert finding(report, "library", "zlib 1.2.13")["detail"] == "compression"
    assert finding(report, "library", "SQLite")["confidence"] == 0.6
    assert finding(report, "ioc", "url: http://malware.example/payload")["detail"] == "hxxp://malware[.]example/payload"
    assert finding(report, "high_entropy_region", "file offset 0x200 (256 bytes)")["detail"] == (
        "likely encrypted or random")
    assert [item["name"] for item in report["findings"]["items"] if item["kind"] == "com_guid"] == [
        "CLSID_FileOpenDialog"]
    kinds = [item["kind"] for item in report["findings"]["items"]]
    assert kinds == sorted(kinds, key=lambda kind: meta._KINDS.index(kind))  # grouped in report order
    anomalies = [item["name"] for item in report["findings"]["items"] if item["kind"] == "anomaly"]
    assert anomalies == ["wx_section", "no_imports", "rich_header_checksum_mismatch"]  # by severity
    assert report["findings"]["total"] == report["findings"]["returned"] == len(report["findings"]["items"])


def test_analyze_synthesis(stand_ins, tiny_pe):
    registry, _ = stand_ins
    synthesis = registry.dispatch("orchestrator.analyze", {"path": tiny_pe})["data"]["synthesis"]
    summary = synthesis["summary"]
    assert summary[0] == (f"tiny_pe.bin: PE 64-bit x86_64 exe (subsystem console); 1024 bytes; SHA-256 "
                          f"{TINY_PE_SHA256}.")
    expected = [
        "Toolchain: Clang/LLVM (compiler), .NET (managed (CLR) image), Go (go1.21.5), Rust, zig.",
        "Packed or protected: UPX (UPX x64 stub) (reported by pe-triage.scan, upx-unpacker.identify_packer).",
        "Installer: NSIS (NSIS installer data).",
        "Container format: zip.",
        "Kernel-mode driver (wdm); import risk high.",
        "PE anomaly score 55/100 with 2 anomalies (highest severity: high).",
        "Anti-analysis indicators: 3 rules matched, of medium or higher severity: IsDebuggerPresent (anti_debug: "
        "1 match(es)), CPUID hypervisor bit (anti_vm: 2 match(es)).",
        "Direct system-call stubs: 2 stubs.",
        "Statically linked code: zlib 1.2.13 (compression), SQLite (database).",
        "IoC candidates: 2 (1 ipv4, 1 url).",
        "High-entropy data: 1 region covering 25.0% of the file.",
        "Exception handling: 3 protected regions, 2 handler routines.",
    ]
    assert summary[1:] == expected
    facts = synthesis["facts"]
    assert facts["packed"] == {"upx-unpacker.identify_packer": True}
    assert facts["imports"] == {"dlls": 3, "functions": 42, "delay_dlls": 0, "imphash": "f" * 32}
    assert facts["debug_identity"]["symbol_server_key"] == "3A948121747CB385E78FA83B9DAE2A691"
    assert facts["structured_strings"] == {"total": 2, "by_kind": {"delphi": 2}}
    assert facts["iocs"] == {"total": 2, "by_type": {"url": 1, "ipv4": 1}}
    assert facts["runtimes"] == ["go", "rust", "zig"] and facts["libraries"] == 2
    assert facts["com_guids"]["total"] == 2 and facts["syscall_stubs"] == 2
    assert facts["exception_handling"] == {"regions": 3, "by_kind": {"except": 2, "catch": 1}, "handler_routines": 2}
    assert [item["tool"] for item in synthesis["suggested_next"]] == FOLLOW_UPS + [
        "driver-triage.scan", "orchestrator.list_capabilities"]


def test_analyze_skips_tools_that_do_not_apply(stand_ins, tmp_path):
    registry, seen = stand_ins
    elf = tmp_path / "tool.elf"
    elf.write_bytes(build_elf_header() + bytes(64))
    result = registry.dispatch("orchestrator.analyze", {"path": str(elf)})
    report = result["data"]
    statuses = {record["tool"]: record["status"] for record in report["steps"]}
    not_applicable = sorted(name for name, status in statuses.items() if status == "not_applicable")
    assert not_applicable == sorted(["pe-triage.scan", "pe-triage.list_imports", "pe-triage.parse_rich_header",
                                     "driver-triage.scan", "syscall-resolver.scan"])
    assert by_tool(report)["pe-triage.scan"]["reason"] == "it does not apply to elf data"
    assert by_tool(report)["pe-triage.scan"]["envelope"] is None
    assert report["battery"]["ran"] == 13 and len(seen) == 13
    assert report["synthesis"]["summary"][-1] == "5 tools did not apply to elf data."


def test_analyze_an_empty_file(stand_ins, tmp_path):
    registry, seen = stand_ins
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    report = registry.dispatch("orchestrator.analyze", {"path": str(empty)})["data"]
    assert sorted(name for name, _, _ in seen) == ["container-pack.identify", "ioc-harvester.scan"]
    assert report["battery"]["not_applicable"] == 16
    assert report["synthesis"]["summary"] == ["empty.bin is empty (0 bytes); there is nothing to analyse."]


def test_analyze_a_subset(stand_ins, tiny_pe):
    registry, seen = stand_ins
    result = registry.dispatch("orchestrator.analyze", {"path": tiny_pe, "tools": ["go-recover.identify",
                                                                                "upx-unpacker.identify_packer"]})
    report = result["data"]
    assert [record["tool"] for record in report["steps"]] == ["upx-unpacker.identify_packer", "go-recover.identify"]
    assert report["battery"]["planned"] == 2 and len(seen) == 2
    unknown = registry.dispatch("orchestrator.analyze", {"path": tiny_pe, "tools": ["pe-triage.unpack"]})
    assert unknown["error"]["code"] == "invalid_input"


def test_analyze_isolates_failures(config, tiny_pe):
    def broken(args, ctx):
        raise ValueError("a defect in the adapter")

    def wrong_format(args, ctx):
        raise UnsupportedBinaryError("tiny_pe.bin is not a Mach-O file")

    registry, seen = stand_in_registry(config, overrides={"pe-triage.scan": broken,
                                                          "entry-finder.parse_header": wrong_format},
                                       omit=("go-recover.identify",))
    result = registry.dispatch("orchestrator.analyze", {"path": tiny_pe})
    assert result["ok"] is True, result["error"]
    report = result["data"]
    steps = by_tool(report)
    assert steps["pe-triage.scan"]["status"] == "failed"
    assert steps["pe-triage.scan"]["error"]["code"] == "internal_error"
    assert steps["entry-finder.parse_header"]["status"] == "not_applicable"
    assert steps["entry-finder.parse_header"]["reason"] == "tiny_pe.bin is not a Mach-O file"
    assert steps["go-recover.identify"]["status"] == "skipped"
    assert steps["go-recover.identify"]["reason"] == "the tool is not registered in this server"
    assert report["battery"] == {"planned": 18, "ran": 17, "ok": 15, "failed": 1, "not_applicable": 1, "skipped": 1}
    assert report["errors"] == [{"tool": "pe-triage.scan", "code": "internal_error",
                                 "message": steps["pe-triage.scan"]["error"]["message"]}]
    assert "1 tool failed (internal_error: pe-triage.scan)." in report["synthesis"]["summary"]
    assert any("1 tool of the battery failed" in item for item in result["warnings"])
    # the description comes from the loader's own header facts when entry-finder could not describe the file
    assert report["synthesis"]["summary"][0].startswith("tiny_pe.bin: pe data (x86_64, 64-bit); 1024 bytes")
    assert finding(report, "packer", "UPX")["sources"] == ["upx-unpacker.identify_packer"]


def test_analyze_groups_many_failures(config, tiny_pe):
    def broken(args, ctx):
        raise ValueError("boom")

    names = ["container-pack.identify", "byte-atlas.find_regions", "symbol-exporter.identify",
             "entry-finder.parse_header", "entry-finder.identify_runtimes", "pe-triage.scan"]
    registry, _ = stand_in_registry(config, overrides={name: broken for name in names})
    summary = registry.dispatch("orchestrator.analyze", {"path": tiny_pe})["data"]["synthesis"]["summary"]
    assert ("6 tools failed (internal_error: container-pack.identify, byte-atlas.find_regions, "
            "symbol-exporter.identify, entry-finder.parse_header, entry-finder.identify_runtimes and 1 more).") in summary


def test_analyze_keeps_an_envelope_it_cannot_summarise(stand_ins, tiny_pe, monkeypatch):
    registry, _ = stand_ins

    def explode(tool, data, agg):
        raise KeyError("unexpected shape")

    battery = tuple(dataclasses.replace(probe, extract=explode) if probe.tool == "go-recover.identify" else probe
                    for probe in meta.BATTERY)
    monkeypatch.setattr(meta, "BATTERY", battery)
    result = registry.dispatch("orchestrator.analyze", {"path": tiny_pe})
    assert result["ok"] is True
    assert by_tool(result["data"])["go-recover.identify"]["envelope"]["data"]["is_go"] is True
    assert any("go-recover.identify could not be summarised (KeyError)" in item for item in result["warnings"])
    assert finding(result["data"], "toolchain", "Go")["sources"] == ["entry-finder.identify_runtimes"]


def test_analyze_survives_a_synthesis_defect(stand_ins, tiny_pe, monkeypatch):
    registry, _ = stand_ins

    def explode(*args):
        raise RuntimeError("synthesis bug")

    monkeypatch.setattr(meta, "_summary_lines", explode)
    result = registry.dispatch("orchestrator.analyze", {"path": tiny_pe})
    assert result["ok"] is True
    assert result["data"]["synthesis"] == {"summary": [], "facts": {}, "suggested_next": []}
    assert result["data"]["findings"]["total"] > 0 and result["data"]["battery"]["ok"] == 18
    assert any("synthesis could not be built (RuntimeError)" in item for item in result["warnings"])


def test_analyze_contains_a_dispatch_defect(stand_ins, tiny_pe, monkeypatch):
    registry, _ = stand_ins
    real = Registry.dispatch

    def flaky(self, name, arguments, **kwargs):
        if name == "lib-fingerprint.scan":
            raise RuntimeError("dispatch bug")
        return real(self, name, arguments, **kwargs)

    monkeypatch.setattr(Registry, "dispatch", flaky)
    result = registry.dispatch("orchestrator.analyze", {"path": tiny_pe})
    assert result["ok"] is True
    record = by_tool(result["data"])["lib-fingerprint.scan"]
    assert record["status"] == "failed" and record["error"]["code"] == "internal_error"
    assert record["envelope"]["tool"] == "lib-fingerprint.scan" and record["envelope"]["requirement"] == "raw_bytes"


def test_analyze_step_time_limit(config, tiny_pe):
    registry, _ = stand_in_registry(config, overrides={"container-pack.identify": wait_for_stop})
    result = registry.dispatch("orchestrator.analyze", {"path": tiny_pe, "step_timeout_s": 0.2})
    steps = by_tool(result["data"])
    assert steps["container-pack.identify"]["error"] == {
        "code": "timeout", "message": "container-pack.identify did not finish within its time limit of 0.2 s"}
    assert result["data"]["battery"]["ok"] == 17  # the other tools still ran
    assert result["meta"]["truncated"] is False


def test_analyze_overall_time_budget(config, tiny_pe, shifted_clock):
    registry, seen = stand_in_registry(config, overrides={"container-pack.identify": expire_then_wait(shifted_clock)})
    result = registry.dispatch("orchestrator.analyze", {"path": tiny_pe}, deadline=time.monotonic() + 30)
    assert result["ok"] is True
    report = result["data"]
    assert by_tool(report)["container-pack.identify"]["error"]["code"] == "timeout"
    assert report["battery"]["skipped"] == 17 and len(seen) == 1
    assert all(record["reason"] == "the time budget of the call ran out"
               for record in report["steps"] if record["status"] == "skipped")
    assert result["meta"]["truncated"] is True
    assert any("the time budget ran out; 17 tools were not run" in item for item in result["warnings"])


def test_analyze_cancellation_stops_the_battery(config, tiny_pe):
    def cancel(args, ctx):
        ctx.cancel_event.set()  # the client cancels while this tool runs
        return {"detected": False}

    registry, seen = stand_in_registry(config, overrides={"container-pack.identify": cancel})
    result = registry.dispatch("orchestrator.analyze", {"path": tiny_pe})
    assert result["ok"] is False and result["error"]["code"] == "cancelled" and len(seen) == 1


def test_analyze_compacts_large_results(config, tiny_pe):
    big = {"blob": "x" * 20_000, "rows": [{"value": "y" * 100} for _ in range(100)]}
    overrides = {name: big for name in canned() if name != "driver-triage.scan"}
    registry, _ = stand_in_registry(Config(allowed_roots=(FIXTURES_DIR,), include_timing=False,
                                           max_response_bytes=64 * 1024), overrides=overrides)
    result = registry.dispatch("orchestrator.analyze", {"path": tiny_pe})
    assert result["ok"] is True, result["error"]
    assert len(to_json(result).encode("utf-8")) <= 64 * 1024
    compacted = [record for record in result["data"]["steps"] if "compacted" in record]
    assert compacted and result["meta"]["truncated"] is True
    assert {record["compacted"] for record in compacted} <= {"summary", "omitted", "dropped"}
    assert any("were compacted to fit the response limit" in item for item in result["warnings"])
    assert all(record["status"] == "ok" for record in result["data"]["steps"])


def ioc_result(count, width):
    iocs = [{"type": "url", "value": f"http://host{index}.example/{'p' * width}", "defanged": "d" * width,
             "confidence": 0.5} for index in range(count)]
    return {"total": count, "counts": {"url": count}, "iocs": page(iocs)}


SMALL_RESPONSES = Config(allowed_roots=(FIXTURES_DIR,), include_timing=False, max_response_bytes=64 * 1024)


def test_analyze_trims_findings_to_fit(tiny_pe):
    registry, _ = stand_in_registry(SMALL_RESPONSES, overrides={"ioc-harvester.scan": ioc_result(240, 30)})
    result = registry.dispatch("orchestrator.analyze", {"path": tiny_pe})
    assert result["ok"] is True, result["error"]
    assert by_tool(result["data"])["ioc-harvester.scan"]["status"] == "ok"
    findings = result["data"]["findings"]
    assert findings["total"] > meta.MAX_FINDINGS > findings["returned"] == len(findings["items"]) > 0
    assert result["meta"]["truncated"] is True
    assert any("findings beyond the first" in item for item in result["warnings"])
    assert len(to_json(result).encode("utf-8")) <= 64 * 1024


def test_analyze_contains_a_step_above_the_response_limit(tiny_pe):
    registry, _ = stand_in_registry(SMALL_RESPONSES, overrides={"ioc-harvester.scan": ioc_result(300, 250)})
    result = registry.dispatch("orchestrator.analyze", {"path": tiny_pe})
    assert result["ok"] is True, result["error"]
    record = by_tool(result["data"])["ioc-harvester.scan"]
    assert record["status"] == "failed" and record["error"]["code"] == "limit_exceeded"
    assert result["data"]["battery"]["ok"] == 17
    assert "1 tool failed (limit_exceeded: ioc-harvester.scan)." in result["data"]["synthesis"]["summary"]


def test_analyze_without_bn_analysis_tools_suggests_no_binary_ninja_follow_up(config, tiny_pe):
    seen = []
    result, options = canned()["go-recover.identify"]
    registry = Registry(builtin_tools() + list(meta.TOOLS) + [fake_tool("go-recover.identify", result, seen, **options)],
                        config)
    report = registry.dispatch("orchestrator.analyze", {"path": tiny_pe})["data"]
    assert report["battery"]["ok"] == 1 and report["battery"]["skipped"] == 17
    assert report["synthesis"]["suggested_next"] == []  # go-recover.scan is not registered either
    assert report["synthesis"]["summary"][1] == "Toolchain: Go (go1.21.5)."


def test_analyze_needs_file_access(stand_ins, tmp_path):
    registry, seen = stand_ins
    result = registry.dispatch("orchestrator.analyze", {"path": str(tmp_path / "missing.bin")})
    assert result["error"]["code"] == "file_not_found" and seen == []


# ---------------------------------------------------------------------------
# synthesis and bounding helpers
# ---------------------------------------------------------------------------

def test_summarize_and_compact():
    data = {
        "page": page([1, 2, 3], total=10),
        "rows": [1, 2],
        "text": "t" * 500,
        "count": 3,
        "nested": {"deeper": {"deepest": 1}, "list": [1]},
        "wide": {f"k{index}": index for index in range(60)},
    }
    summary = meta._summarize(data)
    assert summary["page"] == {"total": 10, "offset": 0, "limit": 3, "returned": 3, "truncated": True,
                               "next_offset": 3, "items": "[3 items omitted]"}
    assert summary["rows"] == "[2 items omitted]" and summary["count"] == 3
    assert len(summary["text"]) == 160 and summary["text"].endswith("[...]")
    assert summary["nested"] == {"deeper": "{1 key omitted}", "list": "[1 item omitted]"}
    assert len(summary["wide"]) == 51 and summary["wide"]["_omitted_keys"] == 10
    assert meta._summarize({"items": "x", "total": 1, "offset": 0, "limit": 1, "returned": 1, "truncated": False,
                            "next_offset": None})["items"] == "[omitted]"
    envelope = {"ok": True, "tool": "pe-triage.scan", "requirement": "raw_bytes", "data": data,
                "warnings": [f"w{index}" * 100 for index in range(12)], "error": None,
                "meta": {"bytes_read": 5, "truncated": False, "inputs": [{}]}}
    summarized = meta._compact(envelope, "summary")
    assert summarized["data"] == summary and len(summarized["warnings"]) == 10
    assert summarized["meta"] == {"bytes_read": 5, "truncated": True}
    assert all(len(item) <= 300 for item in summarized["warnings"])
    omitted = meta._compact(envelope, "omitted")
    assert omitted["data"] is None and len(omitted["warnings"]) == 3


def test_fit_steps_levels():
    def record(size):
        envelope = {"ok": True, "tool": "pe-triage.scan", "requirement": "raw_bytes",
                    "data": {"rows": ["r" * 100] * size}, "warnings": [], "error": None,
                    "meta": {"bytes_read": 0, "truncated": False}}
        return {"tool": "pe-triage.scan", "envelope": envelope}

    records = [record(50), record(5), {"tool": "x", "envelope": None}]
    assert meta._fit_steps(records, 100, 1000) == (100, 0)  # it fits: nothing changes
    size = meta._size(records)
    new_size, count = meta._fit_steps(records, size, size - 1000)
    assert count == 1 and records[0]["compacted"] == "summary" and "compacted" not in records[1]
    records = [record(50), record(50)]
    new_size, count = meta._fit_steps(records, meta._size(records), 300)
    assert count == 2 and new_size <= 300 + 200
    assert {item["compacted"] for item in records} <= {"omitted", "dropped"}
    records = [record(50)]
    new_size, count = meta._fit_steps(records, meta._size(records), 10)
    assert records[0] == {"tool": "pe-triage.scan", "envelope": None, "compacted": "dropped"} and count == 1
    skipped = {"tool": "x", "envelope": None, "status": "skipped"}  # records without an envelope are passed over
    records = [record(50), dict(skipped)]
    new_size, count = meta._fit_steps(records, meta._size(records), 10)
    assert records[1] == skipped and count == 1


def test_small_helpers():
    assert meta._severity("HIGH") == "high" and meta._severity(5) == "critical" and meta._severity(True) is None
    assert meta._severity(9) is None and meta._severity("bad") is None
    assert meta._count(3) == 3 and meta._count(-1, 7) == 7 and meta._count(True, 2) == 2 and meta._count("4", 1) == 1
    assert meta._texts(["a", 1, "b"]) == ["a", "b"] and meta._texts("ab") == []
    assert meta._offset_text(255) == "0xff" and meta._offset_text("x") == "x" and meta._offset_text(-1) == "-1"
    assert meta._items({"items": [{"a": 1}, 2]}) == [{"a": 1}] and meta._items(None) == []
    assert meta._number(True) is None and meta._number(2) == 2.0
    assert meta._json_safe({"a": [2 ** 64 - 1, -(2 ** 60), 5, None, True, 1.5]}) == {
        "a": ["0xffffffffffffffff", "-0x1000000000000000", 5, None, True, 1.5]}
    agg = meta._Aggregate()
    agg.add("t1", "anomaly", None)
    agg.add("t1", "anomaly", "  ")
    agg.add("t1", "anomaly", "!!!")
    assert agg.findings == {}
    agg.add("t1", "anomaly", "Odd Name", severity="low", confidence=0.2)
    agg.add("t2", "anomaly", "odd-name", detail="later detail", severity="medium", confidence=0.1)
    agg.add("t2", "anomaly", "odd name", severity="info", confidence="high")
    (entry,) = agg.findings.values()
    assert entry == {"kind": "anomaly", "name": "Odd Name", "detail": "later detail", "severity": "medium",
                     "confidence": 0.2, "sources": ["t1", "t2"]}


def test_aggregate_keeps_findings_that_differ_only_in_punctuation():
    agg = meta._Aggregate()
    for ioc in ("ipv4: 1.2.3.45", "ipv4: 12.3.4.5", "domain: pay-pal.com", "domain: paypal.com"):
        agg.add("ioc-harvester.scan", "ioc", ioc)
    for region in ("file offset 0x1 (23 bytes)", "file offset 0x12 (3 bytes)"):
        agg.add("byte-atlas.find_regions", "high_entropy_region", region)
    agg.add("t1", "detection", "\u60aa\u610f")  # a name written only in non-ASCII letters is kept
    agg.add("t2", "detection", "\u60aa\u610f!")
    names = sorted(entry["name"] for entry in agg.findings.values())
    assert names == sorted(["ipv4: 1.2.3.45", "ipv4: 12.3.4.5", "domain: pay-pal.com", "domain: paypal.com",
                            "file offset 0x1 (23 bytes)", "file offset 0x12 (3 bytes)", "\u60aa\u610f"])
    (detection,) = agg.of_kind("detection")
    assert detection["sources"] == ["t1", "t2"]
    agg.add("t3", "toolchain", "UPX")
    agg.add("t4", "toolchain", "upx")  # case still merges across tools
    (toolchain,) = agg.of_kind("toolchain")
    assert toolchain["sources"] == ["t3", "t4"]


def test_format_label_and_packer_wording(tmp_path):
    def loaded(name, data):
        path = tmp_path / name
        path.write_bytes(data)
        return load_binary(str(path), LoadPolicy(allowed_roots=(str(tmp_path.resolve()),)))

    dll = bytearray(build_tiny_pe())
    dll[0x40 + 23] |= 0x20  # IMAGE_FILE_DLL (0x2000): the high byte of the COFF characteristics at e_lfanew + 22
    assert meta._format_label(loaded("lib.dll", bytes(dll))) == "pe data (x86_64, 64-bit, DLL)"
    raw = loaded("blob.bin", b"\x00" * 16)
    assert meta._format_label(raw) == "raw data"
    agg = meta._Aggregate()
    agg.facts["packed"] = {"upx-unpacker.identify_packer": False}
    assert meta._summary_lines(raw, agg, [])[1] == (
        "No UPX packing was detected; other packers are not identified by signature (see the anomalies for signs "
        "of packing).")
    agg.facts["packed"] = {"upx-unpacker.identify_packer": True}
    assert meta._summary_lines(raw, agg, [])[1] == "The file looks packed, but no known packer was identified."
    agg = meta._Aggregate()
    agg.facts["pe_triage"] = {"score": 0, "anomalies": None}
    assert meta._summary_lines(raw, agg, [])[1] == "PE anomaly score 0/100 with 0 anomalies."


def test_probe_arguments_without_a_limit_maximum():
    probe = meta.Probe("pe-triage.scan", "triage", frozenset({"pe"}), meta._x_pe_triage, limit=7)
    spec = define_tool(name="pe-triage.scan", title="Scan", description="Scan.", requirement=RAW_BYTES,
                       input_schema=object_schema({"path": dict(PATH_SCHEMA), "limit": {
                           "type": "integer", "minimum": 1, "description": "Most items."}}, ["path"]),
                       impl=lambda args, ctx: None)
    assert probe.build_arguments(spec, "/a.bin", 50, None) == {"path": "/a.bin", "limit": 7}
    assert probe.applies_to("pe") and not probe.applies_to("elf")


# ---------------------------------------------------------------------------
# orchestrator.run_pipeline
# ---------------------------------------------------------------------------

def role_tool(seen):
    """A raw_bytes tool with a second file argument (like patch-ledger.diff)."""
    def impl(args, ctx):
        other = ctx.load(args["patched_path"])
        seen.append(("patch-ledger.diff", dict(args), ctx.binary))
        seen.append(("patch-ledger.diff:patched", dict(args), other))
        return {"same": other is ctx.binary}

    return define_tool(name="patch-ledger.diff", title="Diff", description="Diff two files.", requirement=RAW_BYTES,
                       input_schema=object_schema({"path": dict(PATH_SCHEMA), "patched_path": dict(PATH_SCHEMA)},
                                                  ["path", "patched_path"]), impl=impl)


@pytest.fixture
def pipeline_registry(config):
    seen = []
    tools = [fake_tool("pe-triage.scan", {"score": 1}, seen, now=True), role_tool(seen), none_tool(),
             fake_tool("go-recover.identify", wait_for_stop, seen, paged=False)]
    return Registry(builtin_tools() + list(meta.TOOLS) + tools, config), seen


def test_pipeline_shares_one_read(pipeline_registry, tiny_pe):
    registry, seen = pipeline_registry
    steps = [
        {"tool": "orchestrator.file_info"},
        {"tool": "pe-triage__scan", "arguments": {"now": 0}},
        {"tool": "patch-ledger.diff", "arguments": {"patched_path": "$binary"}},
        {"tool": "hashforge.compute_hash", "arguments": {"text": "abc"}},
        {"tool": "orchestrator.catalog", "arguments": {"plugin": "orchestrator"}},
    ]
    result = registry.dispatch("orchestrator.run_pipeline", {"binary_path": tiny_pe, "steps": steps})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["binary"] == {"name": "tiny_pe.bin", "path": tiny_pe, "size": 1024, "format": "pe",
                              "sha256": TINY_PE_SHA256}
    assert data["summary"] == {"steps": 5, "ok": 5, "failed": 0, "skipped": 0}
    assert [record["index"] for record in data["steps"]] == [0, 1, 2, 3, 4]
    assert data["steps"][1]["tool"] == "pe-triage__scan" and data["steps"][1]["envelope"]["tool"] == "pe-triage.scan"
    assert data["steps"][2]["envelope"]["data"] == {"same": True}
    assert data["steps"][3]["envelope"]["data"] == {"text": "abc"}  # no path is pushed on tools that take none
    assert len({id(binary) for _, _, binary in seen}) == 1 and len(seen) == 3
    assert result["meta"]["bytes_read"] == 1024 and result["warnings"] == []
    assert data["steps"][0]["envelope"]["data"]["sha256"] == TINY_PE_SHA256


def test_pipeline_isolates_failures(pipeline_registry, tiny_pe):
    registry, _ = pipeline_registry

    def broken(args, ctx):
        raise ValueError("bug")

    registry.add(none_tool("hashforge.identify", impl=broken))
    steps = [
        {"tool": "nope.tool"},
        {"tool": "orchestrator.analyze", "arguments": {"path": tiny_pe}},
        {"tool": "orchestrator__run_pipeline", "arguments": {"steps": []}},
        {"tool": "hashforge.identify"},
        {"tool": "hashforge.compute_hash", "arguments": {"text": 5}},
        {"tool": "orchestrator.file_info", "arguments": {"path": "$binary"}},
        {"tool": "hashforge.compute_hash", "arguments": {"text": "still runs"}},
    ]
    result = registry.dispatch("orchestrator.run_pipeline", {"steps": steps})
    assert result["ok"] is True
    records = result["data"]["steps"]
    assert [record["status"] for record in records] == ["failed"] * 6 + ["ok"]
    assert [record["error"]["code"] for record in records[:6]] == [
        "unknown_tool", "invalid_input", "invalid_input", "internal_error", "invalid_input", "invalid_input"]
    assert "cannot be a pipeline step" in records[1]["error"]["message"] and records[1]["envelope"] is None
    assert "orchestrator.run_pipeline runs other tools" in records[2]["error"]["message"]
    assert records[5]["error"]["message"] == ("step 5: the argument 'path' refers to $binary, but the pipeline has "
                                              "no binary_path")
    assert result["data"]["binary"] is None and result["meta"]["bytes_read"] == 0
    assert result["data"]["summary"] == {"steps": 7, "ok": 1, "failed": 6, "skipped": 0}
    (warning,) = result["warnings"]
    assert warning.startswith("6 steps failed: 0 (nope.tool: unknown_tool), 1 (orchestrator.analyze: invalid_input)")


def test_pipeline_stop_on_error(pipeline_registry):
    registry, _ = pipeline_registry
    steps = [{"tool": "hashforge.compute_hash"}, {"tool": "nope.tool"}, {"tool": "hashforge.compute_hash"},
             {"tool": "orchestrator.status"}]
    result = registry.dispatch("orchestrator.run_pipeline", {"steps": steps, "stop_on_error": True})
    records = result["data"]["steps"]
    assert [record["status"] for record in records] == ["ok", "failed", "skipped", "skipped"]
    assert records[2]["reason"] == "step 1 (nope.tool) failed and stop_on_error is set"
    assert records[2]["envelope"] is None and records[2]["error"] is None


def test_pipeline_step_time_limit(pipeline_registry, tiny_pe):
    registry, _ = pipeline_registry
    steps = [{"tool": "go-recover.identify"}, {"tool": "hashforge.compute_hash", "arguments": {"text": "after"}}]
    result = registry.dispatch("orchestrator.run_pipeline", {"binary_path": tiny_pe, "steps": steps,
                                                             "step_timeout_s": 0.2})
    records = result["data"]["steps"]
    assert records[0]["error"]["message"] == "go-recover.identify did not finish within its time limit of 0.2 s"
    assert records[0]["error"]["code"] == "timeout" and records[1]["status"] == "ok"


def test_pipeline_overall_time_budget(config, tiny_pe, shifted_clock):
    seen = []
    tools = [none_tool(), fake_tool("go-recover.identify", expire_then_wait(shifted_clock), seen, paged=False)]
    registry = Registry(builtin_tools() + list(meta.TOOLS) + tools, config)
    steps = [{"tool": "go-recover.identify"}, {"tool": "hashforge.compute_hash"}, {"tool": "orchestrator.status"}]
    result = registry.dispatch("orchestrator.run_pipeline", {"binary_path": tiny_pe, "steps": steps},
                               deadline=time.monotonic() + 30)
    records = result["data"]["steps"]
    assert [record["status"] for record in records] == ["failed", "skipped", "skipped"]
    assert records[1]["reason"] == "the time budget of the call ran out"
    assert result["meta"]["truncated"] is True
    assert any("the time budget ran out; 2 steps were not run" in item for item in result["warnings"])


def test_pipeline_cancellation(pipeline_registry):
    registry, _ = pipeline_registry

    def cancel(args, ctx):
        ctx.cancel_event.set()
        return None

    registry.add(none_tool("hashforge.identify", impl=cancel))
    result = registry.dispatch("orchestrator.run_pipeline", {"steps": [{"tool": "hashforge.identify"},
                                                                       {"tool": "orchestrator.status"}]})
    assert result["error"]["code"] == "cancelled"


def test_pipeline_compacts_large_results(tiny_pe):
    config = Config(allowed_roots=(FIXTURES_DIR,), include_timing=False, max_response_bytes=64 * 1024)
    big = none_tool("hashforge.identify", impl=lambda args, ctx: {"blob": "z" * 60_000})
    registry = Registry(builtin_tools() + list(meta.TOOLS) + [big], config)
    result = registry.dispatch("orchestrator.run_pipeline", {"steps": [{"tool": "hashforge.identify"}] * 3})
    assert result["ok"] is True, result["error"]
    assert len(to_json(result).encode("utf-8")) <= 64 * 1024
    assert all(record["status"] == "ok" for record in result["data"]["steps"])
    assert any("compacted" in record for record in result["data"]["steps"])
    assert result["meta"]["truncated"] is True


def test_pipeline_compacts_as_it_goes(monkeypatch):
    """The step records kept while the pipeline runs stay near the budget, not steps x the response limit."""
    config = Config(include_timing=False, max_response_bytes=64 * 1024)
    big = none_tool("hashforge.identify", impl=lambda args, ctx: {"blob": "z" * 50_000})
    registry = Registry(builtin_tools() + list(meta.TOOLS) + [big], config)
    kept = []
    held_before_step = []
    real_record, real_dispatch = meta._pipeline_record, meta._dispatch_step

    def recording_record(*args, **kwargs):
        record = real_record(*args, **kwargs)
        kept.append(record)
        return record

    def measuring_dispatch(*args, **kwargs):
        held_before_step.append(sum(meta._size(record) for record in kept))
        return real_dispatch(*args, **kwargs)

    monkeypatch.setattr(meta, "_pipeline_record", recording_record)
    monkeypatch.setattr(meta, "_dispatch_step", measuring_dispatch)
    result = registry.dispatch("orchestrator.run_pipeline", {"steps": [{"tool": "hashforge.identify"}] * 8})
    assert result["ok"] is True, result["error"]
    assert len(held_before_step) == 8
    budget = 64 * 1024 - meta._RESPONSE_HEADROOM
    assert max(held_before_step) <= budget, held_before_step
    steps = result["data"]["steps"]
    assert all(record["status"] == "ok" for record in steps)
    compacted = sum(1 for record in steps if "compacted" in record)
    assert compacted >= 7 and any(f"the results of {compacted} steps were compacted" in item
                                  for item in result["warnings"])
    assert len(to_json(result).encode("utf-8")) <= 64 * 1024 and result["meta"]["truncated"] is True


def test_pipeline_binary_path_problems(pipeline_registry, tiny_pe):
    registry, _ = pipeline_registry
    outside = registry.dispatch("orchestrator.run_pipeline", {"binary_path": "relative.bin",
                                                              "steps": [{"tool": "orchestrator.status"}]})
    assert outside["error"]["code"] == "invalid_path"
    disabled = Registry(builtin_tools() + list(meta.TOOLS), Config(include_timing=False))
    denied = disabled.dispatch("orchestrator.run_pipeline", {"binary_path": tiny_pe,
                                                             "steps": [{"tool": "orchestrator.status"}]})
    assert denied["error"]["code"] == "access_denied"


@pytest.mark.parametrize(
    "arguments",
    [
        {"steps": []},
        {"steps": [{"tool": "orchestrator.status"}] * (meta.MAX_PIPELINE_STEPS + 1)},
        {"steps": [{"tool": "orchestrator.status", "extra": 1}]},
        {"steps": [{"arguments": {}}]},
        {"steps": [{"tool": "orchestrator.status"}], "step_timeout_s": 0},
    ],
)
def test_pipeline_argument_bounds(pipeline_registry, arguments):
    registry, _ = pipeline_registry
    assert registry.dispatch("orchestrator.run_pipeline", arguments)["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------
# the real battery (needs the plugin checkouts)
# ---------------------------------------------------------------------------

BATTERY_PLUGINS = sorted({probe.tool.split(".")[0] for probe in meta.BATTERY})


def test_real_battery_on_the_bundled_pe(plugin_registry, tiny_pe):
    registry = plugin_registry(*BATTERY_PLUGINS)
    result = registry.dispatch("orchestrator.analyze", {"path": tiny_pe, "now": 0})
    assert result["ok"] is True, result["error"]
    report = result["data"]
    failures = {record["tool"]: record["error"] for record in report["steps"] if record["status"] != "ok"}
    assert failures == {} and report["battery"]["ok"] == 18
    assert all(record["envelope"]["meta"]["inputs"][0]["sha256"] == TINY_PE_SHA256 for record in report["steps"])
    assert result["meta"]["bytes_read"] == 1024
    clang = finding(report, "toolchain", "Clang/LLVM")
    assert clang["sources"] == ["pe-triage.scan"]
    assert finding(report, "anomaly", "no_imports")["sources"] == ["pe-triage.scan"]
    summary = report["synthesis"]["summary"]
    assert summary[0].startswith("tiny_pe.bin: PE 64-bit x86_64 exe")
    assert "No UPX packing was detected; other packers are not identified by signature (see the anomalies for signs of packing)." in summary
    assert any(line.startswith("PE anomaly score ") for line in summary)
    again = registry.dispatch("orchestrator.analyze", {"path": tiny_pe, "now": 0})
    assert again == result  # deterministic with timing off and the time pinned


def test_real_battery_on_an_elf_header(plugin_registry, tmp_path):
    registry = plugin_registry(*BATTERY_PLUGINS)
    elf = tmp_path / "header.elf"
    elf.write_bytes(build_elf_header() + bytes(256))
    result = registry.dispatch("orchestrator.analyze", {"path": str(elf)})
    assert result["ok"] is True, result["error"]
    report = result["data"]
    statuses = {record["tool"]: record["status"] for record in report["steps"]}
    assert statuses["pe-triage.scan"] == "not_applicable" and statuses["exception-flow.scan"] == "ok"
    assert report["battery"]["failed"] == 0
    assert report["synthesis"]["summary"][0].startswith("header.elf: ELF 64-bit x86_64")


def test_real_pipeline(plugin_registry, tiny_pe):
    registry = plugin_registry("pe-triage", "ioc-harvester")
    steps = [{"tool": "pe-triage.scan", "arguments": {"now": 0, "limit": 1}}, {"tool": "ioc-harvester.scan"},
             {"tool": "ioc-harvester.find_iocs", "arguments": {"text": "see http://example.com/a and 203.0.113.9"}}]
    result = registry.dispatch("orchestrator.run_pipeline", {"binary_path": tiny_pe, "steps": steps})
    assert result["ok"] is True, result["error"]
    records = result["data"]["steps"]
    assert [record["status"] for record in records] == ["ok", "ok", "ok"], [record["error"] for record in records]
    assert records[0]["envelope"]["data"]["score"] == 30 and records[0]["truncated"] is True
    assert result["meta"]["bytes_read"] == 1024


def test_real_capabilities(plugin_registry):
    registry = plugin_registry(*sorted(plugins.KNOWN_PLUGINS))
    result = registry.dispatch("orchestrator.list_capabilities", {"include_descriptions": False})
    assert result["ok"] is True, result["error"]
    summary = result["data"]["summary"]
    assert summary["tools"] == len(registry.names()) == result["data"]["tools"]["total"]
    assert len(summary["plugins_available"]) == 83 and summary["plugins_unavailable"] == []
    assert summary["by_availability"]["available"] == summary["tools"]
