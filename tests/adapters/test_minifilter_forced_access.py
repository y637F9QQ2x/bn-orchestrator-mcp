"""minifilter-forced-access adapter tests (need a minifilter-forced-access checkout: see the plugin_registry fixture).

Both tools are bn_analysis: every input is the re-open call-site data a caller reads from Binary Ninja,
built here. The core turns it into forced-access-check omission findings; the adapter curates and pages them.
"""

from __future__ import annotations

import json
import os
import time

from bn_orchestrator import plugins
from bn_orchestrator.adapters import minifilter_forced_access as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, StrictValidator, ToolSpec

SCAN = "minifilter-forced-access.scan"
SITES = "minifilter-forced-access.list_sites"
TOOLS = (SCAN, SITES)
MANIFEST = os.path.join(os.path.dirname(adapter.__file__), os.pardir, "manifest", "minifilter-forced-access.json")


def site(addr, api, *, operation_flags=None, attributes=None, flag_args=None, function=None,
         name_origin=None, flags_resolved=None, attributes_resolved=None):
    entry = {"addr": addr, "api": api}
    if operation_flags is not None:
        entry["operation_flags"] = operation_flags
    if attributes is not None:
        entry["attributes"] = attributes
    if flag_args is not None:
        entry["flag_args"] = flag_args
    if function is not None:
        entry["function"] = function
    if name_origin is not None:
        entry["name_origin"] = name_origin
    if flags_resolved is not None:
        entry["flags_resolved"] = flags_resolved
    if attributes_resolved is not None:
        entry["attributes_resolved"] = attributes_resolved
    return entry


# Five sites: one high, one protected (info, not an omission), one low internal, one medium, one pooled low.
HIGH = site("0x1000", "IoCreateFileEx", operation_flags=[0], attributes=[0], name_origin="irp_create",
            function="FsPreCreate")
PROTECTED = site("0x1001", "FltCreateFileEx", operation_flags=[1], attributes=[0], name_origin="internal")
LOW = site("0x1002", "FltCreateFileEx2", operation_flags=[0], attributes=[0], name_origin="internal")
MEDIUM = site("0x1003", "IoCreateFileEx", operation_flags=[0], attributes=[0], name_origin="fsctl",
              flags_resolved=False)
POOLED = site("0x1004", "IoCreateFileEx", flag_args=[0], name_origin="unknown")

ALL_SITES = [HIGH, PROTECTED, LOW, MEDIUM, POOLED]


def analysis(sites=None, **extra):
    built = {"create_sites": ALL_SITES if sites is None else sites}
    built.update(extra)
    return built


def dispatch(plugin_registry, name=SCAN, analysis_data=None, **arguments):
    arguments["analysis"] = analysis() if analysis_data is None else analysis_data
    return plugin_registry("minifilter-forced-access").dispatch(name, arguments)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


# ----------------------------------------------------------------- scan: happy path


def test_scan_reports_ranked_omissions(plugin_registry):
    data = ok(dispatch(plugin_registry))
    assert data["site_count"] == 5 and data["omission_count"] == 4
    assert data["severity_counts"] == {"high": 1, "medium": 1, "low": 2}
    rows = data["omissions"]["items"]
    assert [(row["address"], row["severity"]) for row in rows] == [
        ("0x1000", "high"), ("0x1003", "medium"), ("0x1002", "low"), ("0x1004", "low")]
    high = rows[0]
    assert high["api"] == "IoCreateFileEx" and high["function"] == "FsPreCreate"
    assert high["name_origin"] == "irp_create" and high["attacker_influenced"] is True
    assert high["io_force_access_check"] is False and high["obj_force_access_check"] is False
    assert high["omits_both"] is True and "CVE-2020-17136" in high["rationale"]
    assert rows[1]["function"] is None  # empty label becomes null
    assert data["filter_name"] is None and data["registered_minifilter"] is None
    assert result_meta(dispatch(plugin_registry))["analysis_source"] == "caller_supplied"


def result_meta(result):
    return result["meta"]


def test_scan_excludes_protected_sites(plugin_registry):
    data = ok(dispatch(plugin_registry, analysis_data=analysis([PROTECTED])))
    assert data["site_count"] == 1 and data["omission_count"] == 0
    assert data["omissions"]["items"] == [] and data["severity_counts"] == {}
    assert any("sets a forced-access-check control" in warning for warning in
               dispatch(plugin_registry, analysis_data=analysis([PROTECTED]))["warnings"])


def test_scan_pages_the_omissions(plugin_registry):
    result = dispatch(plugin_registry, limit=1)
    page = result["data"]["omissions"]
    assert page["returned"] == 1 and page["total"] == 4 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


def test_scan_forwards_core_warnings(plugin_registry):
    data_in = analysis([HIGH], filter_name="cldflt.sys", registered_minifilter=False)
    result = dispatch(plugin_registry, analysis_data=data_in)
    data = ok(result)
    assert data["filter_name"] == "cldflt.sys" and data["registered_minifilter"] is False
    assert any("not a registered mini-filter" in warning for warning in result["warnings"])


def test_scan_empty_input_is_honest(plugin_registry):
    result = dispatch(plugin_registry, analysis_data=analysis([]))
    data = ok(result)
    assert data["site_count"] == 0 and data["omission_count"] == 0 and data["omissions"]["items"] == []
    assert any("nothing was analysed" in warning for warning in result["warnings"])


# ----------------------------------------------------------------- list_sites


def test_list_sites_enumerates_every_reopen(plugin_registry):
    data = ok(dispatch(plugin_registry, name=SITES))
    rows = data["sites"]["items"]
    assert [row["address"] for row in rows] == ["0x1000", "0x1001", "0x1002", "0x1003", "0x1004"]
    protected = next(row for row in rows if row["address"] == "0x1001")
    assert protected["io_force_access_check"] is True and protected["omits_both"] is False
    assert protected["severity"] == "info"
    pooled = next(row for row in rows if row["address"] == "0x1004")
    assert pooled["flags_resolved"] is False and pooled["attributes_resolved"] is False
    assert data["site_count"] == 5 and data["omission_count"] == 4


def test_list_sites_pages_and_is_honest_when_empty(plugin_registry):
    result = dispatch(plugin_registry, name=SITES, analysis_data=analysis([]))
    assert ok(result)["sites"]["items"] == []
    assert any("nothing to list" in warning for warning in result["warnings"])
    paged = dispatch(plugin_registry, name=SITES, limit=2)
    assert paged["data"]["sites"]["returned"] == 2 and paged["meta"]["truncated"] is True


# ----------------------------------------------------------------- schema-level input errors


def test_wrongly_shaped_analysis_is_rejected_by_the_schema(plugin_registry):
    registry = plugin_registry("minifilter-forced-access")
    cases = [
        ({"analysis": "not an object"}, "$.analysis"),
        ({"analysis": {}}, "$.analysis"),  # create_sites required
        ({"analysis": {"create_sites": [{"api": "IoCreateFileEx"}]}}, "$.analysis.create_sites[0]"),  # addr required
        ({"analysis": {"create_sites": [], "smuggled": 1}}, "$.analysis"),
        ({"analysis": {"create_sites": [site("0xZZ", "IoCreateFileEx")]}}, "$.analysis.create_sites[0].addr"),
        ({"analysis": {"create_sites": [site("0x1", "IoCreateFileEx", name_origin="sideways")]}},
         "$.analysis.create_sites[0].name_origin"),
        ({"analysis": {"create_sites": []}, "path": "C:/x.exe"}, "$"),
    ]
    for arguments, location in cases:
        result = registry.dispatch(SCAN, arguments)
        assert result["error"]["code"] == "invalid_input", arguments
        assert location in result["error"]["message"], (arguments, result["error"]["message"])


def test_out_of_range_integer_addr_is_an_input_error(plugin_registry):
    result = dispatch(plugin_registry, analysis_data={"create_sites": [{"addr": 10 ** 30, "api": "IoCreateFileEx"}]})
    assert result["error"]["code"] == "invalid_input" and "$.analysis.create_sites[0].addr" in result["error"]["message"]


# ----------------------------------------------------------------- contract: specs, manifest, absence


def test_tool_specs_are_valid():
    assert [spec.name for spec in adapter.TOOLS] == list(TOOLS)
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.requirement == BN_ANALYSIS
        assert spec.plugin == "minifilter-forced-access" and len(spec.name) <= 40
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object" and "path" not in spec.input_schema["properties"]
        assert "analysis" in spec.input_schema["required"] and 1 <= len(spec.bn_sources) <= 16


def test_manifest_matches_the_adapter():
    with open(MANIFEST, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    document = json.loads(raw.decode("utf-8"))
    assert document["plugin_id"] == adapter.PLUGIN_ID and document["package"] == adapter.PACKAGE
    assert document["source"] == {"repo": "y637F9QQ2x/minifilter-forced-access", "ref": "main"}
    assert "local-only, unpublished" in document["note"]
    assert document["tools"] == [
        {"name": spec.name, "requirement": spec.requirement, "bn_sources": list(spec.bn_sources)}
        for spec in adapter.TOOLS
    ]


def test_missing_plugin_still_lists_the_tools(registry):
    for name in TOOLS:
        assert registry.get(name) is not None
    result = registry.dispatch(SCAN, {"analysis": {"create_sites": []}})
    assert result["error"]["code"] == "plugin_unavailable"


def test_the_core_is_imported_lazily(monkeypatch, plugin_registry):
    registry = plugin_registry("minifilter-forced-access")
    calls = []
    real = plugins.import_core

    def spy(plugin_id, pkg, module=""):
        calls.append((plugin_id, pkg, module))
        return real(plugin_id, pkg, module)

    monkeypatch.setattr(plugins, "import_core", spy)
    assert registry.dispatch(SCAN, {"analysis": {"create_sites": []}})["ok"] is True
    assert {call[:2] for call in calls} == {("minifilter-forced-access", "minifilter_forced_access")}
    assert {call[2] for call in calls} == {"", "errors"}


def test_an_expired_deadline_is_a_timeout(plugin_registry):
    result = plugin_registry("minifilter-forced-access").dispatch(
        SCAN, {"analysis": analysis()}, deadline=time.monotonic() - 1)
    assert result["error"]["code"] == "timeout"


# ----------------------------------------------------------------- core-error translation (stand-in core)


def with_stand_in(monkeypatch, analyze):
    """Replace the core's analyze to reach the adapter's error-translation branches deterministically."""
    real_errors = plugins.import_core("minifilter-forced-access", "minifilter_forced_access", "errors")

    class StandIn:
        pass

    def fake(plugin_id, pkg, module=""):
        if module == "errors":
            return real_errors
        core = StandIn()
        core.analyze = analyze
        return core

    monkeypatch.setattr(plugins, "import_core", fake)
    return real_errors


def test_core_limit_error_becomes_limit_exceeded(plugin_registry, monkeypatch):
    registry = plugin_registry("minifilter-forced-access")

    def analyze(data):
        raise errors.LimitError("too many flag values", "create_sites")

    errors = with_stand_in(monkeypatch, analyze)
    result = registry.dispatch(SCAN, {"analysis": {"create_sites": []}})
    assert result["error"]["code"] == "limit_exceeded" and "hard cap" in result["error"]["message"]


def test_core_parse_error_becomes_invalid_input(plugin_registry, monkeypatch):
    registry = plugin_registry("minifilter-forced-access")

    def analyze(data):
        raise errors.ParseError("implausible value", "create_sites[0].addr")

    errors = with_stand_in(monkeypatch, analyze)
    result = registry.dispatch(SITES, {"analysis": {"create_sites": []}})
    assert result["error"]["code"] == "invalid_input" and "malformed" in result["error"]["message"]
