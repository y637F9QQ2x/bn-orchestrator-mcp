"""registry-reglink-deputy adapter tests (need a registry-reglink-deputy checkout: see PLUGIN_ROOTS).

The plugin core composes Binary Ninja facts (per registry key-open site: the open API, the subpath backward
slice, the open-link flag value and the forward-reach to a handle use) into a per-site REG_LINK
confused-deputy verdict; it reads no file, so the single tool is bn_analysis. Every input here is synthetic
and built in the test. The registry is built from this adapter's own tools (not ``Registry.discover``), so
these tests do not depend on which other adapters exist.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import registry_reglink_deputy as rrd
from bn_orchestrator.adapters.base import StrictValidator
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import PLUGIN_ROOTS, REQUIRE_PLUGINS

SCAN = "registry-reglink-deputy.scan"

# ---------------------------------------------------------------------------
# synthetic key-open sites
# ---------------------------------------------------------------------------

#: Six sites, one per non-redundant verdict: a clear deputy, a constant name, a link-aware open, a
#: caller-influenced open with no privileged use, a caller-influenced open whose flag is unresolved, and a
#: site with no API/address/influence at all (exercises the null output fields and the no-deputy verdict).
SITES: Dict[str, Any] = {
    "module": "driver.sys",
    "sites": [
        {"api": "RegOpenKeyExW", "function": "OpenConfig", "address": "0x401000",
         "influence": "caller-influenced", "open_link": "omitted",
         "forward_reach": [{"name": "RegSetValueExW", "kind": "write"}, {"name": "RegCloseKey"}]},
        {"api": "RegOpenKeyExW", "function": "OpenFixed", "address": 4198416,
         "subpath": "constant \\Registry\\Machine\\Software", "open_link": "omitted",
         "forward_reach": [{"name": "RegQueryValueExW"}]},
        {"api": "NtOpenKey", "influence": "caller", "open_link": 256,
         "forward_reach": [{"name": "NtSetValueKey"}]},
        {"api": "RegOpenKeyExW", "influence": "caller", "open_link": "omitted",
         "forward_reach": [{"name": "RegCloseKey", "kind": "other"}]},
        {"api": "RegCreateKeyExW", "influence": "attacker-controlled",
         "forward_reach": [{"name": "RegSetValueExW", "kind": "write"}]},
        {"forward_reach": [{"name": "RegQueryValueExW"}]},
    ],
}


# ---------------------------------------------------------------------------
# stand-in core for the branches schema-valid input cannot reach
# ---------------------------------------------------------------------------

class FakeParseError(Exception):
    """Stands in for the core's ParseError on the branches schema-valid input cannot reach."""


class FakeEnum:
    def __init__(self, value: str) -> None:
        self.value = value


class FakeReport:
    def __init__(self, *, rows=(), module="", warnings=(), truncated=False, sites_seen=0) -> None:
        self.rows = list(rows)
        self.module = module
        self.warnings = list(warnings)
        self.truncated = truncated
        self.sites_seen = sites_seen


class StandInCore:
    """Replaces the plugin core so the adapter's error and truncation branches run deterministically.

    The adapter imports the core package and uses ``analyze_sites``, ``Limits``, ``Verdict`` and
    ``ParseError``; this one object provides all four.
    """

    def __init__(self, *, report=None, raises=None) -> None:
        self.ParseError = FakeParseError
        self.Verdict = [FakeEnum(value) for value in rrd.VERDICTS]
        self._report = report
        self._raises = raises

    @staticmethod
    def Limits(**kwargs):  # noqa: N802 - mirrors the core's dataclass name; the value is only passed through
        return kwargs

    def analyze_sites(self, data, *, limits, treat_unknown_as_omitted, should_cancel):
        if self._raises is not None:
            raise self._raises
        return self._report


# ---------------------------------------------------------------------------
# registries and helpers
# ---------------------------------------------------------------------------

@pytest.fixture
def reg():
    """A registry of this adapter's tools whose plugin roots hold the checkout (skips without it; fails on CI)."""
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir(rrd.PLUGIN_ID) is None:
        message = "plugin checkout not found: registry-reglink-deputy (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)
    plugins.configure(PLUGIN_ROOTS)
    return Registry(rrd.TOOLS, Config(extension_paths=PLUGIN_ROOTS, include_timing=False))


def standin(monkeypatch, **kwargs) -> Registry:
    """A registry whose core import returns a StandInCore, so no real checkout is needed."""
    monkeypatch.setattr(plugins, "import_core", lambda plugin_id, pkg, module="": StandInCore(**kwargs))
    return Registry(rrd.TOOLS, Config(include_timing=False))


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code_of(result) -> str:
    assert result["ok"] is False, result["data"]
    return result["error"]["code"]


def scan(reg, **arguments):
    arguments.setdefault("analysis", SITES)
    return reg.dispatch(SCAN, arguments)


# ---------------------------------------------------------------------------
# tool specification and manifest
# ---------------------------------------------------------------------------

def test_tool_spec_is_valid():
    assert [spec.name for spec in rrd.TOOLS] == [SCAN]
    spec = rrd.TOOLS[0]
    assert spec.requirement == "bn_analysis" and spec.bn_sources and len(spec.name) <= 63
    StrictValidator.check_schema(spec.input_schema)
    StrictValidator.check_schema(spec.data_schema)
    assert spec.data_schema["type"] == "object" and spec.data_schema["required"]
    assert spec.input_schema["additionalProperties"] is False
    analysis = spec.input_schema["properties"]["analysis"]
    assert analysis["additionalProperties"] is False and analysis["properties"]
    for field in analysis["properties"].values():
        assert field["description"]


def test_manifest_fragment_matches_the_tools():
    path = os.path.join(os.path.dirname(rrd.__file__), "..", "manifest", "registry-reglink-deputy.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = json.loads(raw.decode("utf-8"))
    assert fragment["plugin_id"] == "registry-reglink-deputy"
    assert fragment["package"] == "registry_reglink_deputy"
    assert fragment["source"] == {"repo": "y637F9QQ2x/registry-reglink-deputy", "ref": "1.0.1"}
    assert "Released on GitHub at the 1.0.0 tag" in fragment["note"] and "BN_EXTENSIONS_PATH" in fragment["note"]
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in rrd.TOOLS}


def test_missing_plugin_still_lists_the_tool():
    registry = Registry(rrd.TOOLS, Config(include_timing=False))
    assert registry.get(SCAN) is not None
    assert code_of(registry.dispatch(SCAN, {"analysis": {"sites": []}})) == "plugin_unavailable"


# ---------------------------------------------------------------------------
# registry-reglink-deputy.scan (real core)
# ---------------------------------------------------------------------------

def test_scan_flags_the_reglink_deputy(reg):
    data = ok(scan(reg))
    assert data["module"] == "driver.sys"
    assert data["sites_seen"] == 6 and data["sites_analyzed"] == 6
    rows = {row["index"]: row for row in data["rows"]["items"]}
    deputy = rows[0]
    assert deputy["verdict"] == "reglink-deputy" and deputy["is_deputy"] is True and deputy["score"] == 90
    assert deputy["family"] == "reg" and deputy["influence"] == "caller"
    assert deputy["open_link"] == "omitted" and deputy["effective_open_link"] == "omitted"
    assert deputy["address"] == "0x401000" and deputy["function"] == "OpenConfig" and deputy["api"]
    assert deputy["write_uses"] == ["RegSetValueExW"] and deputy["read_uses"] == []
    assert {use["name"] for use in deputy["uses"]} == {"RegSetValueExW", "RegCloseKey"}
    assert any("attacker-planted" in reason for reason in deputy["reasons"])
    assert result_meta(scan(reg))["analysis_source"] == "caller_supplied"


def result_meta(result):
    return result["meta"]


def test_scan_counts_and_deputy_indices(reg):
    data = ok(scan(reg))
    verdicts = {row["index"]: row["verdict"] for row in data["rows"]["items"]}
    assert verdicts == {
        0: "reglink-deputy",
        1: "not-influenced",
        2: "link-aware",
        3: "no-privileged-use",
        4: "flag-unresolved",
        5: "no-deputy",
    }
    assert data["counts"]["reglink-deputy"] == 1 and data["counts"]["flag-unresolved"] == 1
    assert data["counts"]["likely-deputy"] == 0
    assert sum(data["counts"].values()) == 6
    assert data["deputy_count"] == 2 and data["deputy_sites"] == [0, 4]


def test_scan_renders_null_fields_for_a_bare_site(reg):
    bare = next(row for row in ok(scan(reg))["rows"]["items"] if row["index"] == 5)
    assert bare["function"] is None and bare["address"] is None and bare["api"] is None
    assert bare["subpath"] is None and bare["influence"] == "unknown" and bare["verdict"] == "no-deputy"


def test_scan_conservative_promotes_an_unresolved_flag(reg):
    default = ok(scan(reg))
    conservative = ok(scan(reg, conservative=True))
    site4_default = next(row for row in default["rows"]["items"] if row["index"] == 4)
    site4_conservative = next(row for row in conservative["rows"]["items"] if row["index"] == 4)
    assert site4_default["verdict"] == "flag-unresolved"
    assert site4_conservative["verdict"] == "reglink-deputy"
    assert site4_conservative["effective_open_link"] == "omitted"
    assert conservative["deputy_count"] >= default["deputy_count"]


def test_scan_empty_analysis_is_clean_with_a_warning(reg):
    result = scan(reg, analysis={"sites": []})
    data = ok(result)
    assert data["sites_seen"] == 0 and data["sites_analyzed"] == 0 and data["deputy_sites"] == []
    assert all(value == 0 for value in data["counts"].values())
    assert data["rows"]["items"] == []
    assert data["module"] is None
    assert any("no registry key-open sites" in warning for warning in result["warnings"])


def test_scan_pages_the_rows(reg):
    result = scan(reg, limit=1)
    page = ok(result)["rows"]
    assert page["returned"] == 1 and page["total"] == 6 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True


# ---------------------------------------------------------------------------
# input validation
# ---------------------------------------------------------------------------

def test_scan_rejects_undeclared_analysis_fields(reg):
    result = scan(reg, analysis={"sites": [], "bogus": 1})
    assert code_of(result) == "invalid_input" and "$.analysis" in result["error"]["message"]


def test_scan_rejects_an_oversized_site_list():
    registry = Registry(rrd.TOOLS, Config(include_timing=False))
    result = registry.dispatch(SCAN, {"analysis": {"sites": [{}] * (rrd.MAX_SITES + 1)}})
    assert code_of(result) == "invalid_input"


# ---------------------------------------------------------------------------
# error and truncation branches (stand-in core)
# ---------------------------------------------------------------------------

def test_core_parse_error_becomes_invalid_input(monkeypatch):
    registry = standin(monkeypatch, raises=FakeParseError("api must be text (at site 0)"))
    result = registry.dispatch(SCAN, {"analysis": {"sites": [{"api": "RegOpenKeyExW"}]}})
    assert code_of(result) == "invalid_input"
    assert "the supplied registry key-open data is malformed" in result["error"]["message"]
    assert "api must be text" in result["error"]["message"]


def test_core_truncation_is_surfaced(monkeypatch):
    report = FakeReport(rows=[], module="big.sys", warnings=["input lists at least 5000 sites; only the first "
                                                             "4096 were analyzed"], truncated=True, sites_seen=5000)
    registry = standin(monkeypatch, report=report)
    result = registry.dispatch(SCAN, {"analysis": {"sites": []}})
    data = ok(result)
    assert data["sites_seen"] == 5000 and data["sites_analyzed"] == 0 and data["module"] == "big.sys"
    assert all(value == 0 for value in data["counts"].values())
    assert result["meta"]["truncated"] is True
    assert any("at least 5000" in warning for warning in result["warnings"])
    assert any("larger than this tool analyzes" in warning for warning in result["warnings"])


def test_scan_deadline_becomes_a_timeout(reg):
    result = reg.dispatch(SCAN, {"analysis": SITES}, deadline=time.monotonic() - 1)
    assert code_of(result) == "timeout"
