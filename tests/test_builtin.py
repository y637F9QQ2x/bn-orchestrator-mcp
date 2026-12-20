"""The built-in orchestrator.* tools."""

from __future__ import annotations

import hashlib
import threading

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters.base import NONE, define_tool, object_schema
from bn_orchestrator.builtin import CATALOG, FILE_INFO, STATUS, builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, make_plugin
from fixtures.builders import TINY_PE_SHA256


def plugin_tool(name):
    return define_tool(name=name, title="T", description="A plugin tool.", requirement=NONE,
                       input_schema=object_schema({}), impl=lambda args, ctx: None)


def test_builtin_order_and_namespace():
    assert [spec.name for spec in builtin_tools()] == ["orchestrator.status", "orchestrator.catalog", "orchestrator.file_info"]
    assert all(spec.plugin == "orchestrator" for spec in builtin_tools())
    assert STATUS.data_schema and CATALOG.data_schema and FILE_INFO.data_schema


def test_status_with_plugins(tmp_path):
    make_plugin(str(tmp_path), "pe-triage", manifest={"name": "PE Anomaly Triage", "version": "1.1.0"})
    make_plugin(str(tmp_path), "go-recover", core={"__init__.py": "raise ImportError('broken on purpose')\n"})
    config = Config(extension_paths=(str(tmp_path),), include_timing=False)
    registry = Registry(builtin_tools() + [plugin_tool("pe-triage.scan"), plugin_tool("go-recover.recover")], config)
    plugins.configure(config.extension_paths)

    result = registry.dispatch("orchestrator.status", {})
    assert result["ok"] is True, result["error"]
    data = result["data"]
    assert data["server"]["name"] == "bn-orchestrator-mcp"
    assert data["config"]["file_access"] == "disabled"
    assert data["plugin_search_paths"] == [str(tmp_path)]
    assert data["tools"] == {"total": 5, "by_requirement": {"raw_bytes": 1, "bn_analysis": 0, "none": 4}}
    rows = {row["plugin_id"]: row for row in data["plugins"]}
    assert len(rows) == 64
    assert rows["pe-triage"]["state"] == "available" and rows["pe-triage"]["tools"] == ["pe-triage.scan"]
    assert rows["pe-triage"]["name"] == "PE Anomaly Triage" and rows["pe-triage"]["version"] == "1.1.0"
    assert rows["go-recover"]["state"] == "unavailable" and "broken on purpose" in rows["go-recover"]["reason"]
    assert rows["xref-inspector"]["state"] == "unavailable" and rows["xref-inspector"]["tools"] == []
    assert data["plugin_summary"] == {"available": 1, "unavailable": 63, "not_probed": 0}
    assert any("go-recover" in item and "plugin_unavailable" in item for item in result["warnings"])
    assert any("file access is disabled" in item for item in result["warnings"])


def test_status_without_probing(tmp_path):
    make_plugin(str(tmp_path), "pe-triage")
    config = Config(extension_paths=(str(tmp_path),), allow_any_path=True, include_timing=False)
    registry = Registry(builtin_tools(), config)
    plugins.configure(config.extension_paths)
    result = registry.dispatch("orchestrator.status", {"probe_plugins": False})
    rows = {row["plugin_id"]: row for row in result["data"]["plugins"]}
    assert rows["pe-triage"]["state"] == "not_probed"
    assert result["data"]["plugin_summary"]["not_probed"] == 1
    assert not any("file access" in item for item in result["warnings"])


def test_status_stops_probing_once_cancelled(tmp_path, monkeypatch):
    config = Config(extension_paths=(str(tmp_path),), include_timing=False)
    registry = Registry(builtin_tools(), config)
    plugins.configure(config.extension_paths)
    manager = plugins.default_manager()
    original = manager.status
    cancel = threading.Event()
    calls = []

    def counting_status(plugin_id, *, probe=True):
        calls.append(plugin_id)
        if len(calls) == 2:
            cancel.set()  # the client cancels while the second plugin is probed
        return original(plugin_id, probe=False)

    monkeypatch.setattr(manager, "status", counting_status)
    result = registry.dispatch("orchestrator.status", {"probe_plugins": True}, cancel_event=cancel)
    assert result["ok"] is False and result["error"]["code"] == "cancelled"
    assert len(calls) == 2  # no further plugin core is probed after the cancellation


def test_catalog(registry):
    full = registry.dispatch("orchestrator.catalog", {})
    assert full["ok"] is True
    data = full["data"]
    assert set(data["requirements"]) == {"raw_bytes", "bn_analysis", "none"}
    rows = {row["name"]: row for row in data["tools"]}
    assert data["count"] == len(rows) >= 3
    assert rows["orchestrator.file_info"] == {
        "name": "orchestrator.file_info",
        "exposed_name": "orchestrator.file_info",
        "title": "Identify a file",
        "plugin": "orchestrator",
        "requirement": "raw_bytes",
        "bn_sources": [],
        "required_arguments": ["path"],
        "optional_arguments": [],
    }
    assert rows["orchestrator.status"]["optional_arguments"] == ["probe_plugins"]
    raw = registry.dispatch("orchestrator.catalog", {"requirement": "raw_bytes"})
    assert {row["requirement"] for row in raw["data"]["tools"]} == {"raw_bytes"}
    none = registry.dispatch("orchestrator.catalog", {"plugin": "orchestrator", "requirement": "none"})
    # the built-in tools plus the orchestration meta-tools that need only their arguments
    assert {row["name"] for row in none["data"]["tools"]} == {
        "orchestrator.status", "orchestrator.catalog", "orchestrator.list_capabilities", "orchestrator.run_pipeline",
    }
    builtins_only = Registry(builtin_tools(), registry.config)  # independent of the adapters that exist
    assert builtins_only.dispatch("orchestrator.catalog", {"plugin": "pe-triage"})["data"]["count"] == 0
    assert registry.dispatch("orchestrator.catalog", {"requirement": "bytes"})["error"]["code"] == "invalid_input"


def test_catalog_shows_the_exposed_names():
    registry = Registry(builtin_tools(), Config(tool_name_style="underscore", include_timing=False))
    rows = registry.dispatch("orchestrator.catalog", {})["data"]["tools"]
    assert {row["exposed_name"] for row in rows} == {"orchestrator__status", "orchestrator__catalog", "orchestrator__file_info"}


def test_file_info(registry, tiny_pe):
    result = registry.dispatch("orchestrator.file_info", {"path": tiny_pe})
    assert result["ok"] is True
    with open(tiny_pe, "rb") as handle:
        data = handle.read()
    assert result["data"] == {
        "name": "tiny_pe.bin",
        "path": tiny_pe,
        "size": 1024,
        "format": "pe",
        "format_details": {"machine": "x86_64", "sections": 1, "dll": False, "bits": 64},
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        "sha256": TINY_PE_SHA256,
    }
    assert result["meta"]["bytes_read"] == 1024
    assert result["meta"]["inputs"] == [
        {"path": tiny_pe, "name": "tiny_pe.bin", "size": 1024, "format": "pe", "sha256": TINY_PE_SHA256}
    ]


@pytest.mark.parametrize(
    "arguments, code",
    [({}, "invalid_input"), ({"path": "relative.bin"}, "invalid_path"), ({"path": FIXTURES_DIR}, "invalid_path")],
)
def test_file_info_errors(registry, arguments, code):
    assert registry.dispatch("orchestrator.file_info", arguments)["error"]["code"] == code


def test_builtins_need_the_registry():
    for spec in (STATUS, CATALOG):
        result = spec.handler({})
        assert result["error"]["code"] == "internal_error"
        assert "through the tool registry" in result["error"]["message"]
