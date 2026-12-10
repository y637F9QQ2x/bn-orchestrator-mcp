"""The shared fixtures adapter tests rely on."""

from __future__ import annotations

import pytest

import conftest
from bn_orchestrator import plugins
from conftest import make_plugin
from fixtures.builders import build_tiny_pe


def test_plugin_registry_finds_the_plugins(plugin_registry, tmp_path, monkeypatch):
    root = tmp_path / "suite"
    make_plugin(str(root), "pe-triage")
    monkeypatch.setattr(conftest, "PLUGIN_ROOTS", (str(root),))
    registry = plugin_registry("pe-triage", max_concurrency=2)
    assert registry.config.extension_paths == (str(root),)
    assert registry.config.max_concurrency == 2 and registry.config.include_timing is False
    assert registry.config.file_access == "restricted"
    assert plugins.import_core("pe-triage", "pe_triage").VALUE == 42


def test_plugin_registry_skips_without_the_plugin(plugin_registry, tmp_path, monkeypatch):
    monkeypatch.setattr(conftest, "PLUGIN_ROOTS", (str(tmp_path),))
    monkeypatch.setattr(conftest, "REQUIRE_PLUGINS", False)
    with pytest.raises(pytest.skip.Exception, match="plugin checkout not found: go-recover"):
        plugin_registry("go-recover")


def test_plugin_registry_fails_when_plugins_are_required(plugin_registry, tmp_path, monkeypatch):
    monkeypatch.setattr(conftest, "PLUGIN_ROOTS", (str(tmp_path),))
    monkeypatch.setattr(conftest, "REQUIRE_PLUGINS", True)
    with pytest.raises(pytest.fail.Exception, match="plugin checkout not found: go-recover"):
        plugin_registry("go-recover")


def test_bundled_pe_matches_its_builder(tiny_pe):
    with open(tiny_pe, "rb") as handle:
        assert handle.read() == build_tiny_pe()
