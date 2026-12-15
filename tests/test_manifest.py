"""Manifest fragments: format validation and exact agreement with the registered adapters."""

from __future__ import annotations

import copy
import json
import os

import pytest

from bn_orchestrator import manifest
from bn_orchestrator.config import Config
from bn_orchestrator.errors import RegistrationError
from bn_orchestrator.manifest import load_fragments, validate_fragment
from bn_orchestrator.plugins import KNOWN_PLUGINS
from bn_orchestrator.registry import discover_adapter_specs

VALID = {
    "manifest_version": 1,
    "plugin_id": "call-paths",
    "package": "call_paths",
    "source": {"repo": "owner/call-paths", "ref": "1.0.0"},
    "tools": [
        {"name": "call-paths.find_paths", "requirement": "bn_analysis", "bn_sources": ["bn_callees"]},
        {"name": "call-paths.classify_image", "requirement": "raw_bytes", "bn_sources": []},
    ],
}


def changed(**updates):
    document = copy.deepcopy(VALID)
    for key, value in updates.items():
        if value is KeyError:
            document.pop(key)
        else:
            document[key] = value
    return document


def test_valid_fragments():
    assert validate_fragment(copy.deepcopy(VALID), "call-paths.json") == VALID
    empty = changed(tools=[], note="Its core only makes sense inside a live Binary Ninja session.")
    assert validate_fragment(empty, "call-paths.json")["tools"] == []


@pytest.mark.parametrize(
    "document, filename, fragment",
    [
        ([], "call-paths.json", "JSON object"),
        (changed(source=KeyError), "call-paths.json", "keys must be"),
        (changed(extra=1), "call-paths.json", "keys must be"),
        (changed(manifest_version=2), "call-paths.json", "manifest_version"),
        (changed(manifest_version=True), "call-paths.json", "manifest_version"),
        (changed(plugin_id="nope"), "nope.json", "unknown plugin id"),
        (changed(plugin_id=["x"]), "call-paths.json", "unknown plugin id"),
        (changed(plugin_id={}), "call-paths.json", "unknown plugin id"),
        (VALID, "pe-triage.json", "must be named call-paths.json"),
        (changed(package="call-paths"), "call-paths.json", "package must be 'call_paths'"),
        (changed(source={"repo": "no-slash", "ref": "1.0"}), "call-paths.json", "source must be"),
        (changed(source={"repo": "a/b", "ref": "bad ref"}), "call-paths.json", "source must be"),
        (changed(source={"repo": "a/b\n", "ref": "1.0.0"}), "call-paths.json", "source must be"),
        (changed(source={"repo": "a/b", "ref": "1.0.0\n"}), "call-paths.json", "source must be"),
        (changed(source={"repo": "a/b"}), "call-paths.json", "source must be"),
        (changed(source=["a/b"]), "call-paths.json", "source must be"),
        (changed(note=5), "call-paths.json", "note must be"),
        (changed(note="n" * 2001), "call-paths.json", "note must be"),
        (changed(tools={}), "call-paths.json", "tools must be a list"),
        (changed(tools=[]), "call-paths.json", "needs a note"),
        (changed(tools=["x"]), "call-paths.json", "must have exactly"),
        (changed(tools=[{"name": "call-paths.x", "requirement": "none"}]), "call-paths.json", "must have exactly"),
        (changed(tools=[{"name": "pe-triage.x", "requirement": "none", "bn_sources": []}]), "call-paths.json",
         "unique 'call-paths.<verb>'"),
        (changed(tools=[VALID["tools"][1], VALID["tools"][1]]), "call-paths.json", "unique"),
        (changed(tools=[{"name": "call-paths.x", "requirement": "bytes", "bn_sources": []}]), "call-paths.json",
         "requirement must be one of"),
        (changed(tools=[{"name": "call-paths.x", "requirement": "none", "bn_sources": "s"}]), "call-paths.json",
         "list of strings"),
        (changed(tools=[{"name": "call-paths.x", "requirement": "none", "bn_sources": ["s"]}]), "call-paths.json",
         "non-empty exactly for bn_analysis"),
        (changed(tools=[{"name": "call-paths.x", "requirement": "bn_analysis", "bn_sources": []}]), "call-paths.json",
         "non-empty exactly for bn_analysis"),
    ],
)
def test_invalid_fragments(document, filename, fragment):
    with pytest.raises(RegistrationError, match=fragment.replace("(", r"\(").replace(".", r"\.")):
        validate_fragment(document, filename)


class _Directory:
    """Minimal stand-in for an importlib.resources Traversable directory."""

    def __init__(self, path):
        self._path = path

    def iterdir(self):
        for name in os.listdir(self._path):
            yield _File(os.path.join(self._path, name))


class _File:
    def __init__(self, path):
        self._path = path
        self.name = os.path.basename(path)

    def read_bytes(self):
        with open(self._path, "rb") as handle:
            return handle.read()


def test_load_fragments_reads_and_validates(tmp_path, monkeypatch):
    (tmp_path / "call-paths.json").write_text(json.dumps(VALID), encoding="utf-8")
    (tmp_path / "README.txt").write_text("ignored", encoding="utf-8")
    monkeypatch.setattr(manifest.resources, "files", lambda name: _Directory(str(tmp_path)))
    assert load_fragments() == [VALID]


@pytest.mark.parametrize(
    "content, fragment",
    [
        (b"{broken", "not valid UTF-8 JSON"),
        (b"\xff\xfe", "not valid UTF-8 JSON"),
        (b" " * (256 * 1024 + 1), "larger than"),
        # Deep nesting under the size cap: json raises RecursionError, which must surface as RegistrationError.
        (b"[" * 200000, "not valid UTF-8 JSON"),
    ],
)
def test_load_fragments_rejects_bad_files(tmp_path, monkeypatch, content, fragment):
    (tmp_path / "call-paths.json").write_bytes(content)
    monkeypatch.setattr(manifest.resources, "files", lambda name: _Directory(str(tmp_path)))
    with pytest.raises(RegistrationError, match=fragment):
        load_fragments()


def test_bundled_fragments_agree_with_the_adapters():
    """Every adapter has a fragment listing exactly its tools; a fragment with tools has an adapter."""
    fragments = {fragment["plugin_id"]: fragment for fragment in load_fragments()}
    specs = discover_adapter_specs()
    by_plugin = {}
    for spec in specs:
        by_plugin.setdefault(spec.plugin, []).append(spec)
    for plugin_id, plugin_specs in by_plugin.items():
        assert plugin_id in fragments, f"adapter for {plugin_id} has no manifest fragment"
        listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragments[plugin_id]["tools"]}
        actual = {(spec.name, spec.requirement, spec.bn_sources) for spec in plugin_specs}
        assert listed == actual, plugin_id
    for plugin_id, fragment in fragments.items():
        assert plugin_id in KNOWN_PLUGINS
        if fragment["tools"]:
            assert plugin_id in by_plugin, f"fragment {plugin_id}.json lists tools but there is no adapter"
        else:
            assert plugin_id not in by_plugin, f"fragment {plugin_id}.json says no tools but an adapter exists"


def test_every_adapter_tool_documents_its_data():
    """The adapter contract makes data_schema mandatory for adapter tools (section 5)."""
    for spec in discover_adapter_specs():
        assert spec.data_schema is not None, f"{spec.name} has no data_schema"
        assert spec.data_schema.get("type") == "object", f"{spec.name}: data must be a JSON object"


def test_manifest_package_data_is_declared():
    with open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "pyproject.toml"), encoding="utf-8") as handle:
        text = handle.read()
    assert '"bn_orchestrator.manifest" = ["*.json"]' in text
    assert Config().file_access == "disabled"  # importing the manifest package never widens access
