"""Shared fixtures.

Every test runs with a clean configuration: ``BN_ORCH_*`` and
``BN_EXTENSIONS_PATH`` variables of the developer's shell are removed (except
the opt-in ``BN_ORCH_REAL_BINARIES``), and the process-wide plugin manager
starts with no search roots, so no test depends on what happens to be
installed.  Tests that need plugins build fake ones with :func:`make_plugin`.
"""

from __future__ import annotations

import json
import os
import sys
import textwrap
from typing import Dict, Iterator, Optional

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry

# Tests import this module as ``conftest`` (``tests/`` is on sys.path) and monkeypatch its settings; under
# ``--import-mode=importlib`` pytest loads it under another name, so make both names the same module.
sys.modules.setdefault("conftest", sys.modules[__name__])

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TESTS_DIR)
FIXTURES_DIR = os.path.join(TESTS_DIR, "fixtures")
TINY_PE = os.path.join(FIXTURES_DIR, "tiny_pe.bin")
_KEEP = frozenset({"BN_ORCH_REAL_BINARIES", "BN_ORCH_REQUIRE_PLUGINS"})

#: Where adapter tests find real plugin checkouts: BN_EXTENSIONS_PATH as the test run was started with
#: (captured before the per-test environment cleaning), then the suite directory around this repository.
PLUGIN_ROOTS = plugins.search_paths_from_env(dict(os.environ))
#: CI sets BN_ORCH_REQUIRE_PLUGINS=1 so that a missing plugin checkout fails adapter tests instead of skipping them.
REQUIRE_PLUGINS = bool(os.environ.get("BN_ORCH_REQUIRE_PLUGINS"))


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for name in list(os.environ):
        if (name.startswith("BN_ORCH_") and name not in _KEEP) or name == plugins.ENV_EXTENSIONS_PATH:
            monkeypatch.delenv(name, raising=False)
    plugins.configure(())
    yield
    plugins.configure(())


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def tiny_pe() -> str:
    return TINY_PE


@pytest.fixture
def config(tmp_path) -> Config:
    """File access restricted to the fixtures and the test's temporary directory; no timing (reproducible)."""
    return Config(allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)


@pytest.fixture
def registry(config: Config) -> Registry:
    return Registry.discover(config)


@pytest.fixture
def plugin_registry(tmp_path):
    """Factory for adapter tests: ``plugin_registry("pe-triage", ...)`` -> a registry whose plugin roots hold them.

    A missing plugin checkout skips the test -- or fails it when BN_ORCH_REQUIRE_PLUGINS is set (CI).  File
    access is restricted to the fixtures and the test's temporary directory; timing is off.
    """

    def build(*plugin_ids: str, **overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        missing = [plugin_id for plugin_id in plugin_ids if manager.package_dir(plugin_id) is None]
        if missing:
            message = f"plugin checkout not found: {', '.join(missing)} (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
        settings.update(overrides)
        return Registry.discover(Config(**settings))

    return build


def write_text(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(textwrap.dedent(text).lstrip("\n"))


def make_plugin(
    root: str,
    plugin_id: str = "pe-triage",
    *,
    core: Optional[Dict[str, str]] = None,
    init: str = '__version__ = "9.8.7"\n',
    manifest: Optional[object] = None,
) -> str:
    """Create ``<root>/<plugin_id>/<pkg>/core`` with the given module sources; return the package dir."""
    pkg = plugins.KNOWN_PLUGINS[plugin_id]
    package_dir = os.path.join(root, plugin_id, pkg)
    files = core if core is not None else {"__init__.py": "VALUE = 42\n"}
    for name, source in files.items():
        write_text(os.path.join(package_dir, "core", name), source)
    write_text(os.path.join(package_dir, "__init__.py"), init)
    if manifest is not None:
        with open(os.path.join(root, plugin_id, "plugin.json"), "w", encoding="utf-8", newline="\n") as handle:
            if isinstance(manifest, str):
                handle.write(manifest)
            else:
                json.dump(manifest, handle)
    return package_dir
