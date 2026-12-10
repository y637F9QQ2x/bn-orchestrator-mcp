"""The real plugin cores of a local suite checkout import through the orchestrator.

Runs only when the suite directory that contains this repository holds plugin
checkouts (a developer machine); a CI checkout of this repository alone has
none, so the module is skipped there.  Coverage never depends on it.
"""

from __future__ import annotations

import os
import sys

import pytest

from bn_orchestrator import plugins

SUITE = plugins.source_checkout_suite_dir()
PRESENT = [
    plugin_id
    for plugin_id, pkg in sorted(plugins.KNOWN_PLUGINS.items())
    if SUITE and os.path.isfile(os.path.join(SUITE, plugin_id, pkg, "core", "__init__.py"))
]

pytestmark = [
    pytest.mark.suite,
    pytest.mark.skipif(not PRESENT, reason="no plugin checkout next to this repository"),
]


def test_every_present_core_imports_without_binary_ninja():
    manager = plugins.PluginManager([SUITE])
    try:
        for plugin_id in PRESENT:
            core = manager.import_core(plugin_id, plugins.KNOWN_PLUGINS[plugin_id])
            assert core.__name__ == f"{manager.namespace}.{plugins.KNOWN_PLUGINS[plugin_id]}.core"
        assert not [name for name in sys.modules if name.split(".")[0] in ("binaryninja", "binaryninjaui")]
        assert not [path for path in sys.path if os.path.normcase(path).startswith(os.path.normcase(SUITE + os.sep))
                    and "bn-orchestrator-mcp" not in path]
        statuses = {status.plugin_id: status for status in manager.statuses(probe=False)}
        assert all(statuses[plugin_id].state == plugins.STATE_AVAILABLE for plugin_id in PRESENT)
    finally:
        manager.reset()


@pytest.mark.parametrize("plugin_id, module", [("anti-analysis-seeker", "reporter"), ("plugin-devkit", "cli")])
def test_cores_that_import_their_package_version(plugin_id, module):
    if plugin_id not in PRESENT:
        pytest.skip(f"{plugin_id} is not checked out")
    manager = plugins.PluginManager([SUITE])
    try:
        loaded = manager.import_core(plugin_id, plugins.KNOWN_PLUGINS[plugin_id], module)
        assert isinstance(loaded.__version__, str) and loaded.__version__
    finally:
        manager.reset()
