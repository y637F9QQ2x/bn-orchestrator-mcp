"""Locating and importing plugin cores (fake plugins built in temporary directories)."""

from __future__ import annotations

import importlib.abc
import importlib.machinery
import json
import os
import sys
import threading
import types

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.errors import ConfigError, PluginUnavailableError, RegistrationError
from bn_orchestrator.plugins import KNOWN_PLUGINS, PluginManager, search_paths_from_env
from conftest import make_plugin, write_text


def manager_for(*roots) -> PluginManager:
    return PluginManager([str(root) for root in roots])


# ---------------------------------------------------------------------------
# the catalogue of plugins
# ---------------------------------------------------------------------------

def test_known_plugins_are_well_formed():
    assert len(KNOWN_PLUGINS) == 83
    assert len(set(KNOWN_PLUGINS.values())) == 83
    for plugin_id, pkg in KNOWN_PLUGINS.items():
        assert plugins.PLUGIN_ID_PATTERN.match(plugin_id), plugin_id
        assert plugins.PACKAGE_PATTERN.match(pkg), pkg
        assert "_" not in plugin_id
    # the three packages that are not the id with underscores
    assert KNOWN_PLUGINS["il-rewrite-rules"] == "il_rewrite"
    assert KNOWN_PLUGINS["com-guid-resolver"] == "com_guid"
    assert KNOWN_PLUGINS["anti-analysis-seeker"] == "anti_analysis"


# ---------------------------------------------------------------------------
# importing
# ---------------------------------------------------------------------------

def test_import_core_and_submodules(tmp_path):
    make_plugin(
        str(tmp_path),
        "pe-triage",
        core={
            "__init__.py": "from .errors import ParseError\n",
            "errors.py": "class ParseError(ValueError):\n    pass\n",
            "report.py": "from .errors import ParseError\nfrom .. import __version__\nVERSION = __version__\n",
        },
        init='__version__ = "1.2.3"\nraise RuntimeError("the package __init__ must never run")\n',
    )
    manager = manager_for(tmp_path)
    core = manager.import_core("pe-triage", "pe_triage")
    assert core.__name__ == f"{manager.namespace}.pe_triage.core"
    assert issubclass(core.ParseError, ValueError)
    report = manager.import_core("pe-triage", "pe_triage", "report")
    assert report.VERSION == "1.2.3"
    assert report.ParseError is core.ParseError
    assert manager.import_core("pe-triage", "pe_triage") is core  # cached
    assert manager.import_core("pe-triage", "pe_triage", "report") is report
    assert not any(path.startswith(str(tmp_path)) for path in sys.path)


def test_cores_cannot_shadow_the_standard_library(tmp_path):
    make_plugin(
        str(tmp_path),
        "deep-search",
        core={"__init__.py": "import json\nJSON_FILE = json.__file__\n", "json.py": "SHADOW = True\n"},
    )
    core = manager_for(tmp_path).import_core("deep-search", "deep_search")
    assert core.JSON_FILE == json.__file__
    assert not hasattr(json, "SHADOW")


def test_missing_plugin_is_unavailable_and_cached(tmp_path, monkeypatch):
    manager = manager_for(tmp_path)
    with pytest.raises(PluginUnavailableError) as info:
        manager.import_core("go-recover", "go_recover")
    assert info.value.plugin_id == "go-recover"
    assert "was not found" in info.value.reason and "BN_EXTENSIONS_PATH" in info.value.reason
    assert info.value.details == {"plugin": "go-recover"}
    calls = []
    monkeypatch.setattr(manager, "package_dir", lambda plugin_id: calls.append(plugin_id))
    with pytest.raises(PluginUnavailableError):
        manager.import_core("go-recover", "go_recover", "recover")
    assert calls == []  # the failure is remembered; nothing is searched again


def test_no_search_roots_is_reported():
    with pytest.raises(PluginUnavailableError, match="no search roots"):
        PluginManager().import_core("hashforge", "hashforge")


@pytest.mark.parametrize(
    "core, fragment",
    [
        ({"__init__.py": "def broken(:\n"}, "SyntaxError"),
        ({"__init__.py": "import binaryninja\n"}, "must not import 'binaryninja'"),
        ({"__init__.py": "from binaryninjaui import x\n"}, "must not import 'binaryninjaui'"),
        ({"__init__.py": "import sys\nsys.exit(4)\n"}, "SystemExit"),
        ({"__init__.py": "raise RuntimeError('boom')\n"}, "RuntimeError: boom"),
        ({"__init__.py": "from .missing import x\n"}, "ModuleNotFoundError"),
        ({"__init__.py": "import pe_triage.core.other\n"}, "ModuleNotFoundError"),
    ],
)
def test_broken_core_is_unavailable_and_purged(tmp_path, core, fragment):
    make_plugin(str(tmp_path), "pe-triage", core=core)
    manager = manager_for(tmp_path)
    with pytest.raises(PluginUnavailableError) as info:
        manager.import_core("pe-triage", "pe_triage")
    assert fragment in info.value.reason
    assert not [name for name in sys.modules if name.startswith(manager.namespace + ".")]
    with pytest.raises(PluginUnavailableError) as again:
        manager.import_core("pe-triage", "pe_triage")
    assert again.value.reason == info.value.reason


def test_binary_ninja_is_blocked_even_when_importable(tmp_path, monkeypatch):
    fake_bn = tmp_path / "fake_site"
    write_text(str(fake_bn / "binaryninja" / "__init__.py"), "LOADED = True\n")
    monkeypatch.syspath_prepend(str(fake_bn))
    monkeypatch.delitem(sys.modules, "binaryninja", raising=False)
    make_plugin(str(tmp_path / "suite"), "pe-triage", core={"__init__.py": "import binaryninja\n"})
    with pytest.raises(PluginUnavailableError, match="must not import"):
        manager_for(tmp_path / "suite").import_core("pe-triage", "pe_triage")
    assert "binaryninja" not in sys.modules
    assert plugins._BLOCKER not in sys.meta_path


def test_the_block_is_lifted_after_core_imports(tmp_path):
    make_plugin(str(tmp_path), "hashforge")
    manager_for(tmp_path).import_core("hashforge", "hashforge")
    assert not plugins._GATE.active
    assert plugins._GATE.find_spec("binaryninja") is None
    with plugins._binary_ninja_blocked():
        assert plugins._GATE.active
        with pytest.raises(ModuleNotFoundError, match="must not import 'binaryninja.core'"):
            plugins._GATE.find_spec("binaryninja.core")
        assert plugins._GATE.find_spec("json") is None
    assert not plugins._GATE.active


def test_finishing_one_core_import_never_breaks_another_one(tmp_path):
    """The block never removes a ``sys.meta_path`` entry while another import may be walking the list.

    Python 3.10 to 3.12 walk the live list: a removal mid-walk shifted ``PathFinder`` past the walk, so a
    concurrent core import failed with a bogus ImportError and its plugin stayed unavailable until restart.
    """
    make_plugin(str(tmp_path), "hashforge", core={"__init__.py": "from . import sub\nVALUE = sub.VALUE\n",
                                                  "sub.py": "VALUE = 'sub'\n"})
    manager = manager_for(tmp_path)
    other = plugins._binary_ninja_blocked()  # another plugin's core import, already running
    other.__enter__()
    pending = [other]
    removed, finished = [], []

    class FinishTheOtherImport(importlib.abc.MetaPathFinder):
        """Sits just before PathFinder; ends the other import in the middle of this import's walk."""

        def find_spec(self, fullname, path=None, target=None):
            if fullname.endswith(".hashforge.core.sub") and pending:
                before = list(sys.meta_path)
                pending.pop().__exit__(None, None, None)
                finished.append(fullname)
                removed.extend(f for f in before if not any(f is g for g in sys.meta_path))
            return None

    spy = FinishTheOtherImport()
    index = next(i for i, finder in enumerate(sys.meta_path) if finder is importlib.machinery.PathFinder)
    sys.meta_path.insert(index, spy)
    try:
        core = manager.import_core("hashforge", "hashforge")
    finally:
        sys.meta_path[:] = [finder for finder in sys.meta_path if finder is not spy]
        while pending:
            pending.pop().__exit__(None, None, None)
    assert len(finished) == 1  # the other import really finished in the middle of the walk
    assert removed == []
    assert core.VALUE == "sub"
    assert manager.status("hashforge", probe=False).state == plugins.STATE_AVAILABLE


def test_broken_submodule_keeps_the_core(tmp_path):
    make_plugin(str(tmp_path), "hashforge", core={"__init__.py": "OK = 1\n", "bad.py": "raise ValueError('bad')\n"})
    manager = manager_for(tmp_path)
    with pytest.raises(PluginUnavailableError, match="core module 'bad' failed to import"):
        manager.import_core("hashforge", "hashforge", "bad")
    assert manager.import_core("hashforge", "hashforge").OK == 1
    with pytest.raises(PluginUnavailableError, match="ModuleNotFoundError"):
        manager.import_core("hashforge", "hashforge", "nonexistent")
    with pytest.raises(PluginUnavailableError, match="core module 'bad'"):
        manager.import_core("hashforge", "hashforge", "bad")  # remembered


@pytest.mark.parametrize(
    "plugin_id, pkg, module, fragment",
    [
        ("no-such-plugin", "x", "", "unknown plugin id"),
        (5, "x", "", "unknown plugin id"),
        ("pe-triage", "pe-triage", "", "has the package 'pe_triage'"),
        ("il-rewrite-rules", "il_rewrite_rules", "", "has the package 'il_rewrite'"),
        ("pe-triage", "pe_triage", "../evil", "invalid core module name"),
        ("pe-triage", "pe_triage", "Report", "invalid core module name"),
        ("pe-triage", "pe_triage", 3, "invalid core module name"),
    ],
)
def test_programming_errors_are_registration_errors(plugin_id, pkg, module, fragment):
    with pytest.raises(RegistrationError, match=fragment):
        PluginManager().import_core(plugin_id, pkg, module)  # type: ignore[arg-type]


def test_concurrent_imports_share_one_module(tmp_path):
    make_plugin(str(tmp_path), "byte-atlas", core={"__init__.py": "import time\ntime.sleep(0.05)\nVALUE = object()\n"})
    manager = manager_for(tmp_path)
    results = []

    def work():
        results.append(manager.import_core("byte-atlas", "byte_atlas"))

    threads = [threading.Thread(target=work) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(results) == 8 and all(item is results[0] for item in results)


def test_a_slow_core_import_never_blocks_other_plugins(tmp_path, monkeypatch):
    """Imports are serialized per plugin: while one core hangs at import time, other plugins still import."""
    gate = types.ModuleType("bn_orch_test_import_gate")
    gate.ENTERED = threading.Event()
    gate.RELEASE = threading.Event()
    monkeypatch.setitem(sys.modules, gate.__name__, gate)
    make_plugin(str(tmp_path), "byte-atlas", core={
        "__init__.py": "import bn_orch_test_import_gate as gate\ngate.ENTERED.set()\ngate.RELEASE.wait(30)\nVALUE = 'slow'\n",
    })
    make_plugin(str(tmp_path), "hashforge", core={"__init__.py": "VALUE = 'fast'\n"})
    manager = manager_for(tmp_path)
    results = {}
    slow = threading.Thread(target=lambda: results.update(slow=manager.import_core("byte-atlas", "byte_atlas").VALUE))
    slow.start()
    try:
        assert gate.ENTERED.wait(20)
        fast = threading.Thread(target=lambda: results.update(fast=manager.import_core("hashforge", "hashforge").VALUE))
        fast.start()
        fast.join(20)
        assert results.get("fast") == "fast"  # imported while byte-atlas is still inside its import
        assert "slow" not in results
    finally:
        gate.RELEASE.set()
        slow.join(20)
    assert results["slow"] == "slow"


def test_purge_tolerates_concurrent_imports():
    modules = {}

    class Name(str):
        def startswith(self, prefix, *args):
            modules[f"late_{len(modules)}"] = None  # another thread imported a module meanwhile
            return str.startswith(self, prefix, *args)

    modules.update({Name("other"): 1, Name("_ns.pkg"): 2, Name("_ns.pkg.core"): 3, Name("more"): 4})
    PluginManager._purge("_ns.pkg", modules)  # iterating the live table here would raise RuntimeError
    assert "_ns.pkg" not in modules and "_ns.pkg.core" not in modules
    assert "other" in modules and "more" in modules


def test_first_root_wins_and_managers_are_isolated(tmp_path):
    make_plugin(str(tmp_path / "a"), "hashforge", core={"__init__.py": "ROOT = 'a'\n"})
    make_plugin(str(tmp_path / "b"), "hashforge", core={"__init__.py": "ROOT = 'b'\n"})
    first = manager_for(tmp_path / "a", tmp_path / "b")
    second = manager_for(tmp_path / "b")
    assert first.import_core("hashforge", "hashforge").ROOT == "a"
    assert second.import_core("hashforge", "hashforge").ROOT == "b"
    assert first.namespace != second.namespace


def test_reset_forgets_everything(tmp_path):
    make_plugin(str(tmp_path), "hashforge")
    manager = manager_for(tmp_path)
    core = manager.import_core("hashforge", "hashforge")
    manager.reset()
    assert core.__name__ not in sys.modules
    assert manager.import_core("hashforge", "hashforge") is not core


def test_manager_rejects_relative_roots():
    with pytest.raises(ValueError, match="absolute"):
        PluginManager(["relative/dir"])
    with pytest.raises(ValueError, match="absolute"):
        PluginManager([None])  # type: ignore[list-item]


def test_package_dir_rejects_unknown_plugins(tmp_path):
    with pytest.raises(RegistrationError):
        manager_for(tmp_path).package_dir("nope")


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------

def test_status_reports(tmp_path):
    make_plugin(str(tmp_path), "pe-triage", manifest={"name": "PE Anomaly Triage", "version": "1.1.0"})
    make_plugin(str(tmp_path), "go-recover", core={"__init__.py": "raise ImportError('nope')\n"})
    make_plugin(str(tmp_path), "hashforge", init="", core={"__init__.py": "__version__ = '3.0'\n"})
    make_plugin(str(tmp_path), "byte-atlas", init="__version__ = '0.5'\n", manifest="not json")
    manager = manager_for(tmp_path)

    unprobed = manager.status("pe-triage", probe=False)
    assert unprobed.state == plugins.STATE_NOT_PROBED
    assert unprobed.location == os.path.join(str(tmp_path), "pe-triage")
    assert (unprobed.name, unprobed.version) == ("PE Anomaly Triage", "1.1.0")

    available = manager.status("pe-triage")
    assert available.state == plugins.STATE_AVAILABLE and available.reason is None
    assert manager.status("pe-triage", probe=False).state == plugins.STATE_AVAILABLE

    broken = manager.status("go-recover")
    assert broken.state == plugins.STATE_UNAVAILABLE and "ImportError: nope" in broken.reason
    assert manager.status("go-recover", probe=False).reason == broken.reason

    assert manager.status("hashforge").version == "3.0"  # from the core when nothing else names it
    assert manager.status("byte-atlas").version == "0.5"  # static __version__ when plugin.json is unreadable

    missing = manager.status("xref-inspector")
    assert missing.state == plugins.STATE_UNAVAILABLE and missing.location is None
    assert missing.to_dict() == {
        "plugin_id": "xref-inspector",
        "package": "xref_inspector",
        "state": "unavailable",
        "location": None,
        "version": None,
        "name": None,
        "reason": "not found in the plugin search roots",
    }
    with pytest.raises(RegistrationError):
        manager.status("nope")


def test_statuses_cover_every_plugin_in_order(tmp_path):
    rows = manager_for(tmp_path).statuses(probe=False)
    assert [row.plugin_id for row in rows] == sorted(KNOWN_PLUGINS)


# ---------------------------------------------------------------------------
# static metadata
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "content, expected",
    [
        (b'__version__ = "1.0.0"\n', "1.0.0"),
        (b'"""doc"""\nX = 1\n__version__ = "2.0"\n', "2.0"),
        (b"from .core import __version__\n", None),
        (b"__version__ = VERSION\n", None),
        (b"__version__ = 1\n", None),
        (b'__version__ = ""\n', None),
        (b"a, __version__ = 1, '2'\n", None),
        (b"def broken(:\n", None),
        (b"\xff\xfe\x00", None),
        (b"#" * (300 * 1024), None),
    ],
)
def test_static_version(tmp_path, content, expected):
    path = tmp_path / "__init__.py"
    path.write_bytes(content)
    assert plugins.static_version(str(path)) == expected


def test_static_version_of_a_missing_file(tmp_path):
    assert plugins.static_version(str(tmp_path / "missing.py")) is None


@pytest.mark.parametrize(
    "content, expected",
    [
        (b'__version__ = (\n    "3.1"\n)\n', "3.1"),
        (b'"""\n__version__ = "0.0"\n"""\n__version__ = "1.1"\n', "1.1"),
        (b'__version__ = "1.0"; X = 1\n', "1.0"),
        (b'__version__ = VERSION\n__version__ = "2.2"\n', "2.2"),
        (b'if True:\n    __version__ = "1"\n', None),
        (b'__version__ = "1.0"\ndef broken(:\n', None),
        (b'__version__ = "1.0" + ' + b"+".join([b'""'] * 300) + b"\n", None),
    ],
)
def test_static_version_reads_only_the_version_statement(tmp_path, content, expected):
    path = tmp_path / "__init__.py"
    path.write_bytes(content)
    assert plugins.static_version(str(path)) == expected


def test_static_version_never_parses_the_whole_file(tmp_path, monkeypatch):
    """Only the short ``__version__`` statement reaches ``ast.parse``.

    On Python 3.10 parsing a long flat expression overflows the C stack and kills the whole server; no
    exception is raised that could be caught.
    """
    path = tmp_path / "__init__.py"
    path.write_bytes(b"x = " + b"+".join([b"1"] * 50000) + b'\n__version__ = "4.5.6"\n')
    parsed = []
    real_parse = plugins.ast.parse

    def recording_parse(source, *args, **kwargs):
        parsed.append(len(source))
        return real_parse(source, *args, **kwargs)

    monkeypatch.setattr(plugins.ast, "parse", recording_parse)
    assert plugins.static_version(str(path)) == "4.5.6"
    assert parsed and max(parsed) <= plugins._MAX_VERSION_STATEMENT_CHARS


@pytest.mark.parametrize(
    "content, expected",
    [
        (None, (None, None)),
        ('{"name": "X", "version": "1.0"}', ("X", "1.0")),
        ('\ufeff{"name": "X", "version": "1.0"}', ("X", "1.0")),
        ('{"name": 5, "version": ["1"]}', (None, None)),
        ('{"name": "", "version": "' + "9" * 40 + '"}', (None, None)),
        ("[1, 2]", (None, None)),
        ("{broken", (None, None)),
    ],
)
def test_read_plugin_manifest(tmp_path, content, expected):
    if content is not None:
        (tmp_path / "plugin.json").write_text(content, encoding="utf-8")
    assert plugins.read_plugin_manifest(str(tmp_path)) == expected


def test_read_plugin_manifest_rejects_oversized_files(tmp_path):
    (tmp_path / "plugin.json").write_bytes(b" " * (1024 * 1024 + 1))
    assert plugins.read_plugin_manifest(str(tmp_path)) == (None, None)


# ---------------------------------------------------------------------------
# search roots and the process-wide manager
# ---------------------------------------------------------------------------

def test_search_paths_from_env(tmp_path, monkeypatch):
    monkeypatch.setattr(plugins, "source_checkout_suite_dir", lambda: None)
    one = tmp_path / "one"
    two = tmp_path / "two"
    one.mkdir()
    two.mkdir()
    value = os.pathsep.join([str(one), "", "  ", str(two), str(one)])
    assert search_paths_from_env({plugins.ENV_EXTENSIONS_PATH: value}) == (str(one), str(two))
    assert search_paths_from_env({}) == ()
    lenient = os.pathsep.join(["relative", str(tmp_path / "missing"), str(one)])
    assert search_paths_from_env({plugins.ENV_EXTENSIONS_PATH: lenient}) == (str(one),)
    with pytest.raises(ConfigError, match="not an absolute path"):
        search_paths_from_env({plugins.ENV_EXTENSIONS_PATH: "relative"}, strict=True)
    # a root that does not exist never stops the server, not even in strict mode: it is skipped and reported
    missing = {plugins.ENV_EXTENSIONS_PATH: os.pathsep.join([str(tmp_path / "missing"), str(one)])}
    assert search_paths_from_env(missing, strict=True) == (str(one),)
    assert plugins.missing_search_paths(missing) == (str(tmp_path / "missing"),)
    assert plugins.missing_search_paths({plugins.ENV_EXTENSIONS_PATH: lenient}) == (str(tmp_path / "missing"),)
    assert plugins.missing_search_paths({}) == ()


def test_missing_search_paths_reads_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv(plugins.ENV_EXTENSIONS_PATH, str(tmp_path / "gone"))
    assert plugins.missing_search_paths() == (str(tmp_path / "gone"),)


def test_search_paths_include_the_source_checkout(tmp_path, monkeypatch):
    monkeypatch.setattr(plugins, "source_checkout_suite_dir", lambda: str(tmp_path))
    assert search_paths_from_env({}) == (str(tmp_path),)


def test_source_checkout_detection(monkeypatch):
    here = plugins.source_checkout_suite_dir()
    repo = os.path.dirname(os.path.dirname(os.path.abspath(plugins.__file__)))
    assert here == os.path.dirname(repo)
    monkeypatch.setattr(plugins.os.path, "isfile", lambda path: False)
    assert plugins.source_checkout_suite_dir() is None


def test_source_checkout_without_a_parent_directory(monkeypatch):
    monkeypatch.setattr(plugins.os.path, "isdir", lambda path: False)
    assert plugins.source_checkout_suite_dir() is None


def test_process_wide_manager(tmp_path, monkeypatch):
    make_plugin(str(tmp_path), "ioc-harvester", core={"__init__.py": "NAME = 'ioc'\n"})
    monkeypatch.setattr(plugins, "_default_manager", None)
    monkeypatch.setenv(plugins.ENV_EXTENSIONS_PATH, str(tmp_path))
    created = plugins.default_manager()
    assert str(tmp_path) in created.search_paths
    assert plugins.default_manager() is created
    assert plugins.import_core("ioc-harvester", "ioc_harvester").NAME == "ioc"
    replacement = plugins.configure([])
    assert plugins.default_manager() is replacement
    assert not [name for name in sys.modules if name.startswith(created.namespace + ".")]
    with pytest.raises(PluginUnavailableError):
        plugins.import_core("ioc-harvester", "ioc_harvester")


def test_waiting_for_a_core_import_is_bounded(tmp_path):
    """A core import another thread holds (or that hangs) never blocks a caller past its timeout."""
    make_plugin(str(tmp_path), "hashforge", core={"__init__.py": "VALUE = 'ok'\n"})
    manager = PluginManager([str(tmp_path)])
    held, release = threading.Event(), threading.Event()

    def hold():
        with manager._plugin_lock("hashforge"):
            held.set()
            release.wait(30)

    holder = threading.Thread(target=hold)
    holder.start()
    try:
        assert held.wait(30)
        with pytest.raises(plugins.PluginBusyError, match="still being imported by another call"):
            manager.import_core("hashforge", "hashforge", timeout=0.05)
        with plugins.lock_wait_limit(0.05), pytest.raises(plugins.PluginBusyError):
            manager.import_core("hashforge", "hashforge")
        busy = manager.status("hashforge", probe=True)
        assert busy.state == plugins.STATE_NOT_PROBED and busy.reason == "its core is still being imported"
    finally:
        release.set()
        holder.join(30)
    # the refusal was not remembered as a failure of the plugin
    assert manager.import_core("hashforge", "hashforge", timeout=5).VALUE == "ok"
    assert manager.status("hashforge", probe=True).state == plugins.STATE_AVAILABLE
    assert isinstance(plugins.PluginBusyError("hashforge"), PluginUnavailableError)


class RecordingLock:
    """A lock another call holds: every ``acquire`` really waits its timeout on a held lock and is recorded.

    ``on_call`` runs before each wait with the number of the call (1 for the first) and may return True to
    let that acquire succeed (the holder released the lock).
    """

    def __init__(self, on_call=None):
        self.timeouts = []
        self.on_call = on_call
        self._held = threading.Lock()
        self._held.acquire()
        self.taken = False

    def acquire(self, timeout):
        self.timeouts.append(timeout)
        if self.on_call is not None and self.on_call(len(self.timeouts)):
            self.taken = True
            return True
        return self._held.acquire(timeout=timeout)

    def release(self):
        assert self.taken
        self.taken = False


def test_acquire_lock_without_a_stop_callback_is_one_wait():
    lock = threading.Lock()
    assert plugins.acquire_lock(lock, None) is True  # no limit
    try:
        assert plugins.acquire_lock(lock, -5) is False  # a negative wait is no wait
        recording = RecordingLock()
        assert plugins.acquire_lock(recording, 0.05) is False
        assert recording.timeouts == [0.05]
    finally:
        lock.release()


def test_acquire_lock_takes_a_free_lock_even_when_told_to_stop():
    lock = threading.Lock()
    assert plugins.acquire_lock(lock, 0, lambda: True) is True
    assert lock.locked()
    lock.release()


def test_acquire_lock_stops_waiting_once_the_caller_must_stop():
    """A cancelled caller stops waiting after the slice in progress, however long its time limit is."""
    stop = threading.Event()
    recording = RecordingLock(on_call=lambda number: stop.set() if number == 3 else False)
    assert plugins.acquire_lock(recording, 3600, stop.is_set) is False
    # the free-lock try, then slices no longer than LOCK_POLL_S, and nothing after the cancellation
    assert recording.timeouts[0] == 0 and len(recording.timeouts) == 3
    assert all(0 < timeout <= plugins.LOCK_POLL_S for timeout in recording.timeouts[1:])
    unlimited = RecordingLock(on_call=lambda number: stop.set() if number == 2 else False)
    stop.clear()
    assert plugins.acquire_lock(unlimited, None, stop.is_set) is False  # no time limit: only the stop ends it
    assert len(unlimited.timeouts) == 2 and unlimited.timeouts[1] == plugins.LOCK_POLL_S


def test_acquire_lock_sliced_wait_ends_at_its_timeout_or_when_the_lock_is_released():
    recording = RecordingLock()
    assert plugins.acquire_lock(recording, 0.12, lambda: False) is False
    assert recording.timeouts[0] == 0 and len(recording.timeouts) >= 2
    assert all(timeout <= plugins.LOCK_POLL_S for timeout in recording.timeouts)
    released = RecordingLock(on_call=lambda number: number == 3)  # the holder lets go during the wait
    assert plugins.acquire_lock(released, 3600, lambda: False) is True and released.taken
    assert len(released.timeouts) == 3


def test_acquire_lock_ends_a_wait_the_lock_refuses():
    class Refusing:
        def __init__(self):
            self.calls = 0

        def acquire(self, timeout):
            self.calls += 1
            return False

    refusing = Refusing()
    assert plugins.acquire_lock(refusing, 3600, lambda: False) is False
    assert refusing.calls == 2  # the free-lock try and one slice: it never spins for the whole limit


def test_a_cancelled_wait_for_a_core_import_ends_at_once(tmp_path, monkeypatch):
    """lock_wait_limit's stop callback ends the wait for another call's import (PluginBusyError)."""
    make_plugin(str(tmp_path), "hashforge", core={"__init__.py": "VALUE = 'ok'\n"})
    manager = PluginManager([str(tmp_path)])
    stop = threading.Event()
    recording = RecordingLock(on_call=lambda number: stop.set() if number == 2 else False)
    with monkeypatch.context() as patch:
        patch.setattr(manager, "_plugin_lock", lambda plugin_id: recording)
        with plugins.lock_wait_limit(3600, stop.is_set), pytest.raises(plugins.PluginBusyError):
            manager.import_core("hashforge", "hashforge")
    assert len(recording.timeouts) == 2
    assert manager.import_core("hashforge", "hashforge", timeout=5).VALUE == "ok"  # nothing was remembered
