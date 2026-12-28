"""Locating and importing plugin cores -- without Binary Ninja, without touching ``sys.path``.

Every plugin of the suite lives at ``<root>/<plugin-id>/<pkg>/`` and keeps its
analysis logic in ``<pkg>/core/``: pure standard-library Python whose
intra-package imports are all relative.  :func:`import_core` imports exactly
that sub-package:

* **No ``sys.path`` changes.**  The plugin package is represented by a
  synthetic package module named ``_bn_orchestrator_plugins_<n>.<pkg>`` whose
  ``__path__`` is the plugin's package directory; ``core`` is imported below
  it.  Absolute imports inside a core therefore resolve exactly as they would
  without the plugin, so a plugin can never shadow a standard-library module,
  and two managers (or two checkouts) never share module objects.
* **The plugin's own ``<pkg>/__init__.py`` is never executed.**  Its
  ``__version__`` (which some cores import with ``from .. import
  __version__``) is read statically with :mod:`ast`; no other code of the
  plugin package runs.  ``bn_adapter.py`` and ``plugin.py`` -- the modules
  that import Binary Ninja -- are never imported.
* **Binary Ninja is blocked.**  While a core is imported, any attempt to
  import ``binaryninja`` or ``binaryninjaui`` fails, so a core that violates
  the suite rules is reported as unavailable instead of loading a native
  library.
* **A missing or broken plugin never crashes the server.**  Any failure is
  recorded as the plugin's unavailability reason and every later call gets
  :class:`~bn_orchestrator.errors.PluginUnavailableError` with that reason;
  half-imported modules are removed from ``sys.modules``.
* **Plugins are independent.**  Imports are serialized per plugin, so a core
  that is slow to import (or hangs at import time) delays only the calls of
  its own plugin, never those of the other plugins.

Search roots come from ``BN_EXTENSIONS_PATH`` (``os.pathsep``-separated
absolute directories) followed by the suite directory that contains this
repository when the package runs from a source checkout.  An entry that is not
an existing directory is skipped (and reported by ``orchestrator.status``)
rather than stopping the server: every tool of a plugin that is not found is
still listed and answers ``plugin_unavailable`` with the reason.
"""

from __future__ import annotations

import ast
import contextvars
import importlib
import importlib.abc
import importlib.machinery
import io
import itertools
import json
import os
import re
import sys
import threading
import time
import tokenize
import types
from contextlib import contextmanager
from dataclasses import dataclass
from types import MappingProxyType, ModuleType
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from .errors import ConfigError, PluginUnavailableError, RegistrationError, clip_text

__all__ = [
    "ENV_EXTENSIONS_PATH",
    "KNOWN_PLUGINS",
    "PluginBusyError",
    "STATE_AVAILABLE",
    "STATE_NOT_PROBED",
    "STATE_UNAVAILABLE",
    "PluginManager",
    "PluginStatus",
    "acquire_lock",
    "configure",
    "default_manager",
    "import_core",
    "lock_wait_limit",
    "missing_search_paths",
    "search_paths_from_env",
]

ENV_EXTENSIONS_PATH = "BN_EXTENSIONS_PATH"
#: Seconds a status probe waits for a plugin core another call is importing before it reports "not probed".
PROBE_LOCK_WAIT_S = 1.0


class PluginBusyError(PluginUnavailableError):
    """Another call is still importing the plugin's core and the caller may not wait any longer.

    Raised before the plugin's lock is taken, so it is never remembered as a failure of the plugin.
    """

    def __init__(self, plugin_id: str) -> None:
        super().__init__(plugin_id, "its core is still being imported by another call")


#: Seconds :meth:`PluginManager.import_core` waits for another call's import of the same plugin when the caller
#: passes no ``timeout`` (``None``: no limit).  Set per call with :func:`lock_wait_limit`.
_LOCK_WAIT: "contextvars.ContextVar[Optional[float]]" = contextvars.ContextVar("bn_orch_plugin_lock_wait",
                                                                               default=None)
#: The stop callback that ends such a wait early (``None``: none), set with :func:`lock_wait_limit`.
_LOCK_STOP: "contextvars.ContextVar[Optional[Callable[[], bool]]]" = contextvars.ContextVar(
    "bn_orch_plugin_lock_stop", default=None)

#: Seconds between two looks at a stop callback while :func:`acquire_lock` waits for a lock.
LOCK_POLL_S = 0.05


def acquire_lock(lock: Any, timeout: Optional[float], stop: Optional[Callable[[], bool]] = None) -> bool:
    """Take ``lock`` (a ``threading`` lock), waiting at most ``timeout`` seconds (``None``: no limit); True when taken.

    With a ``stop`` callback the wait runs in slices of :data:`LOCK_POLL_S` and ends (False) as soon as
    ``stop()`` is true, so a call the client cancelled does not keep its worker for as long as another call
    holds the lock.  A free lock is taken even when ``stop()`` is already true.  A lock whose ``acquire`` gives
    up well before the slice it was given has refused the wait, which then ends (False) as well.
    """
    if stop is None:
        return bool(lock.acquire(timeout=-1 if timeout is None else max(0.0, timeout)))
    if lock.acquire(timeout=0):
        return True
    end = None if timeout is None else time.monotonic() + max(0.0, timeout)
    while not stop():
        piece = LOCK_POLL_S
        if end is not None:
            piece = min(piece, end - time.monotonic())
            if piece <= 0:
                return False
        asked = time.monotonic()
        if lock.acquire(timeout=piece):
            return True
        if time.monotonic() - asked < piece / 2:
            return False  # refused early: waiting on would only spin
    return False


@contextmanager
def lock_wait_limit(seconds: Optional[float], stop: Optional[Callable[[], bool]] = None) -> Iterator[None]:
    """Within the block, wait at most ``seconds`` for a plugin core another call is importing (see
    :class:`PluginBusyError`), and no longer once ``stop()`` is true; a tool call sets them to the time it has
    left and to its own stop check."""
    token = _LOCK_WAIT.set(seconds)
    stop_token = _LOCK_STOP.set(stop)
    try:
        yield
    finally:
        _LOCK_STOP.reset(stop_token)
        _LOCK_WAIT.reset(token)

#: Every plugin of the suite and its Python package name.  The package name is
#: usually the id with hyphens replaced by underscores, but not always
#: (``anti-analysis-seeker``, ``com-guid-resolver``, ``il-rewrite-rules``), so
#: it is never derived.
KNOWN_PLUGINS: Mapping[str, str] = MappingProxyType(
    {
        "alpc-attribute-mask-trust": "alpc_attribute_mask_trust",
        "alpc-custom-dispatcher-impgap": "alpc_custom_dispatcher_impgap",
        "anti-analysis-seeker": "anti_analysis",
        "api-typer": "api_typer",
        "autosave": "autosave",
        "boilerplate-hider": "boilerplate_hider",
        "btf-import": "btf_import",
        "byte-atlas": "byte_atlas",
        "call-paths": "call_paths",
        "coercion-gadget-finder": "coercion_gadget_finder",
        "com-guid-resolver": "com_guid",
        "com-mta-race": "com_mta_race",
        "constant-use": "constant_use",
        "container-pack": "container_pack",
        "cortexm-bringup": "cortexm_bringup",
        "coverage-explorer": "coverage_explorer",
        "crypto-finder": "crypto_finder",
        "dataflow-labels": "dataflow_labels",
        "deep-search": "deep_search",
        "double-fetch-userbuffer": "double_fetch_userbuffer",
        "driver-triage": "driver_triage",
        "endpoint-object-squattability": "endpoint_object_squattability",
        "entry-finder": "entry_finder",
        "enum-forge": "enum_forge",
        "exception-flow": "exception_flow",
        "flirt-loader": "flirt_loader",
        "func-patterns": "func_patterns",
        "go-recover": "go_recover",
        "hashforge": "hashforge",
        "heap-lens": "heap_lens",
        "il-rewrite-rules": "il_rewrite",
        "impersonation-discipline": "impersonation_discipline",
        "ioc-harvester": "ioc_harvester",
        "ioctl-access-effect-divergence": "ioctl_access_effect_divergence",
        "ioctl-amm-pairing": "ioctl_amm_pairing",
        "ioctl-state-sequence": "ioctl_state_sequence",
        "jni-natives": "jni_natives",
        "jumptable-solver": "jumptable_solver",
        "kernel-image-loader": "kernel_image_loader",
        "legacy-demangler": "legacy_demangler",
        "lib-fingerprint": "lib_fingerprint",
        "log-timeline": "log_timeline",
        "magic-strings": "magic_strings",
        "map-import": "map_import",
        "minifilter-forced-access": "minifilter_forced_access",
        "ndr-count-invariant": "ndr_count_invariant",
        "ndr-union-discriminant": "ndr_union_discriminant",
        "net-order": "net_order",
        "nim-recover": "nim_recover",
        "nt-types": "nt_types",
        "ob-handle-accessmode-confusion": "ob_handle_accessmode_confusion",
        "ordinal-resolver": "ordinal_resolver",
        "patch-ledger": "patch_ledger",
        "pdb-export": "pdb_export",
        "pe-rebuilder": "pe_rebuilder",
        "pe-triage": "pe_triage",
        "plugin-devkit": "plugin_devkit",
        "proto-recover": "proto_recover",
        "qt-meta": "qt_meta",
        "quick-actions": "quick_actions",
        "quick-rename": "quick_rename",
        "ram-init-recover": "ram_init_recover",
        "registry-reglink-deputy": "registry_reglink_deputy",
        "reparse-redirection-guard-posture": "reparse_redirection_guard_posture",
        "rpc-callback-triviality": "rpc_callback_triviality",
        "rpc-dcom-server-identity-pin-gap": "rpc_dcom_server_identity_pin_gap",
        "rpc-interface-inventory": "rpc_interface_inventory",
        "rpc-opnum-range-gap": "rpc_opnum_range_gap",
        "rpc-transport-reachability": "rpc_transport_reachability",
        "security-verdict-discipline": "security_verdict_discipline",
        "string-decoder": "string_decoder",
        "string-recognizers": "string_recognizers",
        "struct-merge": "struct_merge",
        "swift-recover": "swift_recover",
        "symbol-exporter": "symbol_exporter",
        "symbolic-constants": "symbolic_constants",
        "syscall-resolver": "syscall_resolver",
        "trace-replay": "trace_replay",
        "trust-boundary-provenance": "trust_boundary_provenance",
        "upx-unpacker": "upx_unpacker",
        "vtable-hunter": "vtable_hunter",
        "wire-identity-trust": "wire_identity_trust",
        "work-list": "work_list",
        "xref-inspector": "xref_inspector",
    }
)

STATE_AVAILABLE = "available"
STATE_UNAVAILABLE = "unavailable"
STATE_NOT_PROBED = "not_probed"

PLUGIN_ID_PATTERN = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
PACKAGE_PATTERN = re.compile(r"^[a-z_][a-z0-9_]*$")
_MODULE_PATTERN = re.compile(r"^[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)*$")
_BLOCKED_TOP_LEVEL = frozenset({"binaryninja", "binaryninjaui"})
_MAX_INIT_BYTES = 256 * 1024
#: Longest ``__version__ = ...`` statement :func:`static_version` parses (keeps ``ast.parse`` shallow).
_MAX_VERSION_STATEMENT_CHARS = 512
_MAX_MANIFEST_BYTES = 1024 * 1024
_MAX_REASON_CHARS = 600
_NAMESPACE_PREFIX = "_bn_orchestrator_plugins"
_namespace_counter = itertools.count(1)


# ---------------------------------------------------------------------------
# search roots
# ---------------------------------------------------------------------------

def source_checkout_suite_dir() -> Optional[str]:
    """The suite directory holding this repository, when running from a source checkout.

    The repository is recognised by ``pyproject.toml`` next to the package; an
    installed copy (in ``site-packages``) has none, so it never searches the
    directories around the Python installation.
    """
    package_dir = os.path.dirname(os.path.abspath(__file__))
    repo_dir = os.path.dirname(package_dir)
    if not os.path.isfile(os.path.join(repo_dir, "pyproject.toml")):
        return None
    suite_dir = os.path.dirname(repo_dir)
    return suite_dir if os.path.isdir(suite_dir) else None


def _dedupe(paths: Sequence[str]) -> Tuple[str, ...]:
    seen = set()
    out: List[str] = []
    for path in paths:
        key = os.path.normcase(os.path.realpath(path))
        if key not in seen:
            seen.add(key)
            out.append(path)
    return tuple(out)


def _env_entries(environ: Optional[Mapping[str, str]]) -> List[str]:
    env = os.environ if environ is None else environ
    return [entry.strip() for entry in env.get(ENV_EXTENSIONS_PATH, "").split(os.pathsep) if entry.strip()]


def search_paths_from_env(environ: Optional[Mapping[str, str]] = None, *, strict: bool = False) -> Tuple[str, ...]:
    """Plugin search roots: ``BN_EXTENSIONS_PATH`` entries, then the source-checkout suite directory.

    An entry that is not an existing directory is skipped (see
    :func:`missing_search_paths`): a missing plugin root makes its plugins
    unavailable, it never stops the server.  A relative entry is skipped too,
    or, with ``strict``, raises :class:`ConfigError` -- it would make the
    code that is imported depend on the working directory.
    """
    paths: List[str] = []
    for entry in _env_entries(environ):
        if not os.path.isabs(entry):
            if strict:
                raise ConfigError(f"{ENV_EXTENSIONS_PATH} entry {entry!r} is not an absolute path")
            continue
        if os.path.isdir(entry):
            paths.append(os.path.normpath(entry))
    default = source_checkout_suite_dir()
    if default is not None:
        paths.append(default)
    return _dedupe(paths)


def missing_search_paths(environ: Optional[Mapping[str, str]] = None) -> Tuple[str, ...]:
    """Absolute ``BN_EXTENSIONS_PATH`` entries that are not existing directories (skipped as search roots)."""
    return tuple(
        os.path.normpath(entry) for entry in _env_entries(environ) if os.path.isabs(entry) and not os.path.isdir(entry)
    )


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

class _BinaryNinjaBlocker(importlib.abc.MetaPathFinder):
    """Meta-path finder that makes ``import binaryninja`` (and ``binaryninjaui``) fail."""

    def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> None:
        if fullname.partition(".")[0] in _BLOCKED_TOP_LEVEL:
            raise ModuleNotFoundError(
                f"plugin cores must not import {fullname!r}: Binary Ninja is not available to the orchestrator",
                name=fullname,
            )
        return None


_BLOCKER = _BinaryNinjaBlocker()


class _BinaryNinjaGate(importlib.abc.MetaPathFinder):
    """Meta-path finder that applies :data:`_BLOCKER` while at least one core import is running.

    It is added to ``sys.meta_path`` once and never removed.  Python 3.10 to 3.12 walk the live
    ``sys.meta_path`` list while importing, so removing an entry while another thread imports would shift
    the later finders and make that import skip one (usually ``PathFinder``) and fail.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active = 0

    @property
    def active(self) -> bool:
        return self._active > 0

    def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> None:
        if self._active > 0:
            return _BLOCKER.find_spec(fullname, path, target)
        return None

    def enter(self) -> None:
        with self._lock:
            self._active += 1
            # Only ever inserted (never removed): an insertion at the front can make a concurrent
            # import visit one finder twice, which is harmless, but never skip one.
            if not any(finder is self for finder in sys.meta_path):
                sys.meta_path.insert(0, self)

    def leave(self) -> None:
        with self._lock:
            self._active = max(0, self._active - 1)


_GATE = _BinaryNinjaGate()


@contextmanager
def _binary_ninja_blocked() -> Iterator[None]:
    _GATE.enter()
    try:
        yield
    finally:
        _GATE.leave()


def _read_capped(path: str, limit: int) -> Optional[bytes]:
    try:
        with open(path, "rb") as handle:
            raw = handle.read(limit + 1)
    except OSError:
        return None
    return raw if len(raw) <= limit else None


def _version_statements(text: str) -> Iterator[str]:
    """Source of each top-level logical line of ``text`` that starts with the name ``__version__``.

    Found with :mod:`tokenize` (iterative), so only these short statements are ever handed to
    :func:`ast.parse`: parsing a whole untrusted file can overflow the C stack on Python 3.10 (a long flat
    expression such as ``1+1+...+1``), which kills the process instead of raising an exception.
    """
    lines = io.StringIO(text).readlines()  # the rows exactly as tokenize numbers them
    at_statement_start = True
    start_row: Optional[int] = None
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        kind = token.type
        if kind in (tokenize.NL, tokenize.COMMENT, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING):
            continue
        if kind in (tokenize.NEWLINE, tokenize.ENDMARKER):
            if start_row is not None:
                statement = "".join(lines[start_row - 1:token.start[0]])
                if len(statement) <= _MAX_VERSION_STATEMENT_CHARS:
                    yield statement
            start_row = None
            at_statement_start = True
            continue
        if at_statement_start and kind == tokenize.NAME and token.string == "__version__" and token.start[1] == 0:
            start_row = token.start[0]
        at_statement_start = False


def static_version(init_path: str) -> Optional[str]:
    """``__version__`` assigned as a string literal in ``init_path``, read without executing it."""
    raw = _read_capped(init_path, _MAX_INIT_BYTES)
    if raw is None:
        return None
    try:
        statements = list(_version_statements(raw.decode("utf-8")))
    except (UnicodeDecodeError, SyntaxError, ValueError, tokenize.TokenError, RecursionError, MemoryError):
        return None
    for statement in statements:
        try:
            tree = ast.parse(statement)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        for node in tree.body:
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == "__version__"
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
                and 0 < len(node.value.value) <= 64
            ):
                return node.value.value
    return None


def read_plugin_manifest(plugin_dir: str) -> Tuple[Optional[str], Optional[str]]:
    """``(name, version)`` from ``<plugin_dir>/plugin.json`` (``None`` for anything unreadable)."""
    raw = _read_capped(os.path.join(plugin_dir, "plugin.json"), _MAX_MANIFEST_BYTES)
    if raw is None:
        return None, None
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, None
    if not isinstance(document, dict):
        return None, None
    name = document.get("name")
    version = document.get("version")
    return (
        name if isinstance(name, str) and 0 < len(name) <= 128 else None,
        version if isinstance(version, str) and 0 < len(version) <= 32 else None,
    )


def _describe_failure(exc: BaseException) -> str:
    text = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
    return clip_text(text, _MAX_REASON_CHARS)


def _check_request(plugin_id: object, pkg: object, module: object) -> None:
    """Programming errors of an adapter (an unknown plugin, a wrong package) are registration errors."""
    if not isinstance(plugin_id, str) or plugin_id not in KNOWN_PLUGINS:
        raise RegistrationError(f"unknown plugin id {plugin_id!r}")
    expected = KNOWN_PLUGINS[plugin_id]
    if pkg != expected:
        raise RegistrationError(f"plugin {plugin_id!r} has the package {expected!r}, not {pkg!r}")
    if not isinstance(module, str) or (module and not _MODULE_PATTERN.match(module)):
        raise RegistrationError(f"invalid core module name {module!r}")


class _LoadFailure(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PluginStatus:
    """What is known about one plugin: where it is, whether its core imports, and why not."""

    plugin_id: str
    package: str
    state: str
    location: Optional[str] = None
    version: Optional[str] = None
    name: Optional[str] = None
    reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plugin_id": self.plugin_id,
            "package": self.package,
            "state": self.state,
            "location": self.location,
            "version": self.version,
            "name": self.name,
            "reason": self.reason,
        }


# ---------------------------------------------------------------------------
# the manager
# ---------------------------------------------------------------------------

class PluginManager:
    """Imports plugin cores from a fixed list of search roots and remembers the outcome.

    Thread-safe.  Imports are serialized per plugin (one lock per plugin id),
    so a slow or hanging core import never blocks the other plugins.
    Successful imports and failures are cached for the life of the manager (a
    server process sees one consistent plugin set); call :meth:`reset` to
    start over.
    """

    def __init__(self, search_paths: Sequence[str] = ()) -> None:
        paths = []
        for path in search_paths:
            if not isinstance(path, str) or not os.path.isabs(path):
                raise ValueError(f"plugin search roots must be absolute paths, not {path!r}")
            paths.append(os.path.normpath(path))
        self._search_paths = _dedupe(paths)
        self._namespace = f"{_NAMESPACE_PREFIX}_{next(_namespace_counter)}"
        self._lock = threading.RLock()  # guards the namespace module and the per-plugin lock table
        self._plugin_locks: Dict[str, threading.RLock] = {}
        self._modules: Dict[Tuple[str, str], ModuleType] = {}
        self._failures: Dict[Tuple[str, str], str] = {}

    @property
    def search_paths(self) -> Tuple[str, ...]:
        return self._search_paths

    @property
    def namespace(self) -> str:
        return self._namespace

    def package_dir(self, plugin_id: str) -> Optional[str]:
        """``<root>/<plugin-id>/<pkg>`` of the first root that holds the plugin's core, or None."""
        if plugin_id not in KNOWN_PLUGINS:
            raise RegistrationError(f"unknown plugin id {plugin_id!r}")
        pkg = KNOWN_PLUGINS[plugin_id]
        for root in self._search_paths:
            candidate = os.path.join(root, plugin_id, pkg)
            if os.path.isfile(os.path.join(candidate, "core", "__init__.py")):
                return candidate
        return None

    def import_core(self, plugin_id: str, pkg: str, module: str = "", *,
                    timeout: Optional[float] = None) -> ModuleType:
        """The plugin's ``core`` package, or its sub-module ``core.<module>``.

        Raises :class:`PluginUnavailableError` when the plugin is missing or
        broken, :class:`PluginBusyError` when another call is still importing
        it after ``timeout`` seconds (default: the :func:`lock_wait_limit` in
        effect, else no limit) or once the stop callback of that
        :func:`lock_wait_limit` is true, and :class:`RegistrationError` for an unknown
        plugin id, a package name that does not belong to it or an invalid
        module name.
        """
        _check_request(plugin_id, pkg, module)
        key = (plugin_id, module)
        wait = _LOCK_WAIT.get() if timeout is None else timeout
        lock = self._plugin_lock(plugin_id)
        if not acquire_lock(lock, wait, _LOCK_STOP.get()):
            raise PluginBusyError(plugin_id)
        try:
            cached = self._modules.get(key)
            if cached is not None:
                return cached
            reason = self._failures.get((plugin_id, "")) or self._failures.get(key)
            if reason is not None:
                raise PluginUnavailableError(plugin_id, reason)
            try:
                core = self._load_core(plugin_id, pkg)
                loaded = self._load_submodule(core, module) if module else core
            except _LoadFailure as failure:
                self._failures.setdefault(key, failure.reason)
                raise PluginUnavailableError(plugin_id, failure.reason) from None
            self._modules[key] = loaded
            return loaded
        finally:
            lock.release()

    def _plugin_lock(self, plugin_id: str) -> "threading.RLock":
        with self._lock:
            lock = self._plugin_locks.get(plugin_id)
            if lock is None:
                lock = self._plugin_locks[plugin_id] = threading.RLock()
            return lock

    def _ensure_namespace(self) -> None:
        with self._lock:
            if self._namespace in sys.modules:
                return
            root = types.ModuleType(self._namespace, "Plugin packages imported by bn-orchestrator-mcp.")
            spec = importlib.machinery.ModuleSpec(self._namespace, None, is_package=True)
            spec.submodule_search_locations = []
            root.__spec__ = spec
            root.__path__ = []
            sys.modules[self._namespace] = root

    def _fail_core(self, plugin_id: str, reason: str) -> _LoadFailure:
        self._failures[(plugin_id, "")] = reason
        return _LoadFailure(reason)

    def _load_core(self, plugin_id: str, pkg: str) -> ModuleType:
        key = (plugin_id, "")
        cached = self._modules.get(key)
        if cached is not None:
            return cached
        package_dir = self.package_dir(plugin_id)
        if package_dir is None:
            roots = ", ".join(self._search_paths) if self._search_paths else "no search roots"
            raise self._fail_core(
                plugin_id,
                f"{plugin_id}/{pkg}/core was not found ({roots}); set {ENV_EXTENSIONS_PATH} to the suite directory",
            )
        self._ensure_namespace()
        parent_name = f"{self._namespace}.{pkg}"
        parent = types.ModuleType(parent_name, f"Package {pkg!r} of plugin {plugin_id!r} (its __init__ is not run).")
        spec = importlib.machinery.ModuleSpec(parent_name, None, is_package=True)
        spec.submodule_search_locations = [package_dir]
        parent.__spec__ = spec
        parent.__path__ = [package_dir]
        parent.__package__ = parent_name
        version = static_version(os.path.join(package_dir, "__init__.py"))
        if version is not None:
            parent.__version__ = version  # type: ignore[attr-defined]
        sys.modules[parent_name] = parent
        try:
            importlib.invalidate_caches()
            with _binary_ninja_blocked():
                core = importlib.import_module(parent_name + ".core")
        except (Exception, SystemExit) as exc:  # a broken plugin must never take the server down
            self._purge(parent_name)
            raise self._fail_core(plugin_id, f"its core failed to import ({_describe_failure(exc)})") from None
        self._modules[key] = core
        return core

    def _load_submodule(self, core: ModuleType, module: str) -> ModuleType:
        name = f"{core.__name__}.{module}"
        try:
            with _binary_ninja_blocked():
                return importlib.import_module(name)
        except (Exception, SystemExit) as exc:
            self._purge(name)
            raise _LoadFailure(f"core module {module!r} failed to import ({_describe_failure(exc)})") from None

    @staticmethod
    def _purge(name: str, modules: Optional[Dict[str, Any]] = None) -> None:
        table = sys.modules if modules is None else modules
        prefix = name + "."
        # Snapshot first: other threads may import (and so mutate sys.modules) at the same time.
        for module_name in [item for item in tuple(table) if item == name or item.startswith(prefix)]:
            table.pop(module_name, None)

    def status(self, plugin_id: str, *, probe: bool = True) -> PluginStatus:
        """Availability of one plugin; ``probe`` imports its core to be sure."""
        if plugin_id not in KNOWN_PLUGINS:
            raise RegistrationError(f"unknown plugin id {plugin_id!r}")
        pkg = KNOWN_PLUGINS[plugin_id]
        package_dir = self.package_dir(plugin_id)
        if package_dir is None:
            return PluginStatus(plugin_id, pkg, STATE_UNAVAILABLE, reason="not found in the plugin search roots")
        plugin_dir = os.path.dirname(package_dir)
        name, version = read_plugin_manifest(plugin_dir)
        version = version or static_version(os.path.join(package_dir, "__init__.py"))
        if not probe:
            failed = self._failures.get((plugin_id, ""))
            loaded = (plugin_id, "") in self._modules
            if failed is not None:
                return PluginStatus(plugin_id, pkg, STATE_UNAVAILABLE, plugin_dir, version, name, failed)
            state = STATE_AVAILABLE if loaded else STATE_NOT_PROBED
            return PluginStatus(plugin_id, pkg, state, plugin_dir, version, name)
        try:
            core = self.import_core(plugin_id, pkg, timeout=PROBE_LOCK_WAIT_S)
        except PluginBusyError:
            return PluginStatus(plugin_id, pkg, STATE_NOT_PROBED, plugin_dir, version, name,
                                "its core is still being imported")
        except PluginUnavailableError as exc:
            return PluginStatus(plugin_id, pkg, STATE_UNAVAILABLE, plugin_dir, version, name, exc.reason)
        core_version = getattr(core, "__version__", None)
        if version is None and isinstance(core_version, str):
            version = core_version
        return PluginStatus(plugin_id, pkg, STATE_AVAILABLE, plugin_dir, version, name)

    def statuses(self, *, probe: bool = True) -> List[PluginStatus]:
        """:meth:`status` of every known plugin, sorted by plugin id."""
        return [self.status(plugin_id, probe=probe) for plugin_id in sorted(KNOWN_PLUGINS)]

    def reset(self) -> None:
        """Forget every import and failure and drop this manager's modules from ``sys.modules``.

        Meant for a manager that no call is using any more (tests, :func:`configure`).
        """
        with self._lock:
            self._modules.clear()
            self._failures.clear()
            self._purge(self._namespace)


# ---------------------------------------------------------------------------
# process-wide default
# ---------------------------------------------------------------------------

_default_lock = threading.Lock()
_default_manager: Optional[PluginManager] = None


def default_manager() -> PluginManager:
    """The process-wide manager (created from the environment on first use)."""
    global _default_manager
    with _default_lock:
        if _default_manager is None:
            _default_manager = PluginManager(search_paths_from_env())
        return _default_manager


def configure(search_paths: Sequence[str]) -> PluginManager:
    """Replace the process-wide manager by one over ``search_paths`` and return it."""
    global _default_manager
    manager = PluginManager(search_paths)
    with _default_lock:
        previous, _default_manager = _default_manager, manager
    if previous is not None:
        previous.reset()
    return manager


def import_core(plugin_id: str, pkg: str, module: str = "", *, timeout: Optional[float] = None) -> ModuleType:
    """Import ``<plugin_id>/<pkg>/core`` (or ``core.<module>``) through the process-wide manager.

    See :meth:`PluginManager.import_core`.
    """
    return default_manager().import_core(plugin_id, pkg, module, timeout=timeout)
