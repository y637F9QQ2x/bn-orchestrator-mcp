"""The tool registry: discovery, catalogue rules and dispatch.

:meth:`Registry.discover` imports every module of ``bn_orchestrator.adapters``
(except ``base`` and private ``_*`` modules), collects their ``TOOLS`` and
adds the built-in ``orchestrator.*`` tools: those of :mod:`.builtin` and the
orchestration meta-tools of the adapter package's ``_orchestrator`` module --
the one private module the registry imports, and the only one besides
:mod:`.builtin` that may define ``orchestrator.*`` tools.  Discovery fails
loudly (:class:`~bn_orchestrator.errors.RegistrationError`) when an adapter
module does not import, lacks ``TOOLS``, defines tools of another plugin, or
when two tools share a name (or an underscore alias) -- a half-registered
catalogue is never served.

Adapter modules must not import their plugin core at import time, so a
missing plugin still lists its tools; calling one returns
``plugin_unavailable``.

:meth:`Registry.dispatch` is the single entry point for calls.  Whatever a
handler does -- returns garbage, raises, produces data that violates its
``data_schema`` -- dispatch returns a valid, finalized, bounded envelope.
Orchestration meta-tools dispatch their steps through it as well, sharing the
file they loaded (``preloaded``) and tightening the output bounds of each step
(``limits``).
"""

from __future__ import annotations

import copy
import importlib
import itertools
import logging
import pkgutil
import threading
import time
from types import ModuleType
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from jsonschema.exceptions import best_match

from . import plugins
from .adapters.base import (
    _MAX_VALIDATION_ERRORS,
    ORCHESTRATOR_NAMESPACE,
    CallContext,
    ToolSpec,
    _json_path,
    call_scope,
    check_argument_bounds,
)
from .builtin import builtin_tools
from .config import _INT_FIELDS as _CONFIG_INT_FIELDS
from .config import Config
from .envelope import NONE, Limits, _child_path, check_envelope, failure, finalize
from .errors import (
    DeadlineExceededError,
    InputError,
    InternalError,
    OrchestratorError,
    RegistrationError,
    ToolNotFoundError,
    clip_text,
)
from .loader import LoadedBinary

__all__ = [
    "ADAPTERS_PACKAGE",
    "META_MODULE",
    "AbandonedCalls",
    "Registry",
    "alias_of",
    "discover_adapter_specs",
    "discover_meta_specs",
]

ADAPTERS_PACKAGE = "bn_orchestrator.adapters"
#: The private module of an adapter package that holds the orchestration meta-tools (``orchestrator.*``).
META_MODULE = "_orchestrator"
_SKIPPED_MODULES = frozenset({"base"})
# Room kept below the response limit for meta.elapsed_ms, which is added after finalization.
_TIMING_RESERVE = 64
# data_schema keywords a cut of meta.truncations can break at the cut value itself (a list or string kept shorter
# than the tool returned it); their errors at a truncated path come from the bounds, not from the tool.
_CUT_KEYWORDS: Dict[str, frozenset] = {
    "list": frozenset({"minItems", "contains", "minContains", "const", "enum"}),
    "string": frozenset({"minLength", "pattern", "format", "const", "enum"}),
}
_log = logging.getLogger("bn_orchestrator.registry")


def alias_of(name: str) -> str:
    """The underscore form of a canonical tool name (``pe-triage.scan`` -> ``pe-triage__scan``).

    Plugin ids never contain ``_`` and verbs never contain ``__``, so the
    mapping is reversible.
    """
    return name.replace(".", "__", 1)


def _import_package(package: str) -> ModuleType:
    try:
        return importlib.import_module(package)
    except Exception as exc:
        raise RegistrationError(f"the adapter package {package!r} failed to import: {exc}") from exc


def _module_tools(package: str, name: str) -> List[ToolSpec]:
    """``TOOLS`` of the module ``<package>.<name>``: a non-empty list of :class:`ToolSpec`, or a registration error."""
    try:
        module = importlib.import_module(f"{package}.{name}")
    except Exception as exc:
        raise RegistrationError(f"adapter module {name!r} failed to import: {type(exc).__name__}: {exc}") from exc
    tools = getattr(module, "TOOLS", None)
    if not isinstance(tools, list) or not tools or not all(isinstance(item, ToolSpec) for item in tools):
        raise RegistrationError(f"adapter module {name!r} must define TOOLS as a non-empty list of ToolSpec")
    return list(tools)


def discover_adapter_specs(package: str = ADAPTERS_PACKAGE) -> List[ToolSpec]:
    """Import every adapter module of ``package`` and return their tools (module order: by name)."""
    root = _import_package(package)
    specs: List[ToolSpec] = []
    for info in sorted(pkgutil.iter_modules(root.__path__), key=lambda item: item.name):
        if info.name in _SKIPPED_MODULES or info.name.startswith("_"):
            continue
        if info.ispkg:
            raise RegistrationError(f"adapter {info.name!r} must be a module, not a package")
        tools = _module_tools(package, info.name)
        for spec in tools:
            if spec.plugin == ORCHESTRATOR_NAMESPACE:
                raise RegistrationError(f"adapter module {info.name!r} may not define {spec.name!r}: the orchestrator.* "
                                        "names are reserved for the built-in tools")
            if spec.plugin.replace("-", "_") != info.name:
                raise RegistrationError(
                    f"adapter module {info.name!r} defines {spec.name!r}; a module may only define tools of the "
                    f"plugin it is named after ({info.name.replace('_', '-')!r})"
                )
        specs.extend(tools)
    return specs


def discover_meta_specs(package: str = ADAPTERS_PACKAGE) -> List[ToolSpec]:
    """The orchestration meta-tools of ``package``: ``TOOLS`` of its ``_orchestrator`` module ([] without one).

    The module may only define ``orchestrator.*`` tools; anything else is a
    :class:`RegistrationError`, as is a module that fails to import or lacks
    ``TOOLS``.
    """
    root = _import_package(package)
    found = [info for info in pkgutil.iter_modules(root.__path__) if info.name == META_MODULE]
    if not found:
        return []
    if found[0].ispkg:
        raise RegistrationError(f"adapter {META_MODULE!r} must be a module, not a package")
    tools = _module_tools(package, META_MODULE)
    for spec in tools:
        if spec.plugin != ORCHESTRATOR_NAMESPACE:
            raise RegistrationError(
                f"adapter module {META_MODULE!r} defines {spec.name!r}; it may only define "
                f"{ORCHESTRATOR_NAMESPACE}.* meta-tools"
            )
    return tools


class AbandonedCalls:
    """Tool calls the server gave up on -- at their hard time limit, or because the client cancelled them -- that
    are still running.

    Python cannot stop a thread: such a call runs on, holding its concurrency slot, until its code returns (cores
    stop soon when they check for cancellation, but one that does not check keeps its slot as long as it runs).
    This record makes such calls visible -- ``orchestrator.status`` lists them and the "no worker became free"
    error names them -- so that an operator can restart the server when they hold every worker.  Thread-safe.
    """

    REASONS = ("timeout", "cancelled")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._calls: Dict[int, Tuple[str, float, str]] = {}
        self._tokens = itertools.count(1)

    def add(self, tool: str, started: float, reason: str = "timeout") -> int:
        """Record a call of ``tool`` that started at ``started`` (monotonic) and was given up for ``reason``
        (one of :attr:`REASONS`); returns its token."""
        if reason not in self.REASONS:
            raise ValueError(f"reason must be one of {', '.join(self.REASONS)}")
        with self._lock:
            token = next(self._tokens)
            self._calls[token] = (tool, started, reason)
            return token

    def remove(self, token: int) -> None:
        """Forget the call of ``token`` (its thread ended)."""
        with self._lock:
            self._calls.pop(token, None)

    def snapshot(self) -> List[Dict[str, Any]]:
        """The calls still running, oldest first: ``{"tool", "running_s", "reason"}``."""
        now = time.monotonic()
        with self._lock:
            calls = sorted(self._calls.values(), key=lambda item: item[1])
        return [{"tool": tool, "running_s": round(max(0.0, now - started), 1), "reason": reason}
                for tool, started, reason in calls]


class Registry:
    """The set of tools a server offers, with the configuration they run under."""

    def __init__(self, specs: Iterable[ToolSpec] = (), config: Optional[Config] = None) -> None:
        self._config = config if config is not None else Config()
        self._specs: Dict[str, ToolSpec] = {}
        self._aliases: Dict[str, str] = {}
        #: Calls the server gave up on whose threads still run (see :class:`AbandonedCalls`).
        self.abandoned = AbandonedCalls()
        for spec in specs:
            self.add(spec)

    @classmethod
    def discover(
        cls,
        config: Optional[Config] = None,
        *,
        package: str = ADAPTERS_PACKAGE,
        include_builtins: bool = True,
        configure_plugins: bool = True,
    ) -> "Registry":
        """Build the registry of all adapters (and the built-in and meta ``orchestrator.*`` tools).

        ``config`` defaults to :meth:`Config.from_env`.  With
        ``configure_plugins`` the process-wide plugin manager is pointed at
        ``config.extension_paths``.  ``include_builtins`` adds the tools of
        :mod:`.builtin` and the meta-tools of ``package``'s ``_orchestrator``
        module (see :func:`discover_meta_specs`).
        """
        cfg = config if config is not None else Config.from_env()
        if configure_plugins:
            plugins.configure(cfg.extension_paths)
        specs = discover_adapter_specs(package)
        if include_builtins:
            specs = builtin_tools() + discover_meta_specs(package) + specs
        return cls(specs, cfg)

    # -- catalogue ----------------------------------------------------------

    def add(self, spec: ToolSpec) -> None:
        """Add one tool; a name or alias collision raises :class:`RegistrationError`."""
        if not isinstance(spec, ToolSpec):
            raise RegistrationError(f"only ToolSpec objects can be registered, not {type(spec).__name__}")
        alias = alias_of(spec.name)
        for name in (spec.name, alias):
            if name in self._specs or name in self._aliases:
                raise RegistrationError(f"duplicate tool name {spec.name!r} (collides with an existing tool)")
        self._specs[spec.name] = spec
        self._aliases[alias] = spec.name

    @property
    def config(self) -> Config:
        return self._config

    def list_tools(self) -> List[ToolSpec]:
        """Every tool, sorted by canonical name."""
        return [self._specs[name] for name in sorted(self._specs)]

    def names(self) -> List[str]:
        return sorted(self._specs)

    def get(self, name: str) -> Optional[ToolSpec]:
        """The tool with this canonical name."""
        return self._specs.get(name)

    def resolve(self, name: str) -> Optional[ToolSpec]:
        """The tool with this canonical name or underscore alias."""
        spec = self._specs.get(name)
        if spec is None:
            canonical = self._aliases.get(name)
            spec = self._specs.get(canonical) if canonical is not None else None
        return spec

    def exposed_name(self, spec: ToolSpec) -> str:
        """The name ``tools/list`` shows for ``spec`` under the configured naming style."""
        return alias_of(spec.name) if self._config.tool_name_style == "underscore" else spec.name

    def timeout_for(self, spec: ToolSpec) -> float:
        """The tool's time limit: its own ``timeout_s`` when shorter than the server-wide limit."""
        limit = self._config.tool_timeout_s
        return min(float(spec.timeout_s), limit) if spec.timeout_s is not None else limit

    # -- dispatch -----------------------------------------------------------

    def _limits(self, override: Optional[Limits] = None) -> Limits:
        """The configured output bounds, lowered field by field to ``override`` (which can never raise them)."""
        limits = self._config.limits()
        if override is not None:
            limits = Limits(
                max_list_items=min(limits.max_list_items, override.max_list_items),
                max_string_chars=min(limits.max_string_chars, override.max_string_chars),
                max_depth=min(limits.max_depth, override.max_depth),
                max_response_bytes=min(limits.max_response_bytes, override.max_response_bytes),
            )
        if not self._config.include_timing:
            return limits
        return Limits(
            max_list_items=limits.max_list_items,
            max_string_chars=limits.max_string_chars,
            max_depth=limits.max_depth,
            max_response_bytes=max(1, limits.max_response_bytes - _TIMING_RESERVE),
        )

    def _call_config(self, override: Optional[Limits]) -> Config:
        """The configuration a call's context carries: the registry's, its output bounds lowered to ``override``.

        A ``define_tool`` handler finalizes its envelope at ``ctx.config.limits()`` before :meth:`_invoke` applies
        the call's limits; carrying the lowered bounds lets a step whose output fits once cut be cut instead of
        refused as too large at the full configured bounds.  Each value stays in the range the configuration
        accepts (the registry's own finalize still applies the exact override).
        """
        config = self._config
        if override is None:
            return config
        changes: Dict[str, int] = {}
        for name in ("max_list_items", "max_string_chars", "max_response_bytes"):
            current = getattr(config, name)
            lowered = max(_CONFIG_INT_FIELDS[name][1], min(current, getattr(override, name)))
            if lowered < current:
                changes[name] = lowered
        if not changes:
            return config
        # A copy, not ``dataclasses.replace``: that would run ``Config.__post_init__`` again, re-resolving the
        # allowed roots fixed at start-up (a root replaced by a link since then would move the file sandbox) and
        # touching the file system on every call.  The lowered values are already in the accepted ranges.
        lowered_config = copy.copy(config)
        for name, value in changes.items():
            object.__setattr__(lowered_config, name, value)
        return lowered_config

    def _timed(self, envelope: Dict[str, Any], started: float) -> Dict[str, Any]:
        if self._config.include_timing:
            envelope["meta"]["elapsed_ms"] = round((time.monotonic() - started) * 1000.0, 3)
        return envelope

    def dispatch(
        self,
        name: Any,
        arguments: Any,
        *,
        deadline: Optional[float] = None,
        cancel_event: Optional[threading.Event] = None,
        preloaded: Optional[Mapping[str, LoadedBinary]] = None,
        limits: Optional[Limits] = None,
        timeout_s: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Run a tool and return its finalized envelope.  Never raises.

        ``deadline`` (a :func:`time.monotonic` value) and ``cancel_event`` let
        the server share the call's time budget and cancellation with the
        implementation (see :class:`~bn_orchestrator.adapters.base.CallContext`).

        Orchestration meta-tools run their steps through here.  ``preloaded``
        maps paths to files the meta-tool already read through the secure
        loader of *this* registry (same policy): the step reuses those bytes
        instead of reading the file again, so every step sees the same
        snapshot.  ``limits`` lowers the output bounds of the call, and
        ``timeout_s`` its time limit (the step's budget, which time-out
        messages then state); neither can raise the configured values.
        """
        started = time.monotonic()
        override = limits
        limits = self._limits(override)
        spec = self.resolve(name) if isinstance(name, str) else None
        if spec is None:
            shown = clip_text(name, 128) if isinstance(name, str) and name else "(unnamed)"
            error = ToolNotFoundError(f"no tool is named {shown!r}; orchestrator.catalog lists the tools")
            return self._timed(finalize(failure(shown, NONE, error), limits), started)
        timeout = self.timeout_for(spec)
        if timeout_s is not None:
            timeout = max(0.0, min(timeout, float(timeout_s)))
        ctx = CallContext(
            spec.name,
            spec.requirement,
            self._call_config(override),
            timeout_s=timeout,
            # the tool's own (shorter) limit holds also when the caller passes a later deadline
            deadline=min(deadline, started + timeout) if deadline is not None else started + timeout,
            cancel_event=cancel_event,
            registry=self,
            preloaded=preloaded,
        )
        with call_scope(ctx):
            envelope = self._invoke(spec, arguments, ctx, limits)
        return self._timed(envelope, started)

    def _invoke(self, spec: ToolSpec, arguments: Any, ctx: CallContext, limits: Limits) -> Dict[str, Any]:
        try:
            if not isinstance(arguments, dict):
                raise InputError("the arguments must be a JSON object")
            check_argument_bounds(arguments)
        except OrchestratorError as exc:
            return finalize(failure(spec.name, spec.requirement, exc, meta=ctx.meta()), limits)
        try:
            envelope = spec.handler(arguments)
        except (Exception, SystemExit) as exc:  # a handler broke the contract; contain it
            _log.error("%s raised %s instead of returning an envelope", spec.name, type(exc).__name__, exc_info=True)
            error = InternalError(f"{spec.name} failed unexpectedly ({type(exc).__name__}); the server log has details")
            return finalize(failure(spec.name, spec.requirement, error, warnings=ctx.warnings, meta=ctx.meta()), limits)
        try:
            check_envelope(envelope)
            if envelope["tool"] != spec.name or envelope["requirement"] != spec.requirement:
                raise InternalError(
                    f"the envelope names {envelope['tool']!r}/{envelope['requirement']!r} instead of "
                    f"{spec.name!r}/{spec.requirement!r}"
                )
            if ctx.bytes_read > envelope["meta"]["bytes_read"]:
                envelope["meta"]["bytes_read"] = ctx.bytes_read
            # the cuts the handler already made: this finalize may cut meta.truncations itself to the list bound
            earlier_cuts = envelope["meta"].get("truncations")
            envelope = finalize(envelope, limits)
            if envelope["ok"]:
                _check_data(spec, envelope, earlier_cuts)
        except OrchestratorError as exc:
            _log.error("%s returned an invalid result: %s", spec.name, exc.message)
            error = InternalError(f"{spec.name} returned an invalid result: {exc.message}")
            return finalize(failure(spec.name, spec.requirement, error, meta=ctx.meta()), limits)
        return envelope

    def failure_envelope(self, spec: ToolSpec, error: OrchestratorError, *, started: float) -> Dict[str, Any]:
        """A finalized failure envelope of ``spec`` for ``error`` (used by the server outside :meth:`dispatch`)."""
        return self._timed(finalize(failure(spec.name, spec.requirement, error), self._limits()), started)

    def timeout_envelope(self, spec: ToolSpec, *, started: float, waited_for_worker: bool = False) -> Dict[str, Any]:
        """The envelope the server returns when a call overruns its hard time limit (or never got a worker)."""
        timeout = self.timeout_for(spec)
        details: Dict[str, Any] = {"timeout_s": timeout}
        if waited_for_worker:
            workers = self._config.max_concurrency
            abandoned = self.abandoned.snapshot()
            running = f"{workers} tool calls were already running"
            if abandoned:
                shown = ", ".join(f"{item['tool']} ({item['reason']}, running {item['running_s']:g} s)"
                                  for item in abandoned[:5])
                running += f"; {len(abandoned)} of them were given up but still run: {shown}"
                details["abandoned_calls"] = len(abandoned)
            message = f"no worker became free within {timeout:g} s ({running}); try again later"
            if len(abandoned) >= workers:
                message += ", or restart the server: calls it gave up on hold every worker until they end"
        else:
            message = (
                f"{spec.name} did not finish within its time limit of {timeout:g} s; narrow the request or raise "
                "BN_ORCH_TOOL_TIMEOUT_S"
            )
        return self.failure_envelope(spec, DeadlineExceededError(message, details=details), started=started)


def _check_data(spec: ToolSpec, envelope: Mapping[str, Any], earlier_cuts: Any = None) -> None:
    """:meth:`ToolSpec.check_data` of a finalized envelope's data, tolerating the cuts of ``meta.truncations``.

    A list or string cut to the output bounds can fall below a ``minItems``, ``minLength`` (and similar) of the
    tool's data_schema; such an error at a truncated path is the documented truncation, not an invalid result.
    ``earlier_cuts`` are the records of the handler's envelope before the final cut.  Every other violation is
    reported as before.  By design, a ``pattern``, ``format``, ``const`` or ``enum`` error at a cut path is
    tolerated even when the uncut value would already have violated it: only the cut value is left to check.
    """
    meta = envelope["meta"]
    records: List[Any] = []
    if meta.get("truncated") is True:
        for found in (meta.get("truncations"), earlier_cuts):
            if isinstance(found, list):
                records.extend(found)
    validator = getattr(spec, "_data_validator", None)
    if not records or validator is None:
        spec.check_data(envelope["data"])
        return
    cut: Dict[str, set] = {}
    for record in records:
        if isinstance(record, dict) and isinstance(record.get("path"), str) and record.get("kind") in _CUT_KEYWORDS:
            cut.setdefault(record["path"], set()).add(record["kind"])

    def from_a_cut(error: Any) -> bool:
        if error.validator in ("anyOf", "oneOf") and error.context:
            return all(from_a_cut(item) for item in error.context)
        kinds = cut.get(_cut_path(error.absolute_path), ())
        return any(error.validator in _CUT_KEYWORDS[kind] for kind in kinds)

    # the cap counts the errors left once the cuts' own are dropped, so cut values cannot hide a real violation
    errors = (item for item in validator.iter_errors(envelope["data"]) if not from_a_cut(item))
    error = best_match(itertools.islice(errors, _MAX_VALIDATION_ERRORS))
    if error is not None:
        location = _json_path(list(error.absolute_path))
        raise InternalError(f"{spec.name} returned data that violates its data_schema at {location}: "
                            f"{clip_text(error.message, 300)}")


def _cut_path(parts: Iterable[Any]) -> str:
    """The ``meta.truncations`` path of a location in the data, written exactly as :func:`finalize` writes it."""
    path = "$.data"
    for part in parts:
        path = f"{path}[{part}]" if isinstance(part, int) else _child_path(path, str(part))
    return path
