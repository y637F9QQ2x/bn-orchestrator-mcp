"""The MCP server: ``initialize``, ``tools/list`` and ``tools/call`` over stdio.

Built on the official MCP Python SDK's low-level server, which performs the
JSON-RPC 2.0 session and the ``initialize`` handshake (protocol version
negotiation, capabilities, ``instructions``).  This module adds:

* ``tools/list`` -- every registered tool with its title, a description that
  states its requirement, the input schema, an output schema (the envelope)
  and read-only annotations, in one page (a client-supplied cursor is
  rejected with ``-32602``).
* ``tools/call`` -- an unknown tool is a JSON-RPC error (``-32602``), as the
  MCP specification prescribes; anything else returns a ``CallToolResult``
  whose ``structuredContent`` is the envelope, whose text content is the same
  envelope as JSON, and whose ``isError`` is ``not envelope.ok`` (invalid
  arguments therefore come back as tool errors the model can correct).
* Bounds: each call runs in its own daemon worker thread, started only once a
  concurrency slot is free (:class:`ConcurrencySlots`; a slot is held until the
  thread really ends), under a hard time limit (the tool's limit plus a grace
  period); the implementation sees the same deadline and the client's
  cancellation through its :class:`~bn_orchestrator.adapters.base.CallContext`.
  A call that overruns the hard limit is abandoned: its daemon thread keeps its
  slot until it ends (``registry.abandoned`` records it meanwhile, so that
  ``orchestrator.status`` and the "no worker became free" error can name it),
  never blocks the event loop or the transport, and never keeps the process
  alive once the client has gone.  Results are bounded by the envelope limits;
  incoming messages by the transport.

All protocol and transport code lives here and in :mod:`.transport`; plugin
cores and adapters never depend on it.
"""

from __future__ import annotations

import argparse
import copy
import io
import json
import logging
import os
import sys
import threading
import time
from typing import Any, BinaryIO, Dict, List, Optional, Sequence

import anyio
import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.shared.exceptions import McpError

from . import SERVER_NAME, __version__, plugins
from .adapters.base import REQUIREMENT_HELP, ToolSpec
from .config import Config
from .envelope import BN_ANALYSIS, envelope_schema, to_json
from .errors import ConfigError, InternalError, RegistrationError, clip_text
from .loader import FILE_ACCESS_DISABLED
from .registry import Registry
from .transport import DEFAULT_MAX_PENDING_BYTES, DEFAULT_MAX_PENDING_CALLS, stdio_transport

__all__ = [
    "INSTRUCTIONS",
    "ConcurrencySlots",
    "build_server",
    "call_result",
    "main",
    "mcp_tool",
    "pending_limits",
    "render_description",
    "run_tool",
    "serve",
]

#: Extra time the server waits beyond a tool's own limit before it abandons the call.
HARD_TIMEOUT_GRACE_S = 5.0
#: Polling interval (doubling from the minimum to the maximum) while a call waits for a
#: concurrency slot or for its worker thread to finish.
_POLL_MIN_S = 0.001
_POLL_MAX_S = 0.02
META_PREFIX = "bn-orchestrator/"
ENV_LOG_LEVEL = "BN_ORCH_LOG_LEVEL"
_log = logging.getLogger("bn_orchestrator.server")

INSTRUCTIONS = """\
bn-orchestrator-mcp runs the pure-Python analysis cores of a Binary Ninja extension suite. It contains no \
Binary Ninja: it cannot disassemble, lift or decompile code by itself.

Every tool declares a requirement (stated in its description and listed by orchestrator.catalog):
- raw_bytes: pass `path`, an absolute path on the machine that runs this server. The server reads the file \
itself (read-only, never executed) from the directories in BN_ORCH_ALLOWED_ROOTS.
- bn_analysis: pass `analysis`, data you obtained from Binary Ninja, for example through a Binary Ninja MCP \
server; each such tool names the Binary Ninja tools that provide its data (bn_sources). Results are only as \
complete as the data supplied. Never invent or approximate analysis data.
- none: everything the tool needs is in its arguments.

Write addresses and other 64-bit values as 0x hex strings ("0x140001000"): integers in arguments are accepted \
only up to 2^53-1 in magnitude, the range every JSON parser holds exactly.

Every result is a JSON envelope {ok, tool, requirement, data, warnings, error, meta}. Check ok; on failure \
error.code says why (invalid_input, invalid_path, file_not_found, access_denied, unsupported_binary, \
plugin_unavailable, analysis_failed, limit_exceeded, timeout, cancelled, unknown_tool, internal_error). \
meta.truncated = true means the data is incomplete; page with offset/limit where a tool offers them.

Start with orchestrator.list_capabilities: every tool with its requirement, inputs and availability on this \
host (orchestrator.status reports the configuration). orchestrator.analyze gives a file a first look with the \
whole raw_bytes battery and returns one deduplicated report with a short synthesis; orchestrator.run_pipeline \
runs several tools in order in one call, sharing one read of the file."""


# ---------------------------------------------------------------------------
# MCP objects
# ---------------------------------------------------------------------------

def render_description(spec: ToolSpec) -> str:
    """The tool description shown to clients: the adapter's text plus the requirement contract."""
    lines = [spec.description.strip(), "", f"Requirement: {spec.requirement}. {REQUIREMENT_HELP[spec.requirement]}"]
    if spec.requirement == BN_ANALYSIS:
        lines.append(f"Binary Ninja MCP tools that provide the data: {', '.join(spec.bn_sources)}.")
    lines.append("Result: a JSON envelope; check `ok`, and `meta.truncated` for incomplete data.")
    return "\n".join(lines)


def mcp_tool(spec: ToolSpec, registry: Registry) -> types.Tool:
    """The ``tools/list`` entry of ``spec``."""
    meta = {
        META_PREFIX + "canonical-name": spec.name,
        META_PREFIX + "plugin": spec.plugin,
        META_PREFIX + "requirement": spec.requirement,
        META_PREFIX + "bn-sources": list(spec.bn_sources),
    }
    return types.Tool(
        name=registry.exposed_name(spec),
        title=spec.title,
        description=render_description(spec),
        inputSchema=copy.deepcopy(dict(spec.input_schema)),
        outputSchema=envelope_schema(spec.data_schema),
        annotations=types.ToolAnnotations(title=spec.title, readOnlyHint=True, openWorldHint=False),
        **{"_meta": meta},
    )


def call_result(envelope: Dict[str, Any]) -> types.CallToolResult:
    """The ``tools/call`` result carrying ``envelope`` (structured and as JSON text)."""
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=to_json(envelope))],
        structuredContent=envelope,
        isError=not envelope["ok"],
    )


class ConcurrencySlots:
    """Bounds the tool calls running at once.

    A call takes a slot *before* its worker thread is started, and the thread
    holds the slot until it really finishes -- also after the server abandoned
    it at the hard time limit -- so runaway calls keep counting against the
    limit, cannot pile up, and the number of tool threads never exceeds
    ``count``.  Waiting for a slot happens on the event loop (polling), so
    queued calls occupy no thread at all.  (anyio's capacity limiter releases a
    token as soon as the awaiting task is cancelled, and its worker threads are
    not daemon threads, so neither is used for tool calls.)
    """

    def __init__(self, count: int) -> None:
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise ValueError("count must be a positive integer")
        self.count = count
        self._semaphore = threading.BoundedSemaphore(count)

    def try_acquire(self) -> bool:
        """Take a free slot without waiting; True when one was taken."""
        return self._semaphore.acquire(blocking=False)

    async def acquire(self, deadline: float) -> bool:
        """Wait (without blocking the event loop) for a slot until ``deadline`` (monotonic); True when one was taken.

        A free slot is taken even when the deadline has already passed.
        Cancelling the awaiting task ends the wait without taking a slot.
        """
        delay = _POLL_MIN_S
        while not self.try_acquire():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            await anyio.sleep(min(delay, remaining))
            delay = min(delay * 2, _POLL_MAX_S)
        return True

    def release(self) -> None:
        self._semaphore.release()


async def _wait_for(event: threading.Event) -> None:
    """Return once ``event`` (set by a worker thread) is set, polling without blocking the event loop."""
    delay = _POLL_MIN_S
    while not event.is_set():
        await anyio.sleep(delay)
        delay = min(delay * 2, _POLL_MAX_S)


async def run_tool(registry: Registry, spec: ToolSpec, arguments: Any, slots: ConcurrencySlots) -> Dict[str, Any]:
    """Dispatch one call in its own daemon worker thread under the concurrency limit and the hard time limit.

    Always returns an envelope; only the cancellation of the awaiting task
    (the client cancelled the request, or the session is shutting down)
    propagates, after the implementation was asked to stop.
    """
    started = time.monotonic()
    timeout = registry.timeout_for(spec)
    if not await slots.acquire(started + timeout):  # waiting for a worker has a limit of its own
        return registry.timeout_envelope(spec, started=started, waited_for_worker=True)
    # The call's own time limit starts once it has a worker: time spent queueing behind other calls (often
    # given-up ones) is not the tool's, so it neither shortens the run nor makes the time-out blame the tool.
    deadline = time.monotonic() + timeout
    cancel_event = threading.Event()
    finished = threading.Event()
    outcome: Dict[str, Dict[str, Any]] = {}
    # Whether the worker ended, and the token of the call in registry.abandoned once it was given up -- both
    # under one lock, so a call that ends just as it is given up is never left on record.
    record_lock = threading.Lock()
    record: Dict[str, Any] = {"ended": False, "token": None}

    def give_up(reason: str) -> None:
        cancel_event.set()  # ask the implementation to stop
        with record_lock:
            if not record["ended"]:
                record["token"] = registry.abandoned.add(spec.name, started, reason)

    def work() -> None:
        try:
            outcome["envelope"] = registry.dispatch(spec.name, arguments, deadline=deadline, cancel_event=cancel_event)
        except BaseException as exc:  # dispatch never raises; contain a defect rather than lose the response
            _log.error("dispatching %s raised %s", spec.name, type(exc).__name__, exc_info=True)
            error = InternalError(f"{spec.name} failed unexpectedly ({type(exc).__name__}); the server log has details")
            outcome["envelope"] = registry.failure_envelope(spec, error, started=started)
        finally:
            with record_lock:
                record["ended"] = True
                token = record["token"]
            if token is not None:
                registry.abandoned.remove(token)
                _log.warning("the given-up call of %s ended after %.1f s; its worker is free again", spec.name,
                             time.monotonic() - started)
            slots.release()
            finished.set()

    # A daemon thread: a call abandoned at the hard time limit must never keep the process alive
    # after the client has gone (anyio's worker threads are not daemon threads).
    worker = threading.Thread(target=work, name=f"bn-orchestrator call {spec.name}", daemon=True)
    try:
        worker.start()
    except RuntimeError as exc:  # the operating system refused another thread
        slots.release()
        _log.error("could not start a worker thread for %s: %s", spec.name, exc)
        error = InternalError(f"the server could not start a worker thread for {spec.name}; try again later")
        return registry.failure_envelope(spec, error, started=started)
    try:
        with anyio.fail_after(max(0.0, deadline + HARD_TIMEOUT_GRACE_S - time.monotonic())):
            await _wait_for(finished)
    except TimeoutError:
        if finished.is_set() and "envelope" in outcome:  # it finished during the last poll: keep its result
            return outcome["envelope"]
        give_up("timeout")
        _log.warning("%s overran its hard time limit; the call was abandoned (its worker stays busy until it ends)",
                     spec.name)
        return registry.timeout_envelope(spec, started=started)
    except BaseException:
        give_up("cancelled")  # client cancellation or shutdown
        raise
    return outcome["envelope"]


def build_server(registry: Registry) -> Server:
    """An MCP low-level server exposing ``registry``."""
    server: Server = Server(SERVER_NAME, version=__version__, instructions=INSTRUCTIONS)
    tools = [mcp_tool(spec, registry) for spec in registry.list_tools()]
    slots = ConcurrencySlots(registry.config.max_concurrency)

    async def list_tools(request: Optional[types.ListToolsRequest]) -> types.ServerResult:
        params = request.params if request is not None else None
        if params is not None and params.cursor is not None:
            raise McpError(
                types.ErrorData(code=types.INVALID_PARAMS, message="Invalid cursor: tools/list returns every tool in one page")
            )
        return types.ServerResult(types.ListToolsResult(tools=list(tools)))

    async def call_tool(request: types.CallToolRequest) -> types.ServerResult:
        name = request.params.name
        spec = registry.resolve(name)
        if spec is None:
            raise McpError(types.ErrorData(code=types.INVALID_PARAMS, message=f"Unknown tool: {clip_text(name, 128)}"))
        arguments = request.params.arguments if request.params.arguments is not None else {}
        started = time.monotonic()
        try:
            return types.ServerResult(call_result(await run_tool(registry, spec, arguments, slots)))
        except Exception as exc:  # a defect; the SDK would answer with the non-standard JSON-RPC error code 0
            _log.error("tools/call %s failed: %s", spec.name, type(exc).__name__, exc_info=True)
            error = InternalError(f"{spec.name} failed unexpectedly ({type(exc).__name__}); the server log has details")
            return types.ServerResult(call_result(registry.failure_envelope(spec, error, started=started)))

    server.request_handlers[types.ListToolsRequest] = list_tools
    server.request_handlers[types.CallToolRequest] = call_tool
    return server


def pending_limits(config: Config) -> Dict[str, int]:
    """The transport's bounds on ``tools/call`` requests in progress for ``config``.

    Enough calls to keep every worker busy several times over, and room for two requests of the largest
    accepted size (one is always accepted when no call is in progress).
    """
    return {
        "max_pending_calls": max(DEFAULT_MAX_PENDING_CALLS, 8 * config.max_concurrency),
        "max_pending_bytes": max(DEFAULT_MAX_PENDING_BYTES, 2 * config.max_message_bytes),
    }


async def serve(registry: Registry, stdin: BinaryIO, stdout: BinaryIO) -> None:
    """Serve ``registry`` over the given binary streams until the client closes the input."""
    server = build_server(registry)
    config = registry.config
    async with stdio_transport(stdin, stdout, max_message_bytes=config.max_message_bytes,
                               **pending_limits(config)) as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())


# ---------------------------------------------------------------------------
# command line
# ---------------------------------------------------------------------------

def catalogue(registry: Registry) -> List[Dict[str, Any]]:
    """The ``tools/list`` entries as plain JSON objects."""
    return [mcp_tool(spec, registry).model_dump(by_alias=True, exclude_none=True) for spec in registry.list_tools()]


def _configure_logging() -> None:
    name = os.environ.get(ENV_LOG_LEVEL, "WARNING").strip().upper() or "WARNING"
    level = logging.getLevelName(name)
    logging.basicConfig(
        stream=sys.stderr,
        level=level if isinstance(level, int) else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    if not isinstance(level, int):
        _log.warning("%s=%r is not a logging level; using WARNING", ENV_LOG_LEVEL, name)


def _isolate_stdout() -> BinaryIO:  # pragma: no cover - rewires process descriptors; covered by the stdio end-to-end test
    """Reserve file descriptor 1 for the protocol; stray output (``print`` in any code) goes to stderr."""
    sys.stdout.flush()
    try:
        protocol_fd = os.dup(sys.stdout.fileno())
        os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
        stream: BinaryIO = os.fdopen(protocol_fd, "wb")
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
        stream = sys.stdout.buffer
    sys.stdout = sys.stderr
    return stream


def _parse_args(argv: Optional[Sequence[str]]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="bn-orchestrator-mcp",
        description="MCP server (stdio) over the analysis cores of a Binary Ninja extension suite.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--list-tools", action="store_true", help="print the tools/list catalogue as JSON and exit")
    parser.add_argument(
        "--check",
        action="store_true",
        help="probe every plugin core, print orchestrator.status as JSON and exit "
        "(exit status 1 when a plugin that has tools is unavailable)",
    )
    return parser.parse_args(argv)


def _check_healthy(registry: Registry, envelope: Dict[str, Any]) -> bool:
    """The ``--check`` verdict: the status call succeeded and every plugin that has tools is available.

    Read from the plugin manager as well as from the envelope, because the envelope's plugin rows are cut at
    BN_ORCH_MAX_LIST_ITEMS and an unavailable plugin past the cut must still make the check fail.
    """
    if not envelope["ok"]:
        return False
    if any(row["tools"] and row["state"] != plugins.STATE_AVAILABLE for row in envelope["data"]["plugins"]):
        return False
    manager = plugins.default_manager()
    with_tools = sorted({spec.plugin for spec in registry.list_tools()} & set(plugins.KNOWN_PLUGINS))
    # The status call probed every plugin, so this reads the recorded outcome without importing again.
    return all(manager.status(plugin_id, probe=False).state == plugins.STATE_AVAILABLE for plugin_id in with_tools)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Console entry point ``bn-orchestrator-mcp``."""
    args = _parse_args(argv)
    _configure_logging()
    try:
        config = Config.from_env()
        registry = Registry.discover(config)
    except (ConfigError, RegistrationError) as exc:
        print(f"bn-orchestrator-mcp: {exc.message}", file=sys.stderr)
        return 2
    for path in config.missing_extension_paths:
        _log.warning("BN_EXTENSIONS_PATH entry %s does not exist; it is not searched for plugins", path)
    if args.list_tools:
        print(json.dumps(catalogue(registry), indent=2, sort_keys=True))
        return 0
    if args.check:
        envelope = registry.dispatch("orchestrator.status", {"probe_plugins": True})
        # ASCII-escaped (like --list-tools), so the report never depends on the console's code page.
        print(json.dumps(envelope, sort_keys=True, indent=2, allow_nan=False))
        return 0 if _check_healthy(registry, envelope) else 1
    if config.file_access == FILE_ACCESS_DISABLED:
        _log.warning("file access is disabled; set BN_ORCH_ALLOWED_ROOTS so raw_bytes tools can read files")
    protocol_out = _isolate_stdout()
    try:
        anyio.run(serve, registry, sys.stdin.buffer, protocol_out)
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":  # pragma: no cover - ``python -m bn_orchestrator.server``; covered by the stdio end-to-end test
    raise SystemExit(main())
