"""Bounded JSON-RPC 2.0 over stdio for the MCP SDK.

A drop-in replacement for ``mcp.server.stdio.stdio_server`` that hardens the
input side:

* **Bounded messages.**  A line longer than ``max_message_bytes`` is discarded
  in pieces (memory stays bounded) and answered with ``-32600 Invalid
  Request``; the SDK reader would buffer an arbitrarily long line.
* **Proper JSON-RPC errors.**  Invalid UTF-8 or invalid JSON is answered with
  ``-32700 Parse error``, valid JSON that is not a JSON-RPC message with
  ``-32600 Invalid Request`` (``id`` is echoed when it can be read, else
  ``null``), and a request for a method MCP does not define with ``-32601
  Method not found`` (the SDK would answer ``-32602``), instead of only being
  logged.  A message with a method and an ``id`` that is neither a string nor
  an integer (MCP forbids ``null``) is a request, not a notification, so it is
  answered with ``-32600`` too (the SDK would drop it as a notification).  A
  malformed *response* from the client, or one to a request this server never
  sent, is logged and dropped: a response is never answered (the SDK would
  report an unsolicited one with a log notification, although the server does
  not declare the ``logging`` capability).  A request other than ``ping``
  before ``initialize`` is answered with ``-32002`` (server not initialized;
  the SDK would answer ``-32602 Invalid request parameters``).
* **Cancellation.**  When the client cancels a request in progress
  (``notifications/cancelled``), the response the session still produces for
  it -- the SDK sends an error with code ``0`` -- is not written: MCP asks the
  receiver of a cancellation not to answer the cancelled request, and a client
  that already forgot the request would report the answer as unknown.
* **Bounded parsing.**  Before a line reaches the JSON parser its ``{``/``[``
  and ``,`` characters are counted (a fast scan of all of them; only when that
  exceeds a limit are they counted again without those inside strings, see
  :mod:`.jsonscan`): a parsed empty object costs about 50 times its two bytes
  of JSON, so a line with more than ``MAX_MESSAGE_CONTAINERS`` objects and
  arrays or ``MAX_MESSAGE_SEPARATORS`` values is answered with ``-32600``
  unparsed.
* **Bounded backlog.**  The SDK starts a task for every request at once and a
  ``tools/call`` holds its parsed arguments while it waits for a worker, so
  without a bound a client could pile up requests until memory runs out.
  ``tools/call`` requests in progress are limited in number
  (``max_pending_calls``) and in size (``max_pending_bytes``: their line
  lengths plus a share per object and array); a request beyond either is
  answered at once with ``-32000`` (server busy) -- unless no call is in
  progress, so one valid request is always accepted.  A request whose ``id``
  is still in use by a request in progress is answered with ``-32600``
  (MCP forbids reusing an id within a session; the SDK would confuse the two).
* **Clean shutdown.**  stdin is read and stdout written by daemon threads,
  so a blocked read or write never keeps the process alive; responses
  already queued when the session ends are still written (for at most a few
  seconds, even when the client stopped reading).

Messages are newline-delimited UTF-8 JSON, one per line, as the MCP stdio
transport specifies; blank lines are ignored.
"""

from __future__ import annotations

import json
import logging
import queue
import re
import sys
import threading
import typing
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, BinaryIO, Dict, FrozenSet, Optional, Set, Tuple, Union

import anyio
import mcp.types as types
from anyio.streams.memory import MemoryObjectReceiveStream, MemoryObjectSendStream
from mcp.shared.message import SessionMessage

from . import jsonscan
from .errors import clip_text

__all__ = [
    "DEFAULT_MAX_MESSAGE_BYTES",
    "DEFAULT_MAX_PENDING_BYTES",
    "DEFAULT_MAX_PENDING_CALLS",
    "MAX_MESSAGE_CONTAINERS",
    "MAX_MESSAGE_SEPARATORS",
    "SERVER_BUSY",
    "SERVER_NOT_INITIALIZED",
    "read_message",
    "stdio_transport",
]

DEFAULT_MAX_MESSAGE_BYTES = 64 * 1024 * 1024
#: Most ``{`` plus ``[`` characters one line may hold: about 150 MB of parsed empty objects at most.
MAX_MESSAGE_CONTAINERS = 1_000_000
#: Most ``,`` characters one line may hold: the 4,000,000 values a call's arguments may hold
#: (``adapters.base.MAX_ARGUMENT_NODES``) plus room for the JSON-RPC envelope.
MAX_MESSAGE_SEPARATORS = 4_000_000 + 4_096
DEFAULT_MAX_PENDING_CALLS = 32
DEFAULT_MAX_PENDING_BYTES = 128 * 1024 * 1024
#: What one object or array counts towards ``max_pending_bytes`` besides its characters (it costs about that
#: much more once parsed).
CONTAINER_WEIGHT = 128
#: JSON-RPC error code of a request refused because too many calls are in progress (an implementation-defined
#: server error, -32000 .. -32099).
SERVER_BUSY = -32000
#: JSON-RPC error code of a request (other than ``ping``) sent before ``initialize`` (the code LSP uses for the same).
SERVER_NOT_INITIALIZED = -32002
#: Requests the session accepts before ``initialize``.
_BEFORE_INITIALIZE = frozenset({"initialize", "ping"})
_DISCARD_CHUNK = 64 * 1024
_QUEUE_DEPTH = 16
#: Lines read ahead of the parser (each up to ``max_message_bytes``).
_PUMP_DEPTH = 2
#: Bytes at the start of a refused line searched for its id.
_PEEK_BYTES = 4096
#: The key's opening quote must not be escaped: in ``"x\"id":7`` the ``"id"`` is the end of another key.
_PEEK_ID = re.compile(rb'(?<!\\)"id"\s*:\s*(-?[0-9]{1,19}(?![0-9.eE])|"(?:[^"\\\x00-\x1f]|\\.){0,256}")')
_DRAIN_TIMEOUT_S = 5.0
_log = logging.getLogger("bn_orchestrator.transport")


class _Eof:
    """End of input."""


class _Overflow:
    """A line longer than the limit (already discarded)."""


_EOF = _Eof()
_OVERFLOW = _Overflow()
_Item = Union[bytes, _Eof, _Overflow]


def read_message(stream: BinaryIO, limit: int) -> _Item:
    """The next line of ``stream`` (at most ``limit`` bytes plus newline), an overflow marker or EOF."""
    line = stream.readline(limit + 1)
    if not line:
        return _EOF
    if len(line) > limit and not line.endswith(b"\n"):
        while True:  # discard the rest of the oversized line without buffering it
            chunk = stream.readline(_DISCARD_CHUNK)
            if not chunk or chunk.endswith(b"\n"):
                break
        return _OVERFLOW
    return line


class _StdinPump:
    """Reads lines on a daemon thread into a bounded queue."""

    def __init__(self, stream: BinaryIO, limit: int) -> None:
        self._stream = stream
        self._limit = limit
        self._queue: "queue.Queue[_Item]" = queue.Queue(maxsize=_PUMP_DEPTH)
        self._thread = threading.Thread(target=self._run, name="bn-orchestrator-stdin", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        try:
            while True:
                item = read_message(self._stream, self._limit)
                self._queue.put(item)
                if item is _EOF:
                    return
        except Exception as exc:  # a broken stdin ends the session like EOF
            _log.warning("reading stdin failed: %s", exc)
            self._queue.put(_EOF)

    def get(self) -> _Item:
        return self._queue.get()

    def close(self) -> None:
        """Release a consumer blocked in :meth:`get` (used at shutdown)."""
        try:
            self._queue.put_nowait(_EOF)
        except queue.Full:
            pass


class _Write:
    """One line handed to :class:`_StdoutPump`: done once written (``error`` holds what writing raised)."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.error: Optional[BaseException] = None
        self.done = threading.Event()

    def wait(self) -> None:
        self.done.wait()


class _StdoutPump:
    """Writes lines on a daemon thread, so a write blocked on a full pipe never keeps the process alive.

    The caller hands over one line at a time and waits for it (abandoning the wait when cancelled); at shutdown
    :meth:`close` releases every waiter, so the drain timeout really ends the transport.
    """

    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream
        self._queue: "queue.Queue[Optional[_Write]]" = queue.Queue()
        self._lock = threading.Lock()
        self._jobs: Set[_Write] = set()
        self._closed = False
        self._thread = threading.Thread(target=self._run, name="bn-orchestrator-stdout", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        while True:
            job = self._queue.get()
            if job is None:
                return
            try:
                self._stream.write(job.data)
                self._stream.flush()
            except BaseException as exc:  # reported to the waiting writer, which decides what it means
                job.error = exc
            self._finish(job)

    def _finish(self, job: _Write) -> None:
        with self._lock:
            self._jobs.discard(job)
        job.done.set()

    def submit(self, data: bytes) -> _Write:
        """Queue ``data`` for writing; the returned job is done once it was written (or the pump closed)."""
        job = _Write(data)
        with self._lock:
            if self._closed:
                job.error = ValueError("stdout is closed")
                job.done.set()
                return job
            self._jobs.add(job)
        self._queue.put(job)
        return job

    def close(self) -> None:
        """Stop the thread once it is idle and release every waiter (used at shutdown)."""
        with self._lock:
            self._closed = True
            jobs = list(self._jobs)
            self._jobs.clear()
        for job in jobs:
            if not job.done.is_set():
                job.error = ValueError("stdout is closed")
                job.done.set()
        self._queue.put(None)


def _error_line(request_id: Any, code: int, message: str) -> str:
    payload = {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}
    return json.dumps(payload, separators=(",", ":"))


def client_request_methods(request_model: Any = types.ClientRequest) -> FrozenSet[str]:
    """The methods of every client request the SDK models (empty when the model cannot be inspected).

    An empty set disables the ``-32601`` check, leaving unknown methods to the SDK.
    """
    methods = set()
    try:
        for member in typing.get_args(request_model.model_fields["root"].annotation):
            for value in typing.get_args(member.model_fields["method"].annotation):
                if isinstance(value, str):
                    methods.add(value)
    except (AttributeError, KeyError, TypeError):
        return frozenset()
    return frozenset(methods)


_CLIENT_REQUEST_METHODS = client_request_methods()


def _classify(text: str) -> Optional[str]:
    """The error response for a line the SDK message model rejected; None for a malformed response (dropped)."""
    try:
        document = json.loads(text)
    except RecursionError:
        return _error_line(None, types.INVALID_REQUEST, "Invalid Request: the message is nested too deeply")
    except ValueError:
        return _error_line(None, types.PARSE_ERROR, "Parse error: the message is not valid JSON")
    request_id = None
    if isinstance(document, dict):
        if "method" not in document and ("result" in document or "error" in document):
            return None  # a response (to a request this server never sent): never answer a response
        candidate = document.get("id")
        if isinstance(candidate, (str, int)) and not isinstance(candidate, bool):
            request_id = candidate
    return _error_line(request_id, types.INVALID_REQUEST, "Invalid Request: the message is not a valid JSON-RPC 2.0 message")


def _route(text: str) -> Union[SessionMessage, str, None]:
    """What to do with one decoded line: a message for the session, an error line to write back, or None (drop)."""
    try:
        parsed = types.JSONRPCMessage.model_validate_json(text)
    except Exception:  # pydantic.ValidationError (or anything else the model raises)
        return _classify(text)
    root = parsed.root
    if isinstance(root, types.JSONRPCNotification) and "id" in (root.model_extra or {}):
        # An id member makes it a request (JSON-RPC 2.0), but one whose id is not a string or an integer.
        return _error_line(None, types.INVALID_REQUEST, "Invalid Request: the id must be a string or an integer")
    if isinstance(root, types.JSONRPCRequest) and _CLIENT_REQUEST_METHODS and root.method not in _CLIENT_REQUEST_METHODS:
        return _error_line(root.id, types.METHOD_NOT_FOUND, f"Method not found: {clip_text(root.method, 128)}")
    return SessionMessage(parsed)


def _request_key(request_id: Any) -> Any:
    """A request id as the SDK matches a response to its request (a numeric string counts as its integer)."""
    if isinstance(request_id, str):
        try:
            return int(request_id)
        except ValueError:
            return request_id
    return request_id


def _peek_id(line: bytes) -> Any:
    """The top-level ``id`` of a line that is not parsed, when it can be read safely; else None.

    Only the start of the line before any nested object or array is searched, so an ``"id"`` key found there
    belongs to the message itself: a quote inside a JSON string is escaped, and the match may not start with an
    escaped quote, while a key's own opening quote follows ``{``, ``,`` or whitespace, never a backslash (a
    string's closing quote followed by ``id"`` is not valid JSON).
    """
    head = line[:_PEEK_BYTES]
    start = head.find(b"{")
    if start < 0:
        return None
    end = len(head)
    for mark in (b"{", b"["):
        nested = head.find(mark, start + 1)
        if nested >= 0:
            end = min(end, nested)
    found = _PEEK_ID.search(head, start, end)
    if found is None:
        return None
    try:
        value = json.loads(found.group(1))
    except ValueError:
        return None
    return value if isinstance(value, (str, int)) and not isinstance(value, bool) else None


def _structure(line: bytes) -> Tuple[int, int]:
    """``(containers, separators)`` of a line: upper bounds of its objects and arrays and of its values."""
    return jsonscan.bounded_counts(line, MAX_MESSAGE_CONTAINERS, MAX_MESSAGE_SEPARATORS)


def _structure_error(line: bytes, containers: int, separators: int) -> Optional[str]:
    """The error line for a line too complex to parse safely, else None (see the module documentation)."""
    if containers > MAX_MESSAGE_CONTAINERS:
        problem = f"more than {MAX_MESSAGE_CONTAINERS} objects and arrays ('{{' and '[' characters outside strings)"
    elif separators > MAX_MESSAGE_SEPARATORS:
        problem = f"more than {MAX_MESSAGE_SEPARATORS} values (',' characters outside strings)"
    else:
        return None
    return _error_line(_peek_id(line), types.INVALID_REQUEST, f"Invalid Request: the message holds {problem}; send "
                                                              "less data per request")


def _id_key(request_id: Any) -> Tuple[bool, Any]:
    """A client request id as the session tracks it: ``5`` and ``"5"`` are different requests."""
    return isinstance(request_id, str), request_id


def _validated(root: Any, model: Any) -> Any:
    """A client request or notification as the SDK session validates it before acting on it; None when rejected."""
    try:
        return model.model_validate(root.model_dump(by_alias=True, mode="json", exclude_none=True))
    except Exception:  # pydantic.ValidationError: the session rejects (or ignores) the message too
        return None


@asynccontextmanager
async def stdio_transport(
    stdin: Optional[BinaryIO] = None,
    stdout: Optional[BinaryIO] = None,
    *,
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
    max_pending_calls: int = DEFAULT_MAX_PENDING_CALLS,
    max_pending_bytes: int = DEFAULT_MAX_PENDING_BYTES,
) -> AsyncIterator[Tuple[MemoryObjectReceiveStream, MemoryObjectSendStream]]:
    """Yield ``(read_stream, write_stream)`` for :meth:`mcp.server.lowlevel.Server.run`.

    ``stdin``/``stdout`` are binary streams (default: the process' standard
    streams).  The session closes both streams when it ends; the transport
    then writes what is still queued and stops.  ``max_pending_calls`` and
    ``max_pending_bytes`` bound the ``tools/call`` requests in progress (see
    the module documentation).
    """
    for name, value in (("max_message_bytes", max_message_bytes), ("max_pending_calls", max_pending_calls),
                        ("max_pending_bytes", max_pending_bytes)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"{name} must be a positive integer")
    source = stdin if stdin is not None else sys.stdin.buffer
    sink = stdout if stdout is not None else sys.stdout.buffer
    read_send, read_receive = anyio.create_memory_object_stream(0)
    write_send, write_receive = anyio.create_memory_object_stream(_QUEUE_DEPTH)
    raw_send = write_send.clone()
    pump = _StdinPump(source, max_message_bytes)
    out = _StdoutPump(sink)
    writer_done = anyio.Event()
    # Requests the server sent to the client and the client has not answered yet (see _request_key).
    pending: Set[Any] = set()
    # Client requests the session has not answered yet (see _id_key) -> the weight of a tools/call, else None.
    active: Dict[Tuple[bool, Any], Optional[int]] = {}
    # Requests of ``active`` the client cancelled: their answers are not written.
    cancelled: Set[Tuple[bool, Any]] = set()
    calls = {"count": 0, "weight": 0}
    # Whether the session accepts requests other than initialize and ping (it does once it handled initialize).
    session = {"initialized": False}

    def early(message: Any) -> Any:
        """``message``, or the error line that answers a request the session would refuse before ``initialize``."""
        root = message.message.root if isinstance(message, SessionMessage) else None
        if isinstance(root, types.JSONRPCRequest) and not session["initialized"] and root.method not in _BEFORE_INITIALIZE:
            return _error_line(root.id, SERVER_NOT_INITIALIZED,
                               f"Server not initialized: send initialize before {clip_text(root.method, 64)}")
        return message

    def note(message: Any) -> None:
        """Follow the session state a message the session is about to receive changes (as the SDK does)."""
        root = message.message.root if isinstance(message, SessionMessage) else None
        if isinstance(root, types.JSONRPCRequest):
            if root.method == "initialize" and _validated(root, types.ClientRequest) is not None:
                session["initialized"] = True  # the SDK accepts every request once it answered initialize
        elif isinstance(root, types.JSONRPCNotification) and root.method in ("notifications/initialized",
                                                                              "notifications/cancelled"):
            notification = _validated(root, types.ClientNotification)
            kind = notification.root if notification is not None else None
            if isinstance(kind, types.InitializedNotification):
                session["initialized"] = True
            elif isinstance(kind, types.CancelledNotification) and kind.params.requestId is not None:
                key = _id_key(kind.params.requestId)
                if key in active:  # the SDK cancels only a request in progress (and then answers it with code 0)
                    cancelled.add(key)

    def admit(message: Any, line: bytes, containers: int) -> Any:
        """``message`` when the session may take it, else the error line that answers it in its place."""
        root = message.message.root if isinstance(message, SessionMessage) else None
        if not isinstance(root, types.JSONRPCRequest):
            return message
        key = _id_key(root.id)
        if key in active:
            return _error_line(root.id, types.INVALID_REQUEST,
                               "Invalid Request: a request with this id is still in progress; ids must not be reused")
        weight: Optional[int] = None
        if root.method == "tools/call":
            weight = len(line) + CONTAINER_WEIGHT * containers
            if calls["count"] and (calls["count"] >= max_pending_calls or calls["weight"] + weight > max_pending_bytes):
                return _error_line(root.id, SERVER_BUSY,
                                   f"Server busy: {calls['count']} tool calls ({calls['weight']} bytes of requests) are "
                                   "already in progress; retry when some have finished")
            calls["count"] += 1
            calls["weight"] += weight
        active[key] = weight
        return message

    def answered(item: Any) -> bool:
        """Forget the client request that ``item`` (a message the session writes) answers; True when the client
        cancelled that request, so ``item`` is not to be written."""
        root = item.message.root if isinstance(item, SessionMessage) else None
        if isinstance(root, (types.JSONRPCResponse, types.JSONRPCError)) and root.id is not None:
            key = _id_key(root.id)
            if key in active:
                weight = active.pop(key)
                if weight is not None:
                    calls["count"] -= 1
                    calls["weight"] -= weight
                if key in cancelled:
                    cancelled.discard(key)
                    return True
        return False

    def unsolicited(item: Any) -> bool:
        """True for a client response to no request of the server's (consumes the answered request otherwise)."""
        root = item.message.root if isinstance(item, SessionMessage) else None
        if not isinstance(root, (types.JSONRPCResponse, types.JSONRPCError)):
            return False
        key = _request_key(root.id)
        if key in pending:
            pending.discard(key)
            return False
        return True

    async def forward(item: Any) -> bool:
        """Send ``item`` on; False once the receiving side is gone."""
        stream = read_send if isinstance(item, SessionMessage) else raw_send
        try:
            await stream.send(item)
        except (anyio.BrokenResourceError, anyio.ClosedResourceError):
            return False
        return True

    async def reader() -> None:
        async with read_send, raw_send:
            while True:
                item = await anyio.to_thread.run_sync(pump.get, abandon_on_cancel=True)
                if isinstance(item, _Eof):
                    return
                if isinstance(item, _Overflow):
                    message: Any = _error_line(
                        None, types.INVALID_REQUEST, f"Invalid Request: the message exceeds {max_message_bytes} bytes"
                    )
                elif not item.strip():
                    continue
                else:
                    containers, separators = _structure(item)
                    message = _structure_error(item, containers, separators)
                    if message is None:
                        try:
                            text = item.decode("utf-8")
                        except UnicodeDecodeError:
                            message = _error_line(None, types.PARSE_ERROR, "Parse error: the message is not valid UTF-8")
                        else:
                            message = _route(text)
                            if message is None:
                                _log.warning("dropped a malformed JSON-RPC response from the client")
                                continue
                            if unsolicited(message):
                                _log.warning("dropped a JSON-RPC response to a request this server never sent")
                                continue
                            message = admit(early(message), item, containers)
                            note(message)
                if not await forward(message):
                    return

    async def write_all(data: bytes) -> None:
        job = out.submit(data)
        await anyio.to_thread.run_sync(job.wait, abandon_on_cancel=True)
        if job.error is not None:
            raise job.error

    async def writer() -> None:
        try:
            async with write_receive:
                async for item in write_receive:
                    if isinstance(item, SessionMessage) and isinstance(item.message.root, types.JSONRPCRequest):
                        pending.add(_request_key(item.message.root.id))
                    if answered(item):
                        _log.info("did not answer a request the client cancelled")
                        continue
                    line = item if isinstance(item, str) else item.message.model_dump_json(by_alias=True, exclude_none=True)
                    try:
                        await write_all((line + "\n").encode("utf-8"))
                    except (OSError, ValueError) as exc:  # the client went away
                        _log.warning("writing stdout failed: %s", exc)
                        return
        finally:
            writer_done.set()

    pump.start()
    out.start()
    try:
        async with anyio.create_task_group() as group:
            group.start_soon(reader)
            group.start_soon(writer)
            try:
                yield read_receive, write_send
            finally:
                pump.close()
                write_send.close()
                with anyio.move_on_after(_DRAIN_TIMEOUT_S, shield=True):
                    await writer_done.wait()
                group.cancel_scope.cancel()
                out.close()  # releases a writer still waiting on a blocked write, so the group can end
    finally:
        pump.close()
        out.close()
