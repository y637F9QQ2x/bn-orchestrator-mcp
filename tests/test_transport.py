"""The bounded stdio transport, driven with raw JSON-RPC lines."""

from __future__ import annotations

import contextlib
import io
import json
import queue
import threading
import typing
from types import SimpleNamespace

import anyio
import mcp.types as types
import pytest
from mcp.shared.message import SessionMessage

from bn_orchestrator import server as server_module
from bn_orchestrator import transport
from bn_orchestrator.adapters.base import MAX_ARGUMENT_NODES, NONE, define_tool, object_schema
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry
from bn_orchestrator.server import serve
from bn_orchestrator.transport import read_message, stdio_transport
from conftest import FIXTURES_DIR, TINY_PE

pytestmark = pytest.mark.anyio

INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "raw-test", "version": "1"}},
}


class Pipe:
    """A blocking byte stream: the test writes, the transport reads lines."""

    def __init__(self) -> None:
        self._buffer = bytearray()
        self._closed = False
        self._condition = threading.Condition()

    def send(self, data: bytes) -> None:
        with self._condition:
            self._buffer += data
            self._condition.notify_all()

    def close(self) -> None:
        with self._condition:
            self._closed = True
            self._condition.notify_all()

    def readline(self, limit: int = -1) -> bytes:
        with self._condition:
            while True:
                newline = self._buffer.find(b"\n")
                if newline >= 0 and (limit < 0 or newline < limit):
                    size = newline + 1
                elif 0 <= limit <= len(self._buffer):
                    size = limit
                elif self._closed:
                    size = len(self._buffer)
                else:
                    self._condition.wait()
                    continue
                chunk = bytes(self._buffer[:size])
                del self._buffer[:size]
                return chunk


class Collector:
    """Collects the lines the transport writes."""

    def __init__(self, fail_after=None) -> None:
        self.lines: "queue.Queue[bytes]" = queue.Queue()
        self._partial = b""
        self._writes = 0
        self._fail_after = fail_after

    def write(self, data: bytes) -> int:
        self._writes += 1
        if self._fail_after is not None and self._writes > self._fail_after:
            raise OSError("broken pipe")
        self._partial += data
        while b"\n" in self._partial:
            line, self._partial = self._partial.split(b"\n", 1)
            self.lines.put(line)
        return len(data)

    def flush(self) -> None:
        pass


async def next_message(collector: Collector, timeout: float = 15.0):
    line = await anyio.to_thread.run_sync(collector.lines.get, True, timeout)
    return json.loads(line)


def send(pipe: Pipe, message) -> None:
    text = message if isinstance(message, (bytes, str)) else json.dumps(message)
    data = text if isinstance(text, bytes) else text.encode("utf-8")
    pipe.send(data + b"\n")


@contextlib.asynccontextmanager
async def running(registry, collector=None):
    pipe = Pipe()
    collector = collector or Collector()
    done = anyio.Event()

    async def run():
        try:
            await serve(registry, pipe, collector)
        finally:
            done.set()

    async with anyio.create_task_group() as group:
        group.start_soon(run)
        try:
            yield pipe, collector
        finally:
            pipe.close()
            with anyio.fail_after(15):
                await done.wait()


@pytest.fixture
def raw_registry():
    return Registry.discover(Config(allowed_roots=(FIXTURES_DIR,), include_timing=False, max_message_bytes=64 * 1024))


async def initialize(pipe, collector):
    send(pipe, INITIALIZE)
    response = await next_message(collector)
    send(pipe, {"jsonrpc": "2.0", "method": "notifications/initialized"})
    return response


# ---------------------------------------------------------------------------
# a full session
# ---------------------------------------------------------------------------

async def test_raw_session(raw_registry):
    async with running(raw_registry) as (pipe, collector):
        response = await initialize(pipe, collector)
        assert response["id"] == 1
        assert response["result"]["protocolVersion"] == "2025-11-25"
        assert response["result"]["serverInfo"]["name"] == "bn-orchestrator-mcp"
        assert "tools" in response["result"]["capabilities"]

        send(pipe, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        listed = await next_message(collector)
        assert listed["id"] == 2
        assert {tool["name"] for tool in listed["result"]["tools"]} >= {"orchestrator.status", "orchestrator.file_info"}

        send(pipe, {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "orchestrator.file_info", "arguments": {"path": TINY_PE}}})
        called = await next_message(collector)
        assert called["id"] == 3 and called["result"]["isError"] is False
        assert called["result"]["structuredContent"]["data"]["format"] == "pe"
        assert json.loads(called["result"]["content"][0]["text"]) == called["result"]["structuredContent"]

        send(pipe, {"jsonrpc": "2.0", "id": "s", "method": "tools/call", "params": {"name": "nope", "arguments": {}}})
        unknown = await next_message(collector)
        assert unknown["id"] == "s" and unknown["error"]["code"] == types.INVALID_PARAMS


async def test_protocol_errors(raw_registry):
    async with running(raw_registry) as (pipe, collector):
        await initialize(pipe, collector)
        send(pipe, "this is not json")
        assert await next_message(collector) == {
            "jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: the message is not valid JSON"},
        }
        send(pipe, b"\xff\xfe{}")
        assert (await next_message(collector))["error"] == {"code": -32700, "message": "Parse error: the message is not valid UTF-8"}
        send(pipe, "[1, 2]")
        batch = await next_message(collector)
        assert batch["id"] is None and batch["error"]["code"] == -32600
        send(pipe, '{"jsonrpc": "2.0", "id": 7, "method": 5}')
        wrong = await next_message(collector)
        assert wrong["id"] == 7 and wrong["error"]["code"] == -32600
        send(pipe, '{"jsonrpc": "2.0", "id": true, "method": 5}')
        assert (await next_message(collector))["id"] is None
        send(pipe, "[" * 5000 + "]" * 5000)
        deep = await next_message(collector)
        assert deep["error"]["code"] in (-32600, -32700)
        send(pipe, {"jsonrpc": "2.0", "id": 10, "method": "no/such/method"})
        unknown_method = await next_message(collector)
        assert unknown_method == {"jsonrpc": "2.0", "id": 10, "error": {"code": -32601, "message": "Method not found: no/such/method"}}
        send(pipe, {"jsonrpc": "2.0", "id": 13, "method": "resources/list"})  # an MCP method this server does not offer
        assert (await next_message(collector))["error"]["code"] == -32601
        send(pipe, {"jsonrpc": "2.0", "id": 99, "result": "not an object"})  # a malformed response is never answered
        send(pipe, {"jsonrpc": "2.0", "id": 98, "error": "not an object"})
        send(pipe, "")  # a blank line is ignored
        send(pipe, {"jsonrpc": "2.0", "id": 11, "method": "ping"})
        assert await next_message(collector) == {"jsonrpc": "2.0", "id": 11, "result": {}}


async def test_a_request_with_an_unusable_id_is_answered_and_unsolicited_responses_are_dropped(raw_registry):
    async with running(raw_registry) as (pipe, collector):
        await initialize(pipe, collector)
        send(pipe, '{"jsonrpc": "2.0", "id": null, "method": "ping"}')  # MCP forbids null ids, but it is a request
        refused = await next_message(collector)
        assert refused["id"] is None and refused["error"]["code"] == -32600
        send(pipe, {"jsonrpc": "2.0", "id": 4242, "result": {}})  # answers to requests the server never sent
        send(pipe, {"jsonrpc": "2.0", "id": "x", "error": {"code": 1, "message": "no"}})
        send(pipe, {"jsonrpc": "2.0", "id": 14, "method": "ping"})
        # nothing in between -- no log notification either: the server does not declare the logging capability
        assert await next_message(collector) == {"jsonrpc": "2.0", "id": 14, "result": {}}


@pytest.mark.parametrize(
    "params",
    [None, {"arguments": {}}, {"name": 7}, {"name": "orchestrator.catalog", "arguments": [1]},
     {"name": "orchestrator.catalog", "arguments": "x"}],
)
async def test_malformed_tools_call_is_invalid_params_and_the_session_continues(raw_registry, params):
    async with running(raw_registry) as (pipe, collector):
        await initialize(pipe, collector)
        request = {"jsonrpc": "2.0", "id": 21, "method": "tools/call"}
        if params is not None:
            request["params"] = params
        send(pipe, request)
        answer = await next_message(collector)
        assert answer["id"] == 21 and answer["error"]["code"] == types.INVALID_PARAMS
        send(pipe, {"jsonrpc": "2.0", "id": 22, "method": "tools/call",
                    "params": {"name": "orchestrator.catalog", "arguments": {"plugin": "orchestrator"}}})
        assert (await next_message(collector))["result"]["isError"] is False


async def test_oversized_messages_are_refused_and_the_session_continues(raw_registry):
    async with running(raw_registry) as (pipe, collector):
        await initialize(pipe, collector)
        send(pipe, "x" * (70 * 1024))
        refused = await next_message(collector)
        assert refused["id"] is None and refused["error"]["code"] == -32600
        assert "exceeds 65536 bytes" in refused["error"]["message"]
        send(pipe, {"jsonrpc": "2.0", "id": 12, "method": "ping"})
        assert (await next_message(collector))["id"] == 12


async def test_end_of_input_ends_the_session(raw_registry):
    async with running(raw_registry) as (pipe, collector):
        await initialize(pipe, collector)
    # leaving the block closed stdin and waited for serve() to return


async def test_a_broken_stdout_does_not_hang(raw_registry):
    async with running(raw_registry, Collector(fail_after=1)) as (pipe, collector):
        send(pipe, INITIALIZE)
        await next_message(collector)
        send(pipe, {"jsonrpc": "2.0", "id": 2, "method": "ping"})  # writing this response fails
        await anyio.sleep(0.2)


async def test_a_blocked_stdout_write_does_not_outlast_the_drain_timeout(monkeypatch):
    # A client that closed stdin and stopped reading stdout: the write blocks on the full pipe.
    monkeypatch.setattr(transport, "_DRAIN_TIMEOUT_S", 0.2)
    release = threading.Event()
    watchdog = threading.Timer(10.0, release.set)  # so the test ends even when the transport hangs

    class BlockedSink:
        def write(self, data: bytes) -> int:
            release.wait()
            return len(data)

        def flush(self) -> None:
            pass

    watchdog.start()
    try:
        started = anyio.current_time()
        async with stdio_transport(io.BytesIO(b""), BlockedSink()) as (read_stream, write_stream):
            answer = types.JSONRPCResponse(jsonrpc="2.0", id=1, result={})
            await write_stream.send(SessionMessage(types.JSONRPCMessage(answer)))
            await anyio.sleep(0.1)
        elapsed = anyio.current_time() - started
    finally:
        release.set()
        watchdog.cancel()
    assert elapsed < 5.0, f"the transport waited {elapsed:.1f} s for a blocked write"


async def test_reader_stops_when_the_session_is_gone():
    pipe = Pipe()
    collector = Collector()
    with anyio.fail_after(15):
        async with stdio_transport(pipe, collector, max_message_bytes=1024) as (read_stream, write_stream):
            await read_stream.aclose()  # the session went away
            send(pipe, {"jsonrpc": "2.0", "id": 1, "method": "ping"})
            await anyio.sleep(0.2)  # the reader cannot forward the message and stops
            write_stream.close()
    assert collector.lines.empty()


async def test_a_response_to_a_request_of_the_server_reaches_the_session_once():
    pipe = Pipe()
    collector = Collector()
    with anyio.fail_after(15):
        async with stdio_transport(pipe, collector, max_message_bytes=1024) as (read_stream, write_stream):
            request = types.JSONRPCRequest(jsonrpc="2.0", id=5, method="ping")
            await write_stream.send(SessionMessage(types.JSONRPCMessage(request)))
            assert (await next_message(collector))["method"] == "ping"  # the server's request went out
            send(pipe, {"jsonrpc": "2.0", "id": "5", "result": {}})  # its answer; "5" matches 5, as in the SDK
            answer = await read_stream.receive()
            assert isinstance(answer.message.root, types.JSONRPCResponse)
            send(pipe, {"jsonrpc": "2.0", "id": 5, "result": {}})  # a second answer is unsolicited: dropped
            send(pipe, {"jsonrpc": "2.0", "method": "notifications/initialized"})
            following = await read_stream.receive()
            assert isinstance(following.message.root, types.JSONRPCNotification)
            write_stream.close()
    pipe.close()


async def test_an_answer_the_transport_does_not_track_is_written_as_it_is():
    pipe = Pipe()
    collector = Collector()
    with anyio.fail_after(15):
        async with stdio_transport(pipe, collector, max_message_bytes=1024) as (read_stream, write_stream):
            answer = types.JSONRPCResponse(jsonrpc="2.0", id=99, result={})  # no request 99 came in
            await write_stream.send(SessionMessage(types.JSONRPCMessage(answer)))
            assert await next_message(collector) == {"jsonrpc": "2.0", "id": 99, "result": {}}
            write_stream.close()
    pipe.close()


async def test_a_broken_stdin_ends_the_session(raw_registry):
    class Broken:
        def readline(self, limit=-1):
            raise OSError("stdin vanished")

    with anyio.fail_after(15):
        await serve(raw_registry, Broken(), Collector())


# ---------------------------------------------------------------------------
# bounded parsing and backlog
# ---------------------------------------------------------------------------

def blocking_registry(**config):
    """A registry with a tool that blocks until released (calls stay in progress) and a quick one."""
    release = threading.Event()

    def block(args, ctx):
        while not release.wait(0.01):
            ctx.check()
        return {}

    blocker = define_tool(name="hashforge.block", title="Block", description="Blocks.", requirement=NONE,
                          input_schema=object_schema({"pad": {"type": "string", "description": "Ballast."}}),
                          impl=block, timeout_s=30)
    quick = define_tool(name="hashforge.quick", title="Quick", description="Quick.", requirement=NONE,
                        input_schema=object_schema({}), impl=lambda args, ctx: {})
    return Registry([blocker, quick], Config(include_timing=False, **config)), release


def call(request_id, name, **arguments):
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {"name": name, "arguments": arguments}}


async def test_messages_too_complex_to_parse_are_refused_unparsed(raw_registry, monkeypatch):
    monkeypatch.setattr(transport, "MAX_MESSAGE_CONTAINERS", 50)
    monkeypatch.setattr(transport, "MAX_MESSAGE_SEPARATORS", 80)

    def never_parsed(text):
        raise AssertionError("a refused line must not reach the parser")

    async with running(raw_registry) as (pipe, collector):
        await initialize(pipe, collector)
        send(pipe, {"jsonrpc": "2.0", "id": 30, "method": "ping"})
        assert (await next_message(collector))["id"] == 30  # every earlier line went through the real parser
        monkeypatch.setattr(transport, "_route", never_parsed)
        send(pipe, '{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"x","arguments":{"a":%s}}}'
             % ("[" * 30 + "]" * 30 + "," + "{}," * 20 + "0"))
        refused = await next_message(collector)
        assert refused["id"] == 31 and refused["error"]["code"] == -32600
        assert "more than 50 objects and arrays" in refused["error"]["message"]
        send(pipe, '{"id":"s","jsonrpc":"2.0","method":"ping","params":{"a":[%s]}}' % ",".join(["0"] * 100))
        refused = await next_message(collector)
        assert refused["id"] == "s" and "more than 80 values" in refused["error"]["message"]
        monkeypatch.undo()
        send(pipe, {"jsonrpc": "2.0", "id": 32, "method": "ping"})
        assert (await next_message(collector))["id"] == 32  # the session continues


async def test_brackets_and_commas_inside_strings_do_not_count(raw_registry, monkeypatch):
    monkeypatch.setattr(transport, "MAX_MESSAGE_CONTAINERS", 50)
    monkeypatch.setattr(transport, "MAX_MESSAGE_SEPARATORS", 80)
    async with running(raw_registry) as (pipe, collector):
        await initialize(pipe, collector)
        quoted = "a[i] = {b, c}; " * 40  # 80 brackets and 40 commas, all inside one string
        send(pipe, {"jsonrpc": "2.0", "id": 40, "method": "tools/call",
                    "params": {"name": "orchestrator.catalog", "arguments": {"plugin": "orchestrator"},
                               "_meta": {"note": quoted, "more": [quoted, quoted]}}})
        accepted = await next_message(collector)
        assert accepted["id"] == 40 and accepted["result"]["isError"] is False
        send(pipe, '{"jsonrpc":"2.0","id":41,"method":"ping","params":{"_meta":{"a":%s,"b":"%s"}}}'
             % ("[" * 51 + "]" * 51, "[" * 100))  # 51 real arrays: refused although most brackets are quoted
        refused = await next_message(collector)
        assert refused["id"] == 41 and "more than 50 objects and arrays" in refused["error"]["message"]


async def test_requests_before_initialize_are_refused_with_server_not_initialized(raw_registry):
    async with running(raw_registry) as (pipe, collector):
        send(pipe, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert await next_message(collector) == {"jsonrpc": "2.0", "id": 1, "error": {
            "code": transport.SERVER_NOT_INITIALIZED, "message": "Server not initialized: send initialize before tools/list"}}
        send(pipe, {"jsonrpc": "2.0", "id": 2, "method": "ping"})  # ping is allowed at any time
        assert await next_message(collector) == {"jsonrpc": "2.0", "id": 2, "result": {}}
        send(pipe, {"jsonrpc": "2.0", "id": 3, "method": "initialize"})  # no params: the SDK refuses it ...
        assert (await next_message(collector))["error"]["code"] == types.INVALID_PARAMS
        send(pipe, {"jsonrpc": "2.0", "id": 4, "method": "tools/list"})  # ... and stays uninitialized
        assert (await next_message(collector))["error"]["code"] == transport.SERVER_NOT_INITIALIZED
        send(pipe, dict(INITIALIZE, id=5))  # answered: every request is accepted from now on, as the SDK does
        assert (await next_message(collector))["result"]["serverInfo"]["name"] == "bn-orchestrator-mcp"
        send(pipe, {"jsonrpc": "2.0", "id": 6, "method": "tools/list"})
        assert "tools" in (await next_message(collector))["result"]


async def test_the_initialized_notification_alone_initializes_the_session_as_in_the_sdk(raw_registry):
    async with running(raw_registry) as (pipe, collector):
        # valid JSON-RPC, but the SDK's model refuses it and the SDK ignores it
        send(pipe, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {"_meta": 5}})
        send(pipe, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert (await next_message(collector))["error"]["code"] == transport.SERVER_NOT_INITIALIZED
        send(pipe, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        send(pipe, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert "tools" in (await next_message(collector))["result"]


def cancel(request_id):
    return {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": request_id, "reason": "user"}}


async def test_a_cancelled_request_is_not_answered():
    registry, release = blocking_registry()
    async with running(registry) as (pipe, collector):
        await initialize(pipe, collector)
        send(pipe, call(5, "hashforge.block"))
        await anyio.sleep(0.2)  # in progress
        send(pipe, cancel(5))
        send(pipe, {"jsonrpc": "2.0", "id": 6, "method": "ping"})
        # the SDK answers a cancelled request with error code 0; the transport does not write that answer
        assert await next_message(collector) == {"jsonrpc": "2.0", "id": 6, "result": {}}
        send(pipe, call(5, "hashforge.quick"))  # the cancelled request is over: its id may be used again
        again = await next_message(collector)
        assert again["id"] == 5 and again["result"]["isError"] is False
        release.set()


async def test_only_a_cancellation_the_sdk_acts_on_suppresses_an_answer():
    registry, release = blocking_registry()
    async with running(registry) as (pipe, collector):
        await initialize(pipe, collector)
        send(pipe, cancel(8))  # no request 8 in progress: nothing to suppress later
        send(pipe, call(8, "hashforge.quick"))
        assert (await next_message(collector))["id"] == 8
        send(pipe, call(9, "hashforge.block"))
        await anyio.sleep(0.2)
        send(pipe, cancel("9"))  # "9" is another request than 9 for the SDK: request 9 runs on
        send(pipe, {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"reason": "no id"}})
        release.set()
        finished = await next_message(collector)
        assert finished["id"] == 9 and finished["result"]["isError"] is False


async def test_a_request_id_in_use_is_refused():
    registry, release = blocking_registry()
    async with running(registry) as (pipe, collector):
        await initialize(pipe, collector)
        send(pipe, call(7, "hashforge.block"))
        await anyio.sleep(0.2)  # the first call is in progress
        send(pipe, call(7, "hashforge.quick"))
        duplicate = await next_message(collector)
        assert duplicate["id"] == 7 and duplicate["error"]["code"] == -32600 and "still in progress" in duplicate["error"]["message"]
        send(pipe, call("7", "hashforge.quick"))  # a string id is another request
        assert (await next_message(collector))["id"] == "7"
        release.set()
        first = await next_message(collector)
        assert first["id"] == 7 and first["result"]["isError"] is False
        send(pipe, call(7, "hashforge.quick"))  # answered: the id may be used again
        assert (await next_message(collector))["result"]["isError"] is False


async def test_tool_calls_in_progress_are_bounded(monkeypatch):
    registry, release = blocking_registry()
    monkeypatch.setattr(server_module, "pending_limits", lambda config: {"max_pending_calls": 2,
                                                                         "max_pending_bytes": 2048})
    async with running(registry) as (pipe, collector):
        await initialize(pipe, collector)
        send(pipe, call(1, "hashforge.block", pad="x" * 4000))  # alone: accepted although above the byte budget
        await anyio.sleep(0.2)
        send(pipe, call(2, "hashforge.block"))
        busy = await next_message(collector)
        assert busy["id"] == 2 and busy["error"]["code"] == transport.SERVER_BUSY
        assert "1 tool calls" in busy["error"]["message"]
        send(pipe, {"jsonrpc": "2.0", "id": 3, "method": "ping"})  # requests other than tools/call are not counted
        assert (await next_message(collector))["id"] == 3
        release.set()
        assert (await next_message(collector))["id"] == 1
        send(pipe, call(4, "hashforge.quick"))
        send(pipe, call(5, "hashforge.quick"))
        answers = {(await next_message(collector))["id"] for _ in range(2)}
        assert answers == {4, 5}


async def test_the_call_count_is_bounded_too(monkeypatch):
    registry, release = blocking_registry()
    monkeypatch.setattr(server_module, "pending_limits", lambda config: {"max_pending_calls": 2,
                                                                         "max_pending_bytes": 1 << 30})
    async with running(registry) as (pipe, collector):
        await initialize(pipe, collector)
        send(pipe, call(1, "hashforge.block"))
        send(pipe, call(2, "hashforge.block"))
        await anyio.sleep(0.2)
        send(pipe, call(3, "hashforge.quick"))
        busy = await next_message(collector)
        assert busy["id"] == 3 and busy["error"]["code"] == transport.SERVER_BUSY and "2 tool calls" in busy["error"]["message"]
        release.set()
        assert {(await next_message(collector))["id"] for _ in range(2)} == {1, 2}


def test_pending_limits_follow_the_configuration():
    assert server_module.pending_limits(Config()) == {"max_pending_calls": transport.DEFAULT_MAX_PENDING_CALLS,
                                                      "max_pending_bytes": transport.DEFAULT_MAX_PENDING_BYTES}
    large = server_module.pending_limits(Config(max_concurrency=64, max_message_bytes=1024 * 1024 * 1024))
    assert large == {"max_pending_calls": 512, "max_pending_bytes": 2 * 1024 * 1024 * 1024}


def test_message_limits_match_the_argument_limits():
    assert transport.MAX_MESSAGE_SEPARATORS >= MAX_ARGUMENT_NODES


def test_peek_id():
    assert transport._peek_id(b'{"jsonrpc":"2.0","id":17,"method":"x","params":{"id":3}}') == 17
    assert transport._peek_id(b'{"jsonrpc":"2.0","id":"a\\"b","method":"x"}') == 'a"b'
    assert transport._peek_id(b'{"jsonrpc":"2.0","id":"a\\qb","method":"x"}') is None  # an invalid escape
    assert transport._peek_id(b'{"method":"x","params":{"id":3},"id":4}') is None  # after a nested object: unknown
    assert transport._peek_id(b'{"method":"a\\"id\\":5","x":1}') is None  # inside a string
    assert transport._peek_id(b'{"id":true}') is None
    assert transport._peek_id(b'{"id":-12345678901234567890}') is None  # longer than the 19 digits searched
    assert transport._peek_id(b'{"id":1.5}') is None and transport._peek_id(b'{"id":2e3}') is None
    assert transport._peek_id(b'{"id":"' + b"x" * 300 + b'"}') is None  # a longer string than searched
    assert transport._peek_id(b'{"id":"\x01"}') is None  # not valid JSON text
    assert transport._peek_id(b"[1, 2]") is None and transport._peek_id(b"no object") is None
    assert transport._peek_id(b" " * 5000 + b'{"id":1}') is None  # beyond the searched start


def test_peek_id_ignores_a_key_that_ends_in_an_escaped_quote_and_id():
    # The key x\"id ends in '"id"' too: its value 7 is not the request's id.
    line = b'{"jsonrpc":"2.0","x\\"id":7,"id":1,"method":"tools/call","params":{"a":[0,0]}}'
    assert transport._peek_id(line) == 1
    assert transport._peek_id(b'{"x\\"id":7,"method":"x"}') is None
    refusal = json.loads(transport._structure_error(line, 0, transport.MAX_MESSAGE_SEPARATORS + 1))
    assert refusal["id"] == 1 and refusal["error"]["code"] == types.INVALID_REQUEST


# ---------------------------------------------------------------------------
# building blocks
# ---------------------------------------------------------------------------

def test_read_message():
    stream = io.BytesIO(b"abc\nabcd\nabcdefgh\nnext\nlast")
    assert read_message(stream, 4) == b"abc\n"
    assert read_message(stream, 4) == b"abcd\n"
    assert read_message(stream, 4) is transport._OVERFLOW
    assert read_message(stream, 4) == b"next\n"
    assert read_message(stream, 4) == b"last"
    assert read_message(stream, 4) is transport._EOF


def test_read_message_overflow_at_end_of_input():
    stream = io.BytesIO(b"abcdefgh" + b"y" * 200_000)
    assert read_message(stream, 4) is transport._OVERFLOW
    assert read_message(stream, 4) is transport._EOF


async def test_transport_validates_its_limit():
    for name in ("max_message_bytes", "max_pending_calls", "max_pending_bytes"):
        for bad in (0, -1, True, "64"):
            with pytest.raises(ValueError, match=name):
                async with stdio_transport(io.BytesIO(), Collector(), **{name: bad}):  # type: ignore[arg-type]
                    pass


def test_pump_close_never_blocks():
    pump = transport._StdinPump(io.BytesIO(b""), 10)
    for _ in range(transport._QUEUE_DEPTH + 5):
        pump.close()
    assert pump.get() is transport._EOF


def test_classify():
    assert json.loads(transport._classify("{"))["error"]["code"] == -32700
    assert json.loads(transport._classify('{"id": "x"}'))["id"] == "x"
    assert json.loads(transport._classify('{"id": 1.5}'))["id"] is None
    assert json.loads(transport._classify("3"))["error"]["code"] == -32600
    nested = json.loads(transport._classify("[" * 100_000 + "]" * 100_000))
    assert nested["error"]["code"] == -32600 and "nested too deeply" in nested["error"]["message"]
    assert transport._classify('{"jsonrpc": "2.0", "id": 4, "result": 5}') is None  # responses are never answered
    assert transport._classify('{"jsonrpc": "2.0", "id": 4, "error": 5}') is None
    assert json.loads(transport._classify('{"jsonrpc": "2.0", "id": 4, "method": 5, "result": {}}'))["id"] == 4


def test_route_answers_a_request_whose_id_is_not_a_string_or_an_integer():
    for raw_id in ("null", "true", "1.5", '{"a": 1}', "[1]"):
        answer = json.loads(transport._route('{"jsonrpc": "2.0", "id": %s, "method": "ping"}' % raw_id))
        assert answer["id"] is None and answer["error"]["code"] == -32600, raw_id
    notification = transport._route('{"jsonrpc": "2.0", "method": "notifications/initialized"}')
    assert isinstance(notification.message.root, types.JSONRPCNotification)  # no id member: a notification


def test_request_key():
    assert transport._request_key(5) == 5
    assert transport._request_key("5") == 5  # the SDK matches a numeric string id to the integer request id
    assert transport._request_key("abc") == "abc"


def test_client_request_methods():
    methods = transport.client_request_methods()
    assert {"initialize", "ping", "tools/list", "tools/call", "resources/list"} <= methods
    assert transport.client_request_methods(object()) == frozenset()  # not a pydantic model: the check is disabled

    class First:
        model_fields = {"method": SimpleNamespace(annotation=typing.Literal["a/b", 1])}

    class Second:
        model_fields = {"method": SimpleNamespace(annotation=typing.Literal["c/d"])}

    model = SimpleNamespace(model_fields={"root": SimpleNamespace(annotation=typing.Union[First, Second])})
    assert transport.client_request_methods(model) == frozenset({"a/b", "c/d"})  # only string methods count


def test_route_without_known_methods_leaves_unknown_methods_to_the_sdk(monkeypatch):
    request = '{"jsonrpc": "2.0", "id": 3, "method": "no/such/method"}'
    assert isinstance(transport._route(request), str)
    monkeypatch.setattr(transport, "_CLIENT_REQUEST_METHODS", frozenset())
    assert transport._route(request).message.root.method == "no/such/method"
    long_name = '{"jsonrpc": "2.0", "id": 3, "method": "' + "m" * 1000 + '"}'
    monkeypatch.setattr(transport, "_CLIENT_REQUEST_METHODS", frozenset({"ping"}))
    assert len(json.loads(transport._route(long_name))["error"]["message"]) < 200
