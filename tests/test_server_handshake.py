"""The MCP server driven in-process by the SDK client: initialize, tools/list, tools/call."""

from __future__ import annotations

import contextlib
import json
import threading
import time
import uuid
from types import SimpleNamespace as types_namespace

import anyio
import mcp.types as types
import pytest
from jsonschema import Draft202012Validator
from mcp.client.session import ClientSession
from mcp.shared.exceptions import McpError
from mcp.shared.memory import create_client_server_memory_streams

from bn_orchestrator import SERVER_NAME, __version__, server as server_module
from bn_orchestrator.adapters.base import BN_ANALYSIS, NONE, define_tool, object_schema
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.registry import AbandonedCalls, Registry
from bn_orchestrator.server import ConcurrencySlots, build_server, call_result, mcp_tool, render_description, run_tool
from conftest import FIXTURES_DIR, make_plugin, write_text

pytestmark = pytest.mark.anyio

BUILTINS = ["orchestrator.catalog", "orchestrator.file_info", "orchestrator.status"]


@contextlib.asynccontextmanager
async def connected(registry):
    """An initialized client session talking to a server for ``registry`` (yields session and init result)."""
    server = build_server(registry)
    async with create_client_server_memory_streams() as (client_streams, server_streams):
        async with anyio.create_task_group() as group:
            group.start_soon(
                lambda: server.run(server_streams[0], server_streams[1], server.create_initialization_options(),
                                   raise_exceptions=True)
            )
            try:
                async with ClientSession(client_streams[0], client_streams[1]) as session:
                    result = await session.initialize()
                    yield session, result
            finally:
                group.cancel_scope.cancel()


def sleeper(name, seconds, **kwargs):
    return define_tool(name=name, title="Sleep", description="Sleeps.", requirement=NONE,
                       input_schema=object_schema({}), impl=lambda args, ctx: time.sleep(seconds), **kwargs)


# ---------------------------------------------------------------------------
# handshake and listing
# ---------------------------------------------------------------------------

async def test_initialize_handshake(registry):
    async with connected(registry) as (session, result):
        assert result.serverInfo.name == SERVER_NAME
        assert result.serverInfo.version == __version__
        assert result.protocolVersion == types.LATEST_PROTOCOL_VERSION
        assert result.capabilities.tools is not None
        assert result.capabilities.resources is None and result.capabilities.prompts is None
        assert "raw_bytes" in result.instructions and "bn_analysis" in result.instructions
        assert "Never invent" in result.instructions
        await session.send_ping()


async def test_tools_list(registry):
    async with connected(registry) as (session, _):
        listed = await session.list_tools()
        assert listed.nextCursor is None
        tools = {tool.name: tool for tool in listed.tools}
        assert set(BUILTINS) <= set(tools)
        for name, tool in tools.items():
            assert tool.title
            assert "Requirement:" in tool.description
            Draft202012Validator.check_schema(tool.inputSchema)
            assert tool.inputSchema["type"] == "object"
            Draft202012Validator.check_schema(tool.outputSchema)
            assert set(tool.outputSchema["required"]) == {"ok", "tool", "requirement", "data", "warnings", "error", "meta"}
            assert tool.annotations.readOnlyHint is True and tool.annotations.openWorldHint is False
            assert tool.meta["bn-orchestrator/canonical-name"] == name
        file_info = tools["orchestrator.file_info"]
        assert file_info.meta["bn-orchestrator/requirement"] == "raw_bytes"
        assert file_info.inputSchema["required"] == ["path"]


async def test_list_tools_rejects_a_cursor(registry):
    async with connected(registry) as (session, _):
        request = types.ClientRequest(types.ListToolsRequest(params=types.PaginatedRequestParams(cursor="abc")))
        with pytest.raises(McpError) as info:
            await session.send_request(request, types.ListToolsResult)
        assert info.value.error.code == types.INVALID_PARAMS


async def test_list_tools_handler_without_a_request(registry):
    server = build_server(registry)
    result = await server.request_handlers[types.ListToolsRequest](None)
    assert {tool.name for tool in result.root.tools} >= set(BUILTINS)


# ---------------------------------------------------------------------------
# calling tools
# ---------------------------------------------------------------------------

async def test_call_tool_returns_the_envelope_twice(registry):
    async with connected(registry) as (session, _):
        result = await session.call_tool("orchestrator.catalog", {"plugin": "orchestrator"})
        assert result.isError is False
        envelope = result.structuredContent
        assert envelope["ok"] is True and envelope["tool"] == "orchestrator.catalog"
        assert json.loads(result.content[0].text) == envelope
        assert envelope["data"]["count"] == 6  # three built-in tools and three orchestration meta-tools


async def test_call_a_raw_bytes_tool(registry, tiny_pe):
    async with connected(registry) as (session, _):
        result = await session.call_tool("orchestrator.file_info", {"path": tiny_pe})
        assert result.isError is False
        assert result.structuredContent["data"]["format"] == "pe"
        assert result.structuredContent["meta"]["bytes_read"] == 1024


async def test_invalid_arguments_are_tool_errors(registry):
    async with connected(registry) as (session, _):
        result = await session.call_tool("orchestrator.file_info", {"path": 5})
        assert result.isError is True
        assert result.structuredContent["error"]["code"] == "invalid_input"
        missing = await session.call_tool("orchestrator.file_info", None)
        assert missing.structuredContent["error"]["code"] == "invalid_input"


async def test_unknown_tool_is_a_protocol_error(registry):
    async with connected(registry) as (session, _):
        with pytest.raises(McpError) as info:
            await session.call_tool("no.such_tool", {})
        assert info.value.error.code == types.INVALID_PARAMS
        assert "Unknown tool" in info.value.error.message


async def test_underscore_naming_style(tiny_pe):
    registry = Registry(builtin_tools(), Config(tool_name_style="underscore", allowed_roots=(FIXTURES_DIR,)))
    async with connected(registry) as (session, _):
        names = {tool.name for tool in (await session.list_tools()).tools}
        assert names == {"orchestrator__catalog", "orchestrator__file_info", "orchestrator__status"}
        by_alias = await session.call_tool("orchestrator__file_info", {"path": tiny_pe})
        assert by_alias.structuredContent["tool"] == "orchestrator.file_info"
        by_name = await session.call_tool("orchestrator.catalog", {})
        assert by_name.isError is False


PROBE_ADAPTER = '''
from bn_orchestrator.adapters.base import NONE, define_tool, object_schema

PLUGIN_ID = "{plugin_id}"
PACKAGE = "{pkg}"


def _probe(args, ctx):
    core = ctx.import_core(PLUGIN_ID, PACKAGE)  # lazily, at call time: a missing plugin still lists the tool
    return {{"value": core.VALUE}}


TOOLS = [
    define_tool(name="{plugin_id}.probe", title="Probe", description="Read a value from the core.", requirement=NONE,
                input_schema=object_schema({{}}), impl=_probe, data_schema={{"type": "object"}})
]
'''


def probe_adapters(tmp_path, monkeypatch, plugin_ids):
    """A uniquely named adapter package with one probe adapter per plugin; returns its name."""
    from bn_orchestrator import plugins

    name = f"probe_adapters_{uuid.uuid4().hex[:12]}"
    root = tmp_path / "packages"
    write_text(str(root / name / "__init__.py"), "")
    for plugin_id in plugin_ids:
        source = PROBE_ADAPTER.format(plugin_id=plugin_id, pkg=plugins.KNOWN_PLUGINS[plugin_id])
        write_text(str(root / name / (plugin_id.replace("-", "_") + ".py")), source)
    monkeypatch.syspath_prepend(str(root))
    return name


async def test_missing_and_broken_plugins_are_listed_and_answer_plugin_unavailable(tmp_path, monkeypatch):
    suite = tmp_path / "suite"
    make_plugin(str(suite), "hashforge", core={"__init__.py": "VALUE = 42\n"})
    make_plugin(str(suite), "go-recover", core={"__init__.py": "raise ImportError('broken on purpose')\n"})
    make_plugin(str(suite), "byte-atlas", core={"__init__.py": "import binaryninja\n"})
    make_plugin(str(suite), "deep-search", core={"__init__.py": "raise SystemExit(3)\n"})
    package = probe_adapters(tmp_path, monkeypatch, ["hashforge", "go-recover", "byte-atlas", "deep-search", "pe-triage"])
    missing_root = str(tmp_path / "not-mounted")
    config = Config(extension_paths=(str(suite),), missing_extension_paths=(missing_root,), include_timing=False)
    registry = Registry.discover(config, package=package)  # pe-triage has no checkout at all
    async with connected(registry) as (session, _):
        names = {tool.name for tool in (await session.list_tools()).tools}
        assert {f"{plugin}.probe" for plugin in ("hashforge", "go-recover", "byte-atlas", "deep-search", "pe-triage")} <= names
        working = await session.call_tool("hashforge.probe", {})
        assert working.isError is False and working.structuredContent["data"] == {"value": 42}
        for name, reason in [
            ("pe-triage.probe", "pe-triage/pe_triage/core was not found"),
            ("go-recover.probe", "ImportError: broken on purpose"),
            ("byte-atlas.probe", "must not import 'binaryninja'"),
            ("deep-search.probe", "SystemExit"),
        ]:
            result = await session.call_tool(name, {})
            assert result.isError is True, name
            error = result.structuredContent["error"]
            assert error["code"] == "plugin_unavailable" and reason in error["message"], error
        status = await session.call_tool("orchestrator.status", {})
        rows = {row["plugin_id"]: row for row in status.structuredContent["data"]["plugins"]}
        assert rows["hashforge"]["state"] == "available"
        for plugin in ("pe-triage", "go-recover", "byte-atlas", "deep-search"):
            assert rows[plugin]["state"] == "unavailable" and rows[plugin]["tools"] == [f"{plugin}.probe"]
        warnings = status.structuredContent["warnings"]
        assert any("byte-atlas, deep-search, go-recover, pe-triage" in item for item in warnings)
        assert any(missing_root in item and "not searched" in item for item in warnings)
        assert status.structuredContent["data"]["config"]["missing_extension_paths"] == [missing_root]


# ---------------------------------------------------------------------------
# time and concurrency bounds
# ---------------------------------------------------------------------------

async def test_hard_timeout_abandons_a_runaway_call(monkeypatch):
    monkeypatch.setattr(server_module, "HARD_TIMEOUT_GRACE_S", 0.2)
    release = threading.Event()
    runaway = define_tool(name="hashforge.sleep", title="Sleep", description="Sleeps.", requirement=NONE,
                          input_schema=object_schema({}), impl=lambda args, ctx: release.wait(120), timeout_s=0.2)
    registry = Registry([runaway], Config(include_timing=False))
    try:
        async with connected(registry) as (session, _):
            started = time.monotonic()
            result = await session.call_tool("hashforge.sleep", {})
            # Abandoned at its limit (0.2 s plus 0.2 s of grace) instead of after the 120 s the call blocks for.
            # The bound only has to tell the two apart, so a slow CI runner cannot fail it.
            assert time.monotonic() - started < 30
            assert result.isError is True
            error = result.structuredContent["error"]
            assert error["code"] == "timeout"
            assert "did not finish within its time limit of 0.2 s" in error["message"]
    finally:
        release.set()  # let the abandoned worker thread finish


async def test_cooperative_timeout_comes_from_the_implementation():
    def impl(args, ctx):
        while not ctx.should_stop():
            time.sleep(0.01)
        ctx.check()

    tool = define_tool(name="hashforge.spin", title="Spin", description="Spins.", requirement=NONE,
                       input_schema=object_schema({}), impl=impl, timeout_s=0.3)
    registry = Registry([tool], Config(include_timing=False))
    async with connected(registry) as (session, _):
        result = await session.call_tool("hashforge.spin", {})
        assert result.structuredContent["error"]["code"] == "timeout"
        assert "hashforge.spin did not finish within its time limit of 0.3 s" in result.structuredContent["error"]["message"]


async def test_busy_server_reports_waiting_for_a_worker(monkeypatch):
    monkeypatch.setattr(server_module, "HARD_TIMEOUT_GRACE_S", 0.2)
    release = threading.Event()
    entered = threading.Event()

    def block(args, ctx):
        entered.set()
        release.wait(20)
        return "done"

    blocker = define_tool(name="hashforge.block", title="Block", description="Blocks.", requirement=NONE,
                          input_schema=object_schema({}), impl=block, timeout_s=30)
    quick = define_tool(name="hashforge.quick", title="Quick", description="Quick.", requirement=NONE,
                        input_schema=object_schema({}), impl=lambda args, ctx: "quick", timeout_s=0.3)
    registry = Registry([blocker, quick], Config(include_timing=False, max_concurrency=1))
    results = {}
    async with connected(registry) as (session, _):
        async with anyio.create_task_group() as group:
            async def first():
                results["first"] = await session.call_tool("hashforge.block", {})

            group.start_soon(first)
            assert await anyio.to_thread.run_sync(entered.wait, 10)
            results["second"] = await session.call_tool("hashforge.quick", {})
            release.set()
    assert results["first"].structuredContent["data"] == "done"
    second = results["second"].structuredContent
    assert second["error"]["code"] == "timeout"
    assert "no worker became free within 0.3 s (1 tool calls were already running)" in second["error"]["message"]


class QueueingSlots(ConcurrencySlots):
    """One slot that is only taken after a wait in the queue; records the deadline the wait was given."""

    def __init__(self):
        super().__init__(1)
        self.queue_deadline = None

    async def acquire(self, deadline):
        self.queue_deadline = deadline
        await anyio.sleep(0.2)  # queued behind other calls
        return self.try_acquire()


async def test_time_spent_queueing_for_a_worker_does_not_shorten_the_run():
    """The run deadline starts when the call gets its worker, so a queued call keeps its whole time limit."""
    seen = {}

    def impl(args, ctx):
        seen.update(deadline=ctx.deadline, timeout=ctx.timeout_s)
        return "ran"

    tool = define_tool(name="hashforge.queued", title="Queued", description="Queued.", requirement=NONE,
                       input_schema=object_schema({}), impl=impl, timeout_s=30)
    registry = Registry([tool], Config(include_timing=False))
    slots = QueueingSlots()
    envelope = await run_tool(registry, tool, {}, slots)
    assert envelope["ok"] is True and envelope["data"] == "ran"
    assert seen["timeout"] == 30
    # the run's deadline lies past the queueing limit by the time spent in the queue (it would equal it if the
    # queueing time counted against the run)
    assert seen["deadline"] > slots.queue_deadline
    assert slots.try_acquire()


class SlowReleaseSlots(ConcurrencySlots):
    """One slot whose release waits for ``go``: the worker has ended but has not yet signalled that it finished."""

    def __init__(self):
        super().__init__(1)
        self.releasing = threading.Event()
        self.go = threading.Event()
        self.released = threading.Event()

    def release(self):
        self.releasing.set()
        self.go.wait(10)
        super().release()
        self.released.set()


async def test_a_call_that_ends_as_it_is_abandoned_is_not_recorded(monkeypatch):
    slots = SlowReleaseSlots()

    async def ends_then_times_out(event):  # the worker ends just as the hard limit fires, before it signals
        assert await anyio.to_thread.run_sync(slots.releasing.wait, 10)
        raise TimeoutError

    monkeypatch.setattr(server_module, "_wait_for", ends_then_times_out)
    tool = sleeper("hashforge.nap", 0)
    registry = Registry([tool], Config(include_timing=False))
    envelope = await run_tool(registry, tool, {}, slots)
    slots.go.set()
    assert await anyio.to_thread.run_sync(slots.released.wait, 10)
    assert envelope["error"]["code"] == "timeout"
    assert registry.abandoned.snapshot() == []  # it ended: nothing holds a worker
    assert slots.try_acquire()


async def test_a_call_that_finished_as_the_hard_limit_fires_keeps_its_result(monkeypatch):
    async def finishes_then_times_out(event):  # the worker finished during the last poll before the hard limit
        while not event.is_set():
            await anyio.sleep(0.001)
        raise TimeoutError

    monkeypatch.setattr(server_module, "_wait_for", finishes_then_times_out)
    tool = define_tool(name="hashforge.quick", title="Quick", description="Quick.", requirement=NONE,
                       input_schema=object_schema({}), impl=lambda args, ctx: "done")
    registry = Registry([tool], Config(include_timing=False))
    slots = ConcurrencySlots(1)
    envelope = await run_tool(registry, tool, {}, slots)
    assert envelope["ok"] is True and envelope["data"] == "done"  # the completed result is not thrown away
    assert registry.abandoned.snapshot() == []
    assert slots.try_acquire()


async def test_cancellation_reaches_the_implementation():
    started = threading.Event()
    observed = threading.Event()

    def impl(args, ctx):
        started.set()
        if ctx.cancel_event.wait(10):
            observed.set()

    tool = define_tool(name="hashforge.wait", title="Wait", description="Waits.", requirement=NONE,
                       input_schema=object_schema({}), impl=impl)
    registry = Registry([tool], Config(include_timing=False))
    async with anyio.create_task_group() as group:
        group.start_soon(run_tool, registry, tool, {}, ConcurrencySlots(1))
        assert await anyio.to_thread.run_sync(started.wait, 10)
        group.cancel_scope.cancel()
    assert await anyio.to_thread.run_sync(observed.wait, 10)


async def test_abandoned_calls_keep_their_slot(monkeypatch):
    monkeypatch.setattr(server_module, "HARD_TIMEOUT_GRACE_S", 0.1)
    runaway = sleeper("hashforge.runaway", 2.0, timeout_s=0.2)
    quick = define_tool(name="hashforge.quick", title="Quick", description="Quick.", requirement=NONE,
                        input_schema=object_schema({}), impl=lambda args, ctx: "ran", timeout_s=0.3)
    registry = Registry(builtin_tools() + [runaway, quick], Config(include_timing=False, max_concurrency=1))
    slots = ConcurrencySlots(1)
    first = await run_tool(registry, runaway, {}, slots)
    assert first["error"]["code"] == "timeout"
    assert [item["tool"] for item in registry.abandoned.snapshot()] == ["hashforge.runaway"]
    status = registry.dispatch("orchestrator.status", {"probe_plugins": False})  # runs outside the slots
    assert [item["tool"] for item in status["data"]["workers"]["abandoned_calls"]] == ["hashforge.runaway"]
    assert status["data"]["workers"]["max_concurrency"] == 1
    assert status["data"]["workers"]["abandoned_calls"][0]["reason"] == "timeout"
    assert any("1 tool calls the server gave up on (time limit or cancellation) still run" in item and
               "hashforge.runaway (timeout, running " in item for item in status["warnings"])
    second = await run_tool(registry, quick, {}, slots)  # the abandoned thread still holds the only slot
    assert second["error"]["code"] == "timeout"
    message = second["error"]["message"]
    assert "no worker became free within 0.3 s (1 tool calls were already running; 1 of them were given up but " \
           "still run: hashforge.runaway (timeout, running " in message
    assert message.endswith("or restart the server: calls it gave up on hold every worker until they end")
    assert second["error"]["details"]["abandoned_calls"] == 1
    give_up = time.monotonic() + 20
    while True:  # once the runaway thread really ends, its slot is free again
        third = await run_tool(registry, quick, {}, slots)
        if third["ok"]:
            break
        assert time.monotonic() < give_up
    assert third["data"] == "ran"
    assert registry.abandoned.snapshot() == []  # the call ended: it is off the record
    assert registry.dispatch("orchestrator.status", {"probe_plugins": False})["data"]["workers"]["abandoned_calls"] == []


def test_abandoned_calls_record():
    record = AbandonedCalls()
    now = time.monotonic()
    late = record.add("hashforge.b", now - 1.0)
    early = record.add("hashforge.a", now - 5.0)
    assert late != early
    assert [item["tool"] for item in record.snapshot()] == ["hashforge.a", "hashforge.b"]  # oldest first
    assert record.snapshot()[0]["running_s"] >= 5.0
    record.remove(early)
    record.remove(early)  # forgetting twice is harmless
    snap = record.snapshot()  # one snapshot: two calls could round the elapsed time differently
    assert snap == [{"tool": "hashforge.b", "running_s": snap[0]["running_s"], "reason": "timeout"}]
    assert snap[0]["running_s"] >= 1.0
    record.add("hashforge.c", now, "cancelled")
    assert [item["reason"] for item in record.snapshot()] == ["timeout", "cancelled"]
    with pytest.raises(ValueError, match="reason"):
        record.add("hashforge.d", now, "bored")


async def test_a_cancelled_call_that_runs_on_is_recorded_until_it_ends():
    started = threading.Event()
    release = threading.Event()

    def impl(args, ctx):  # ignores the cancellation, as a core that never checks would
        started.set()
        release.wait(10)

    tool = define_tool(name="hashforge.stubborn", title="Stubborn", description="Ignores cancellation.",
                       requirement=NONE, input_schema=object_schema({}), impl=impl)
    registry = Registry([tool], Config(include_timing=False))
    slots = ConcurrencySlots(1)
    async with anyio.create_task_group() as group:
        group.start_soon(run_tool, registry, tool, {}, slots)
        assert await anyio.to_thread.run_sync(started.wait, 10)
        group.cancel_scope.cancel()
    assert [(item["tool"], item["reason"]) for item in registry.abandoned.snapshot()] == [("hashforge.stubborn",
                                                                                           "cancelled")]
    assert not slots.try_acquire()  # it still holds its worker
    release.set()
    give_up = time.monotonic() + 20
    while registry.abandoned.snapshot():
        assert time.monotonic() < give_up
        await anyio.sleep(0.01)
    assert slots.try_acquire()


async def test_concurrency_slots():
    with pytest.raises(ValueError):
        ConcurrencySlots(0)
    with pytest.raises(ValueError):
        ConcurrencySlots(True)  # type: ignore[arg-type]
    slots = ConcurrencySlots(1)
    assert await slots.acquire(time.monotonic() + 1)
    assert not slots.try_acquire()  # full until released
    assert not await slots.acquire(time.monotonic() + 0.1)  # waits, then gives up at the deadline
    with anyio.move_on_after(0.1):  # cancelling the waiting task ends the wait without taking a slot
        await slots.acquire(time.monotonic() + 30)
    slots.release()
    assert await slots.acquire(time.monotonic())  # a free slot is taken even with no time left
    slots.release()
    with pytest.raises(ValueError):
        slots.release()  # bounded: releasing more than was acquired is a bug


async def test_calls_run_in_daemon_threads_that_hold_their_slot():
    release = threading.Event()
    seen = {}

    def impl(args, ctx):
        thread = threading.current_thread()
        seen.update(name=thread.name, daemon=thread.daemon)
        release.wait(20)
        return "done"

    tool = define_tool(name="hashforge.hold", title="Hold", description="Holds.", requirement=NONE,
                       input_schema=object_schema({}), impl=impl)
    registry = Registry([tool], Config(include_timing=False))
    slots = ConcurrencySlots(1)
    results = {}
    async with anyio.create_task_group() as group:
        async def call():
            results["envelope"] = await run_tool(registry, tool, {}, slots)

        group.start_soon(call)
        while "daemon" not in seen:
            await anyio.sleep(0.01)
        assert not slots.try_acquire()  # the running call holds the only slot
        release.set()
    # a daemon thread never keeps the process alive, even when the call is abandoned
    assert seen == {"name": "bn-orchestrator call hashforge.hold", "daemon": True}
    assert results["envelope"]["data"] == "done"
    assert slots.try_acquire()  # released once the thread ended


async def test_a_dispatch_defect_still_answers_with_an_envelope(monkeypatch, caplog):
    tool = sleeper("hashforge.nap", 0)
    registry = Registry([tool], Config(include_timing=False))

    def broken(*args, **kwargs):
        raise KeyboardInterrupt  # dispatch never raises; even a BaseException is contained

    monkeypatch.setattr(registry, "dispatch", broken)
    slots = ConcurrencySlots(1)
    envelope = await run_tool(registry, tool, {}, slots)
    assert envelope["error"]["code"] == "internal_error" and "KeyboardInterrupt" in envelope["error"]["message"]
    assert slots.try_acquire()  # the slot was released


async def test_a_worker_thread_that_cannot_start(monkeypatch):
    class Refused:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            raise RuntimeError("can't start new thread")

    tool = sleeper("hashforge.nap", 0)
    slots = ConcurrencySlots(1)
    monkeypatch.setattr(server_module, "threading", types_namespace(Event=threading.Event, Lock=threading.Lock,
                                                                 Thread=Refused))
    envelope = await run_tool(Registry([tool], Config(include_timing=False)), tool, {}, slots)
    assert envelope["error"]["code"] == "internal_error" and "could not start a worker thread" in envelope["error"]["message"]
    assert slots.try_acquire()  # the slot was released


async def test_a_tools_call_defect_is_a_tool_error_not_a_protocol_error(registry, monkeypatch):
    async def broken(*args, **kwargs):
        raise ValueError("defect")

    monkeypatch.setattr(server_module, "run_tool", broken)
    async with connected(registry) as (session, _):
        result = await session.call_tool("orchestrator.catalog", {})
        assert result.isError is True
        assert result.structuredContent["error"]["code"] == "internal_error"
        assert "ValueError" in result.structuredContent["error"]["message"]
        await session.send_ping()  # the session is unaffected


# ---------------------------------------------------------------------------
# building blocks
# ---------------------------------------------------------------------------

def test_render_description_states_the_requirement():
    graph = object_schema({"edges": {"type": "array", "maxItems": 10, "description": "Call edges, from bn_callees."}},
                          description="Graph.")
    tool = define_tool(name="call-paths.find_paths", title="Find paths", description="Find call paths.",
                       requirement=BN_ANALYSIS, bn_sources=["bn_callees", "bn_functions"],
                       input_schema=object_schema({"analysis": graph}, ["analysis"]),
                       impl=lambda args, ctx: None)
    text = render_description(tool)
    assert text.startswith("Find call paths.\n\nRequirement: bn_analysis.")
    assert "Binary Ninja MCP tools that provide the data: bn_callees, bn_functions." in text
    listed = mcp_tool(tool, Registry([tool]))
    assert listed.meta["bn-orchestrator/bn-sources"] == ["bn_callees", "bn_functions"]
    dumped = listed.model_dump(by_alias=True, exclude_none=True)
    assert "_meta" in dumped and dumped["annotations"]["readOnlyHint"] is True


def test_call_result_maps_ok_to_is_error():
    ok = {"ok": True, "tool": "a.b", "requirement": "none", "data": 1, "warnings": [], "error": None,
          "meta": {"bytes_read": 0, "truncated": False}}
    failed = dict(ok, ok=False, data=None, error={"code": "timeout", "message": "slow"})
    assert call_result(ok).isError is False
    assert call_result(failed).isError is True
    assert json.loads(call_result(failed).content[0].text) == failed
