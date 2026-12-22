"""The adapter contract: ToolSpec validation, define_tool, CallContext and helpers."""

from __future__ import annotations

import logging
import math
import threading
import time

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters import base
from bn_orchestrator.adapters.base import (
    BN_ANALYSIS,
    MAX_FILES_PER_CALL,
    MAX_HEX_BYTES,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    CallContext,
    ToolResult,
    ToolSpec,
    address_schema,
    bytes_preview,
    call_scope,
    check_argument_bounds,
    current_context,
    define_tool,
    hex_address,
    hex_bytes_schema,
    limit_schema,
    object_schema,
    offset_schema,
    parse_address,
    parse_hex_bytes,
)
from bn_orchestrator.config import Config
from bn_orchestrator.errors import (
    AnalysisError,
    CallCancelledError,
    DeadlineExceededError,
    InputError,
    InternalError,
    LimitExceededError,
    RegistrationError,
)
from conftest import FIXTURES_DIR, make_plugin


def handler(arguments):
    return {}


def spec_kwargs(**overrides):
    kwargs = dict(
        name="pe-triage.scan",
        title="Scan",
        description="Scan a file.",
        requirement=RAW_BYTES,
        input_schema=object_schema({"path": dict(PATH_SCHEMA)}, ["path"]),
        handler=handler,
    )
    kwargs.update(overrides)
    return kwargs


ANALYSIS_ARGUMENT = object_schema(
    {"edges": {"type": "array", "maxItems": 100, "description": "Call edges, from bn_callees."}},
    ["edges"],
    description="Binary Ninja data.",
)
ANALYSIS_SCHEMA = object_schema({"analysis": ANALYSIS_ARGUMENT}, ["analysis"])
NONE_SCHEMA = object_schema({"name": {"type": "string", "description": "A name."}})


def analysis_tool_schema(analysis):
    return object_schema({"analysis": analysis}, ["analysis"])


# ---------------------------------------------------------------------------
# ToolSpec validation
# ---------------------------------------------------------------------------

def test_valid_specs():
    spec = ToolSpec(**spec_kwargs())
    assert spec.plugin == "pe-triage" and spec.verb == "scan"
    ToolSpec(**spec_kwargs(name="call-paths.find_paths", requirement=BN_ANALYSIS, input_schema=ANALYSIS_SCHEMA,
                           bn_sources=["bn_callees"]))
    ToolSpec(**spec_kwargs(name="orchestrator.thing", requirement=NONE, input_schema=NONE_SCHEMA, timeout_s=5))
    bn = ToolSpec(**spec_kwargs(name="call-paths.x", requirement=BN_ANALYSIS, bn_sources=("bn_xrefs",),
                                input_schema=object_schema({"analysis": ANALYSIS_ARGUMENT,
                                                            "path": dict(PATH_SCHEMA)}, ["analysis"])))
    assert bn.bn_sources == ("bn_xrefs",)
    longest = "pe-triage." + "v" * 53  # 63 characters: the underscore alias still fits in 64
    assert ToolSpec(**spec_kwargs(name=longest)).name == longest


def test_spec_copies_its_schemas():
    schema = object_schema({"path": dict(PATH_SCHEMA)}, ["path"])
    data_schema = {"type": "object"}
    spec = ToolSpec(**spec_kwargs(input_schema=schema, data_schema=data_schema))
    schema["properties"]["path"]["type"] = "integer"
    data_schema["type"] = "array"
    assert spec.input_schema["properties"]["path"]["type"] == "string"
    assert spec.data_schema == {"type": "object"}


@pytest.mark.parametrize(
    "overrides, fragment",
    [
        ({"name": "PE-Triage.scan"}, "'<plugin-id>.<verb>'"),
        ({"name": "pe-triage"}, "'<plugin-id>.<verb>'"),
        ({"name": "pe-triage.Scan"}, "'<plugin-id>.<verb>'"),
        ({"name": "pe-triage.scan__x"}, "'<plugin-id>.<verb>'"),
        ({"name": "pe_triage.scan"}, "'<plugin-id>.<verb>'"),
        ({"name": "pe-triage." + "v" * 60}, "'<plugin-id>.<verb>'"),
        ({"name": "pe-triage." + "v" * 54}, "at most 63 characters"),
        ({"name": 3}, "'<plugin-id>.<verb>'"),
        ({"name": "no-such-plugin.scan"}, "not a known plugin id"),
        ({"title": ""}, "title"),
        ({"title": "a\nb"}, "title"),
        ({"title": "t" * 81}, "title"),
        ({"description": " "}, "description"),
        ({"description": "d" * 4001}, "description"),
        ({"requirement": "bytes"}, "requirement must be one of"),
        ({"handler": "not callable"}, "handler must be callable"),
        ({"input_schema": "nope"}, "JSON Schema object"),
        ({"input_schema": {"type": "objectx"}}, "not a valid JSON Schema"),
        ({"input_schema": {**object_schema({"path": dict(PATH_SCHEMA)}, ["path"]), "anyOf": [{"required": ["path"]}]}},
         "top level"),
        ({"input_schema": {"type": "object", "properties": {}}}, "additionalProperties: false"),
        ({"input_schema": {"type": "array", "additionalProperties": False}}, "additionalProperties: false"),
        ({"input_schema": {"type": "object", "additionalProperties": False}}, "needs 'properties'"),
        ({"input_schema": object_schema({"Path": {"type": "string", "description": "d"}})}, "snake_case"),
        ({"input_schema": {"type": "object", "additionalProperties": False, "properties": {"p": True}}}, "schema object"),
        ({"input_schema": object_schema({"path": {"type": "string"}}, ["path"])}, "needs a description"),
        ({"input_schema": object_schema({"path": dict(PATH_SCHEMA)}, ["path", "path"])}, "non-unique"),
        ({"input_schema": object_schema({"path": dict(PATH_SCHEMA)}, ["other"])}, "distinct"),
        ({"input_schema": object_schema({"path": {"type": "integer", "description": "d"}}, ["path"])}, "must be a string"),
        ({"input_schema": object_schema({"path": dict(PATH_SCHEMA)})}, "must require a 'path'"),
        ({"input_schema": object_schema({"x": {"type": "string", "description": "d"}})}, "must require a 'path'"),
        (
            {"input_schema": object_schema({"path": dict(PATH_SCHEMA), "analysis": {"type": "object", "description": "d"}}, ["path"])},
            "cannot take an 'analysis'",
        ),
        ({"requirement": BN_ANALYSIS, "bn_sources": ("bn_x",)}, "object 'analysis' argument"),
        (
            {"requirement": BN_ANALYSIS, "bn_sources": ("bn_x",),
             "input_schema": object_schema({"analysis": {"type": "array", "description": "d"}}, ["analysis"])},
            "object 'analysis' argument",
        ),
        (
            {"requirement": BN_ANALYSIS, "bn_sources": ("bn_x",),
             "input_schema": analysis_tool_schema({"type": "object", "description": "Open object."})},
            "closed object schema",
        ),
        (
            {"requirement": BN_ANALYSIS, "bn_sources": ("bn_x",),
             "input_schema": analysis_tool_schema({**ANALYSIS_ARGUMENT, "additionalProperties": True})},
            "closed object schema",
        ),
        (
            {"requirement": BN_ANALYSIS, "bn_sources": ("bn_x",),
             "input_schema": analysis_tool_schema(object_schema({}, description="d"))},
            "closed object schema",
        ),
        (
            {"requirement": BN_ANALYSIS, "bn_sources": ("bn_x",),
             "input_schema": analysis_tool_schema(object_schema({"edges": {"type": "array"}}, description="d"))},
            "analysis field 'edges' needs a description",
        ),
        (
            {"requirement": BN_ANALYSIS, "bn_sources": ("bn_x",),
             "input_schema": analysis_tool_schema(object_schema({"Edges": {"type": "array", "description": "d"}},
                                                                description="d"))},
            "analysis field 'Edges' must be snake_case",
        ),
        ({"requirement": BN_ANALYSIS, "input_schema": ANALYSIS_SCHEMA}, "must name 1..16 bn_sources"),
        ({"requirement": BN_ANALYSIS, "input_schema": ANALYSIS_SCHEMA, "bn_sources": ("s",) * 17}, "must name 1..16"),
        ({"requirement": BN_ANALYSIS, "input_schema": ANALYSIS_SCHEMA, "bn_sources": ("bad name",)}, "short identifiers"),
        ({"requirement": BN_ANALYSIS, "input_schema": ANALYSIS_SCHEMA, "bn_sources": "bn_x"}, "short identifiers"),
        ({"bn_sources": ("bn_x",)}, "only bn_analysis tools"),
        ({"requirement": NONE}, "cannot take 'path' or 'analysis'"),
        ({"requirement": NONE, "input_schema": ANALYSIS_SCHEMA}, "cannot take 'path' or 'analysis'"),
        ({"data_schema": {"type": 5}}, "data_schema is not a valid JSON Schema"),
        ({"data_schema": "x"}, "data_schema must be a JSON Schema object"),
        ({"data_schema": {"$defs": {"a": {}}, "type": "object"}}, "self-contained"),
        (
            {"input_schema": object_schema({"path": {**PATH_SCHEMA, "$ref": "#/x"}}, ["path"])},
            "self-contained",
        ),
        ({"timeout_s": 0}, "timeout_s"),
        ({"timeout_s": 3601}, "timeout_s"),
        ({"timeout_s": True}, "timeout_s"),
        ({"timeout_s": "5"}, "timeout_s"),
    ],
)
def test_invalid_specs(overrides, fragment):
    with pytest.raises(RegistrationError, match=fragment.replace("(", r"\(").replace(".", r"\.")):
        ToolSpec(**spec_kwargs(**overrides))


def test_validate_reports_the_location_and_fills_defaults():
    spec = ToolSpec(
        **spec_kwargs(
            input_schema=object_schema(
                {
                    "path": dict(PATH_SCHEMA),
                    "limit": limit_schema(10, 50),
                    "offset": offset_schema(),
                    "options": {"type": "object", "description": "d", "default": {"deep": [1]},
                                "properties": {"n": {"type": "integer", "description": "n"}}},
                },
                ["path"],
            )
        )
    )
    args = spec.validate({"path": "/x"})
    assert args == {"path": "/x", "limit": 10, "offset": 0, "options": {"deep": [1]}}
    args["options"]["deep"].append(2)
    assert spec.validate({"path": "/x"})["options"] == {"deep": [1]}  # defaults are copied
    with pytest.raises(InputError) as info:
        spec.validate({"path": "/x", "options": {"n": "one"}})
    assert info.value.details == {"path": "$.options.n", "keyword": "type"}
    assert "$.options.n" in info.value.message
    with pytest.raises(InputError, match="required property"):
        spec.validate({})
    with pytest.raises(InputError, match="JSON object"):
        spec.validate(["path"])  # type: ignore[arg-type]
    with pytest.raises(InputError, match="integer"):
        spec.validate({"path": "/x", "limit": 1.0})  # strict integers: 1.0 is not an integer here
    with pytest.raises(InputError, match="Additional properties"):
        spec.validate({"path": "/x", "bogus": 1})


def test_check_data():
    spec = ToolSpec(**spec_kwargs(data_schema={"type": "object", "required": ["n"],
                                               "properties": {"n": {"type": "integer"}}}))
    spec.check_data({"n": 1})
    with pytest.raises(InternalError, match=r"violates its data_schema at \$\.n"):
        spec.check_data({"n": "x"})
    ToolSpec(**spec_kwargs()).check_data(object())  # no data_schema: anything passes


# ---------------------------------------------------------------------------
# define_tool
# ---------------------------------------------------------------------------

def none_tool(impl, **overrides):
    kwargs = dict(name="orchestrator.sample", title="Sample", description="A sample tool.", requirement=NONE,
                  input_schema=NONE_SCHEMA, impl=impl)
    kwargs.update(overrides)
    return define_tool(**kwargs)


def test_define_tool_success_with_plain_data():
    tool = none_tool(lambda args, ctx: {"echo": args.get("name"), "tool": ctx.tool})
    result = tool.handler({"name": "x"})
    assert result["ok"] is True
    assert result["data"] == {"echo": "x", "tool": "orchestrator.sample"}
    assert result["meta"] == {"bytes_read": 0, "truncated": False}


def test_define_tool_with_tool_result():
    def impl(args, ctx):
        ctx.warn("from ctx")
        return ToolResult({"n": 1}, warnings=["from result", "from ctx"], meta={"rows": 3})

    result = none_tool(impl).handler({})
    assert result["warnings"] == ["from ctx", "from result"]
    assert result["meta"] == {"bytes_read": 0, "truncated": False, "rows": 3}


def test_a_single_warning_string_is_one_warning():
    result = none_tool(lambda args, ctx: ToolResult(1, warnings="only one")).handler({})
    assert result["warnings"] == ["only one"]


def test_reserved_meta_keys_are_refused():
    result = none_tool(lambda args, ctx: ToolResult(1, meta={"bytes_read": 99})).handler({})
    assert result["error"]["code"] == "internal_error"
    assert "orchestrator-owned meta keys" in result["error"]["message"]


@pytest.mark.parametrize(
    "exc, code",
    [
        (InputError("bad value"), "invalid_input"),
        (AnalysisError("core said no"), "analysis_failed"),
        (ValueError("bug"), "internal_error"),
        (KeyError("bug"), "internal_error"),
        (SystemExit(3), "internal_error"),
        (RecursionError(), "internal_error"),
    ],
)
def test_define_tool_turns_exceptions_into_envelopes(exc, code, caplog):
    def impl(args, ctx):
        ctx.warn("kept")
        raise exc

    with caplog.at_level(logging.ERROR, logger="bn_orchestrator.adapters"):
        result = none_tool(impl).handler({})
    assert result["ok"] is False and result["error"]["code"] == code
    assert result["warnings"] == ["kept"]
    if code == "internal_error":
        assert type(exc).__name__ in result["error"]["message"]
        assert any(record.exc_info for record in caplog.records)


def test_define_tool_rejects_invalid_arguments():
    result = none_tool(lambda args, ctx: 1).handler({"name": 5})
    assert result["error"]["code"] == "invalid_input"


def test_unrepresentable_output_becomes_an_internal_error(caplog):
    with caplog.at_level(logging.ERROR, logger="bn_orchestrator.adapters"):
        result = none_tool(lambda args, ctx: {"blob": b"\x00"}).handler({})
    assert result["error"]["code"] == "internal_error"
    assert "bytes" in result["error"]["message"]


def test_define_tool_requires_a_callable_impl():
    with pytest.raises(RegistrationError, match="impl must be callable"):
        none_tool("nope")


def test_direct_invocation_is_fail_closed_for_files(tiny_pe):
    tool = define_tool(name="pe-triage.size", title="Size", description="File size.", requirement=RAW_BYTES,
                       input_schema=object_schema({"path": dict(PATH_SCHEMA)}, ["path"]),
                       impl=lambda args, ctx: ctx.binary.size)
    result = tool.handler({"path": tiny_pe})
    assert result["error"]["code"] == "access_denied"


def test_raw_bytes_tool_under_a_permissive_context(tiny_pe):
    tool = define_tool(name="pe-triage.size", title="Size", description="File size.", requirement=RAW_BYTES,
                       input_schema=object_schema({"path": dict(PATH_SCHEMA)}, ["path"]),
                       impl=lambda args, ctx: {"size": ctx.binary.size, "format": ctx.binary.format})
    ctx = CallContext("pe-triage.size", RAW_BYTES, Config(allowed_roots=(FIXTURES_DIR,)))
    with call_scope(ctx):
        result = tool.handler({"path": tiny_pe})
    assert result["data"] == {"size": 1024, "format": "pe"}
    assert result["meta"]["bytes_read"] == 1024
    assert result["meta"]["inputs"][0]["name"] == "tiny_pe.bin"


def test_binary_without_a_path_argument_is_an_internal_error():
    result = none_tool(lambda args, ctx: ctx.binary).handler({})
    assert result["error"]["code"] == "internal_error"
    assert "no loaded file" in result["error"]["message"]


def test_bn_analysis_meta_marks_caller_supplied_data():
    tool = define_tool(name="call-paths.count", title="Count", description="Count edges.", requirement=BN_ANALYSIS,
                       input_schema=ANALYSIS_SCHEMA, bn_sources=["bn_callees"],
                       impl=lambda args, ctx: len(args["analysis"]["edges"]))
    result = tool.handler({"analysis": {"edges": [1, 2]}})
    assert result["data"] == 2
    assert result["meta"]["analysis_source"] == "caller_supplied"
    undeclared = tool.handler({"analysis": {"edges": [], "guessed": True}})  # the analysis object is closed
    assert undeclared["error"]["code"] == "invalid_input" and "$.analysis" in undeclared["error"]["message"]


def test_expired_deadline_stops_before_the_impl():
    called = []
    tool = none_tool(lambda args, ctx: called.append(1))
    ctx = CallContext("orchestrator.sample", NONE, deadline=time.monotonic() - 1)
    with call_scope(ctx):
        result = tool.handler({})
    assert result["error"]["code"] == "timeout" and not called


# ---------------------------------------------------------------------------
# CallContext
# ---------------------------------------------------------------------------

def test_context_time_and_cancellation():
    event = threading.Event()
    ctx = CallContext("orchestrator.sample", NONE, Config(tool_timeout_s=30), cancel_event=event)
    assert ctx.timeout_s == 30 and 0 < ctx.remaining_s() <= 30
    assert not ctx.should_stop()
    ctx.check()
    event.set()
    assert ctx.should_stop()
    with pytest.raises(CallCancelledError):
        ctx.check()
    late = CallContext("orchestrator.sample", NONE, timeout_s=2, deadline=time.monotonic() - 0.1)
    assert late.remaining_s() == 0 and late.should_stop()
    with pytest.raises(DeadlineExceededError) as info:
        late.check()
    assert info.value.details == {"timeout_s": 2.0}


def test_context_hold_never_waits_past_the_deadline():
    lock = threading.Lock()
    ctx = CallContext("orchestrator.sample", NONE, timeout_s=30)
    with ctx.hold(lock):
        assert lock.locked()
    assert not lock.locked()
    with pytest.raises(ValueError):
        with ctx.hold(lock):
            raise ValueError("the lock is released on errors too")
    assert not lock.locked()

    lock.acquire()  # held by an abandoned call
    try:
        late = CallContext("orchestrator.sample", NONE, timeout_s=0.2, deadline=time.monotonic() + 0.05)
        with pytest.raises(DeadlineExceededError):
            with late.hold(lock):
                pytest.fail("must not enter")  # pragma: no cover
        cancelled = CallContext("orchestrator.sample", NONE, deadline=time.monotonic() + 0.05,
                                cancel_event=threading.Event())
        cancelled.cancel_event.set()
        with pytest.raises(CallCancelledError):
            with cancelled.hold(lock):
                pytest.fail("must not enter")  # pragma: no cover
    finally:
        lock.release()

    class Refusing:
        """A lock whose acquire gives up early, before the deadline has really passed."""

        def acquire(self, timeout):
            return False

        def release(self):  # pragma: no cover - must never be called
            raise AssertionError("released a lock that was not acquired")

    with pytest.raises(DeadlineExceededError, match="waiting for another call"):
        with ctx.hold(Refusing()):
            pytest.fail("must not enter")  # pragma: no cover


class _HeldLock:
    """A lock another call holds: each ``acquire`` really waits its timeout and is recorded; the third one
    cancels the waiting call (the client gave up on it while it waited)."""

    def __init__(self, cancel_event):
        self.timeouts = []
        self.cancel_event = cancel_event
        self._held = threading.Lock()
        self._held.acquire()

    def acquire(self, timeout):
        self.timeouts.append(timeout)
        if len(self.timeouts) == 3:
            self.cancel_event.set()
        return self._held.acquire(timeout=timeout)

    def release(self):  # pragma: no cover - must never be called
        raise AssertionError("released a lock that was not acquired")


def test_context_hold_stops_waiting_when_the_call_is_cancelled():
    """A cancelled call leaves the wait for a busy lock at once instead of keeping its worker until the deadline."""
    ctx = CallContext("orchestrator.sample", NONE, timeout_s=3600, cancel_event=threading.Event())
    lock = _HeldLock(ctx.cancel_event)
    with pytest.raises(CallCancelledError):
        with ctx.hold(lock):
            pytest.fail("must not enter")  # pragma: no cover
    # short slices, and no further wait once cancelled (one unbroken wait would have been 3600 s long)
    assert len(lock.timeouts) == 3
    assert all(timeout <= plugins.LOCK_POLL_S for timeout in lock.timeouts)


def test_context_import_core_stops_waiting_when_the_call_is_cancelled(tmp_path, monkeypatch):
    from conftest import make_plugin

    make_plugin(str(tmp_path), "hashforge", core={"__init__.py": "VALUE = 'ok'\n"})
    manager = plugins.configure([str(tmp_path)])
    ctx = CallContext("hashforge.compute_hash", NONE, timeout_s=3600, cancel_event=threading.Event())
    lock = _HeldLock(ctx.cancel_event)
    with monkeypatch.context() as patch:
        patch.setattr(manager, "_plugin_lock", lambda plugin_id: lock)
        with pytest.raises(CallCancelledError):
            ctx.import_core("hashforge", "hashforge")
    assert len(lock.timeouts) == 3
    assert all(timeout <= plugins.LOCK_POLL_S for timeout in lock.timeouts)
    fresh = CallContext("hashforge.compute_hash", NONE, timeout_s=30)
    assert fresh.import_core("hashforge", "hashforge").VALUE == "ok"  # nothing was remembered as a failure


def test_context_import_core_never_waits_past_the_deadline(tmp_path):
    """A core import that another (abandoned) call still holds makes this call time out, not hang."""
    from conftest import make_plugin

    make_plugin(str(tmp_path), "hashforge", core={"__init__.py": "VALUE = 'ok'\n"})
    manager = plugins.configure([str(tmp_path)])
    held, release = threading.Event(), threading.Event()

    def hold():
        with manager._plugin_lock("hashforge"):
            held.set()
            release.wait(30)

    holder = threading.Thread(target=hold)
    holder.start()
    try:
        assert held.wait(30)
        started = time.monotonic()
        ctx = CallContext("hashforge.compute_hash", NONE, timeout_s=0.2, deadline=time.monotonic() + 0.2)
        with pytest.raises(DeadlineExceededError) as info:
            ctx.import_core("hashforge", "hashforge")
        assert info.value.details == {"timeout_s": 0.2}
        assert time.monotonic() - started < 30  # an algorithmic bound only
    finally:
        release.set()
        holder.join(30)
    ctx = CallContext("hashforge.compute_hash", NONE, timeout_s=30)
    assert ctx.import_core("hashforge", "hashforge").VALUE == "ok"  # nothing was remembered as a failure


def test_context_import_core_reports_a_busy_core_as_a_timeout(monkeypatch):
    """A refusal before the deadline has really passed still ends the call as a timeout, never as a broken plugin."""

    def busy(plugin_id, pkg, module=""):
        raise plugins.PluginBusyError(plugin_id)

    monkeypatch.setattr(plugins, "import_core", busy)
    ctx = CallContext("hashforge.compute_hash", NONE, timeout_s=30)
    with pytest.raises(DeadlineExceededError, match="waiting for the plugin core to finish importing"):
        ctx.import_core("hashforge", "hashforge")


def test_context_results():
    ctx = CallContext("call-paths.count", BN_ANALYSIS)
    ctx.warn("  ")
    ctx.warn("a")
    ctx.warn("a")
    assert ctx.warnings == ["a"]
    assert not ctx.truncated
    first = ctx.page([1, 2, 3], 0, 3)
    assert first["truncated"] is False and not ctx.truncated
    ctx.page([1, 2, 3], 0, 2)
    assert ctx.truncated
    ctx.mark_truncated("cut by the core")
    assert ctx.warnings == ["a", "cut by the core"]
    ctx.mark_truncated()
    assert ctx.meta() == {"bytes_read": 0, "truncated": True, "analysis_source": "caller_supplied"}


def test_context_import_core_uses_the_process_manager(tmp_path):
    make_plugin(str(tmp_path), "hashforge", core={"__init__.py": "MARK = 'core'\n", "algos.py": "NAME = 'algos'\n"})
    plugins.configure([str(tmp_path)])
    ctx = CallContext("hashforge.hash", NONE)
    assert ctx.import_core("hashforge", "hashforge").MARK == "core"
    assert ctx.import_core("hashforge", "hashforge", "algos").NAME == "algos"


def test_call_scope_nests_and_restores():
    assert current_context() is None
    outer = CallContext("orchestrator.a", NONE)
    inner = CallContext("orchestrator.b", NONE)
    with call_scope(outer):
        assert current_context() is outer
        with call_scope(inner):
            assert current_context() is inner
        assert current_context() is outer
    assert current_context() is None


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "value, expected",
    [(0, 0), (4198400, 0x401000), ("0x401000", 0x401000), ("0X1f", 31), (" 4096 ", 4096), ((1 << 64) - 1, (1 << 64) - 1),
     ("0xffffffffffffffff", (1 << 64) - 1)],
)
def test_parse_address(value, expected):
    assert parse_address(value) == expected


@pytest.mark.parametrize("value", [True, -1, 1 << 64, "0x", "0x1" + "0" * 16, "12a", "", None, 1.0, "-5"])
def test_parse_address_rejects(value):
    with pytest.raises(InputError):
        parse_address(value, "target")


def test_hex_address():
    assert hex_address(0) == "0x0" and hex_address(0x401000) == "0x401000"
    for bad in (-1, 1 << 64, True, "0x1"):
        with pytest.raises(InternalError):
            hex_address(bad)  # type: ignore[arg-type]


def test_schema_fragments():
    schema = address_schema("Where.")
    assert schema["type"] == ["integer", "string"] and schema["maximum"] == (1 << 53) - 1 == base.SAFE_INTEGER
    validator = base.StrictValidator(schema)
    assert validator.is_valid("0xffffffffffffffff") and validator.is_valid((1 << 53) - 1)
    assert not validator.is_valid(1 << 53)  # a larger address is a string, which no JSON parser rounds
    assert offset_schema()["default"] == 0
    off = offset_schema()
    assert off["minimum"] == 0 and off["maximum"] == (1 << 53) - 1 == base.SAFE_INTEGER
    off_validator = base.StrictValidator(off)
    assert off_validator.is_valid(0) and off_validator.is_valid((1 << 53) - 1)
    assert not off_validator.is_valid(1 << 53)  # beyond JSON safe integer; rejected at input, not echoed back as internal_error
    assert limit_schema()["default"] == 100
    assert limit_schema(5, 20, "Rows.")["description"] == "Rows."
    for bad in ((0, 10), (11, 10), (5, 10_001)):
        with pytest.raises(RegistrationError):
            limit_schema(*bad)
    closed = object_schema({"a": {"type": "string", "description": "d"}}, ["a"], description="Thing.")
    assert closed == {
        "type": "object",
        "properties": {"a": {"type": "string", "description": "d"}},
        "required": ["a"],
        "additionalProperties": False,
        "description": "Thing.",
    }


def test_hex_bytes_schema_and_parsing():
    schema = hex_bytes_schema("Bytes to decode.", 16)
    assert schema == {"type": "string", "pattern": base.HEX_BYTES_PATTERN, "maxLength": 32, "description": "Bytes to decode."}
    for bad in (0, MAX_HEX_BYTES + 1, True, 1.5):
        with pytest.raises(RegistrationError, match="max_bytes"):
            hex_bytes_schema("d", bad)  # type: ignore[arg-type]
    assert parse_hex_bytes("4d5A90") == b"MZ\x90" and parse_hex_bytes("") == b""
    for bad in ("4d5", "0x4d", "4d 5a", "zz", 77, None):
        with pytest.raises(InputError, match="key_hex must be hex digits"):
            parse_hex_bytes(bad, "key_hex")


def test_hex_bytes_pattern_is_one_character_set():
    # a repeated group ((?:[0-9a-fA-F]{2})*) costs the regex engine seconds of GIL time for 32 million digits
    assert "(" not in base.HEX_BYTES_PATTERN
    assert parse_hex_bytes("ab" * 1000) == b"\xab" * 1000
    with pytest.raises(InputError, match="two per byte"):
        parse_hex_bytes("a" * 2001)


def test_hex_digit_pairs_are_checked_with_schema_paths():
    """The schema pattern checks the digits; the pairs are counted after it, reported like a schema error."""
    block = object_schema({"data": {"anyOf": [{"type": "null"}, hex_bytes_schema("Bytes.", 8)]}})
    schema = object_schema({"blocks": {"type": "array", "items": block, "description": "Blocks."}})
    tool = none_tool(lambda args, ctx: "ok", input_schema=schema)
    assert tool.handler({"blocks": [{"data": "4142"}, {"data": None}]})["ok"] is True
    result = tool.handler({"blocks": [{"data": "4142"}, {"data": "414"}]})
    assert result["error"]["code"] == "invalid_input"
    assert result["error"]["details"] == {"path": "$.blocks[1].data", "keyword": "pattern"}
    assert result["error"]["message"] == "invalid arguments at $.blocks[1].data: hex digits must come in pairs, two per byte"
    assert not base._declares_hex_bytes(NONE_SCHEMA) and base._declares_hex_bytes([schema])


def test_unique_items_only_on_short_arrays():
    def schema(array):
        return object_schema({"path": dict(PATH_SCHEMA), "tags": dict(array, description="Tags.")}, ["path"])

    ToolSpec(**spec_kwargs(input_schema=schema({"type": "array", "maxItems": base.MAX_UNIQUE_ITEMS, "uniqueItems": True})))
    for array in ({"type": "array", "uniqueItems": True}, {"type": "array", "maxItems": 257, "uniqueItems": True}):
        with pytest.raises(RegistrationError, match="input_schema may declare uniqueItems only on arrays of at most 256"):
            ToolSpec(**spec_kwargs(input_schema=schema(array)))
    with pytest.raises(RegistrationError, match="data_schema may declare uniqueItems"):
        ToolSpec(**spec_kwargs(data_schema={"type": "array", "uniqueItems": True}))
    ToolSpec(**spec_kwargs(input_schema=schema({"type": "array", "uniqueItems": False})))


def test_gunzip_capped_reads_like_gzipfile():
    import gzip
    import io
    import random

    def reference(data, limit):
        with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as stream:
            return stream.read(limit + 1)

    one, two = gzip.compress(b"first ", mtime=0), gzip.compress(b"second", mtime=0)
    for data in (one, one + two, one + bytes(16), gzip.compress(b"", mtime=0), gzip.compress(b"x" * 5000, mtime=0)):
        for limit in (3, 6, 12, 100, 10_000):
            assert base.gunzip_capped(data, limit) == reference(data, limit), (data, limit)
    assert base.gunzip_capped(gzip.compress(b"y" * 10_000, mtime=0), 100) == b"y" * 101  # over the limit: limit + 1
    for bad, fragment in ((one[:-6], "ends early"), (one + b"garbage", "unexpected bytes"),
                          (b"\x1f\x8b\x08\x00broken", "ends early"), (b"not gzip", "damaged"),
                          (one[:-8] + bytes(4) + one[-4:], "damaged")):  # a wrong CRC-32 in the trailer
        with pytest.raises(ValueError, match=fragment):
            base.gunzip_capped(bad, 1000)
    # members that span several input chunks, back to back
    noise = random.Random(1).randbytes(3 * base._GZIP_CHUNK)  # incompressible, so the members are large
    big = gzip.compress(noise, mtime=0) + gzip.compress(noise[::-1], mtime=0)
    assert len(big) > 2 * base._GZIP_CHUNK
    for limit in (10, base._GZIP_CHUNK, len(noise), 10 * len(noise)):
        assert base.gunzip_capped(big, limit) == reference(big, limit), limit


def test_gunzip_capped_caps_the_member_count():
    import gzip
    import time

    one = gzip.compress(b"a", mtime=0)
    empty = gzip.compress(b"", mtime=0)
    assert base.MAX_GZIP_MEMBERS == 64
    assert base.gunzip_capped(one * 64, 1000) == b"a" * 64
    with pytest.raises(ValueError, match="more than 64 gzip members"):
        base.gunzip_capped(empty * 65, 1000)
    many = empty * 100_000  # 2 MB of empty members: quadratic copying used to take minutes
    started = time.monotonic()
    with pytest.raises(ValueError, match="more than 64 gzip members"):
        base.gunzip_capped(many, 32 * 1024 * 1024)
    assert time.monotonic() - started < 30  # an algorithmic bound only, not a benchmark


def test_check_json_density():
    base.check_json_density(b'{"a": [1, 2, {"b": []}]}', "doc.json", 4)
    with pytest.raises(LimitExceededError, match="doc.json holds 5 objects and arrays .* more than a valid document can \\(4\\)"):
        base.check_json_density(b'[{"a": [1, 2, {"b": []}]}]', "doc.json", 4)


def test_within_file_limit():
    ctx = CallContext("orchestrator.sample", NONE, Config(max_file_bytes=1000))
    assert ctx.within_file_limit(1000, "max_x=1") == 1000 and ctx.warnings == []
    assert ctx.within_file_limit(5000, "max_x=5") == 1000
    assert ctx.warnings == ["max_x=5 asks for 5000 bytes, more than the server's file size limit; it was lowered to "
                            "1000 bytes (BN_ORCH_MAX_FILE_BYTES)"]


def test_hex_bytes_arguments_validate_through_the_schema():
    tool = none_tool(lambda args, ctx: parse_hex_bytes(args["data_hex"]).decode("ascii"),
                     input_schema=object_schema({"data_hex": hex_bytes_schema("Bytes.", 4)}, ["data_hex"]))
    assert tool.handler({"data_hex": "4142"})["data"] == "AB"
    assert tool.handler({"data_hex": "414"})["error"]["code"] == "invalid_input"
    assert tool.handler({"data_hex": "4142434445"})["error"]["code"] == "invalid_input"  # more than 4 bytes


def test_odd_hex_digits_are_found_wherever_the_schema_allows_them():
    hex_field = hex_bytes_schema("Bytes.", 4)
    schema = {"type": "object", "properties": {
        "open": {"type": "object", "properties": {"data_hex": hex_field}},  # extra keys allowed here
        "items": {"type": "array", "items": hex_field},
        "either": {"anyOf": [hex_field, True]},  # a boolean subschema is not a mapping
    }}
    assert base._odd_hex_bytes(schema, {"open": {"other": "abc", "data_hex": "abcd"}}) is None
    assert base._odd_hex_bytes(schema, {"open": {"data_hex": "abc"}}) == ["open", "data_hex"]
    assert base._odd_hex_bytes(schema, {"items": ["ab", "abc"]}) == ["items", 1]
    assert base._odd_hex_bytes(schema, {"either": "abc"}) == ["either"]


def test_bytes_preview():
    assert bytes_preview(b"MZ\x90") == {"hex": "4d5a90", "size": 3, "truncated": False}
    assert bytes_preview(bytearray(range(10)), 4) == {"hex": "00010203", "size": 10, "truncated": True}
    assert bytes_preview(memoryview(b"abcdef"), 6) == {"hex": "616263646566", "size": 6, "truncated": False}
    with pytest.raises(InternalError, match="positive limit"):
        bytes_preview(b"x", 0)
    with pytest.raises(InternalError, match="needs bytes"):
        bytes_preview("text")  # type: ignore[arg-type]


def test_files_per_call_are_capped(tiny_pe):
    ctx = CallContext("pe-triage.scan", RAW_BYTES, Config(allowed_roots=(FIXTURES_DIR,)))
    for _ in range(MAX_FILES_PER_CALL):
        ctx.load(tiny_pe)
    with pytest.raises(LimitExceededError, match=f"at most {MAX_FILES_PER_CALL} files per call") as info:
        ctx.load(tiny_pe)
    assert info.value.details == {"max_files": MAX_FILES_PER_CALL}
    assert ctx.bytes_read == 1024 * MAX_FILES_PER_CALL and len(ctx.meta()["inputs"]) == MAX_FILES_PER_CALL


def test_check_argument_bounds():
    check_argument_bounds({"a": [1, 2.5, "x", None, True, {"b": []}]})
    nested = current = {}
    for _ in range(70):
        current["n"] = {}
        current = current["n"]
    with pytest.raises(LimitExceededError, match=r"nested deeper than 64 levels \(at \$(\.n)+\)"):
        check_argument_bounds(nested)
    with pytest.raises(LimitExceededError, match="more than 10 values"):
        check_argument_bounds({"a": list(range(20))}, max_nodes=10)
    with pytest.raises(LimitExceededError, match="more than 3 values"):
        check_argument_bounds({"a": 1, "b": 2, "c": 3}, max_nodes=3)
    with pytest.raises(InputError, match="keys must be strings"):
        check_argument_bounds({"a": {1: 2}})
    with pytest.raises(InputError, match=r"non-finite number in the arguments \(at \$\.a\[1\]\)"):
        check_argument_bounds({"a": [1, math.nan]})
    with pytest.raises(InputError, match=r'unsupported value of type bytes in the arguments \(at \$\["weird key"\]\)'):
        check_argument_bounds({"weird key": b"x"})


def test_integers_beyond_the_json_safe_range_are_refused():
    safe = base.SAFE_INTEGER
    check_argument_bounds({"a": [safe, -safe, 0, True, "0xffffffffffffffff"]})
    check_argument_bounds(safe)  # a bare value within the range
    for value in (safe + 1, -safe - 1, 1 << 64, -(1 << 200)):
        with pytest.raises(InputError, match=r"the integer at \$\.a\[1\]\.b is beyond \+-\(2\*\*53-1\)") as caught:
            check_argument_bounds({"a": [0, {"b": value}]})
        assert caught.value.details == {"path": "$.a[1].b", "max_integer": safe}
    with pytest.raises(InputError, match=r"the integer at \$ is beyond"):
        check_argument_bounds(1 << 60)  # a bare value


def test_input_schemas_may_not_bound_integers_beyond_the_json_safe_range():
    for bound in ({"maximum": (1 << 64) - 1}, {"minimum": -(1 << 63)}, {"exclusiveMaximum": 2.0 ** 60}):
        schema = object_schema({"n": dict({"type": "integer", "description": "n"}, **bound)})
        with pytest.raises(RegistrationError, match=r"input_schema bounds an argument by .* integers in arguments "
                                                    r"are limited to \+-\(2\*\*53-1\)"):
            define_tool(name="orchestrator.big", title="Big", description="Big.", requirement=NONE,
                        input_schema=schema, impl=lambda args, ctx: None)
    nested = object_schema({"rows": {"type": "array", "description": "r", "items": {
        "anyOf": [{"type": "integer", "maximum": (1 << 53) - 1}, {"type": "string"}]}}})
    define_tool(name="orchestrator.fine", title="Fine", description="Fine.", requirement=NONE, input_schema=nested,
                impl=lambda args, ctx: None)


def test_json_path_formatting():
    assert base._json_path([]) == "$"
    assert base._json_path(["a", 0, "b c", 2]) == '$.a[0]["b c"][2]'


def test_argument_path_shortens_identifier_keys_and_quotes_a_trailing_newline():
    long_key = "k" * 1_000_000
    path = base._argument_path([long_key, 0])
    assert len(path) < 100
    assert path.startswith('$["kkk') and path.endswith(' [...]"][0]')
    assert base._argument_path(["k" * 64]) == "$." + "k" * 64  # a key that fits is unchanged
    assert base._argument_path(["abc\n", "x"]) == '$["abc\\n"].x'
    for parts in (["a", 0, "b c", 2], ["data", "x" * 64, "q\"k"]):
        assert base._argument_path(parts) == base._json_path(parts)
    with pytest.raises(InputError) as caught:
        check_argument_bounds({long_key: 1 << 60})
    assert len(caught.value.details["path"]) < 100
    assert len(caught.value.message) < 1000


def test_argument_path_bounds_schema_error_paths_under_client_keys():
    spec = ToolSpec(
        **spec_kwargs(
            input_schema=object_schema(
                {
                    "path": dict(PATH_SCHEMA),
                    "m": {"type": "object", "description": "m", "additionalProperties": {"type": "integer"}},
                },
                ["path"],
            )
        )
    )
    with pytest.raises(InputError) as caught:
        spec.validate({"path": "/x", "m": {"k" * 100_000: "x"}})
    assert caught.value.details["keyword"] == "type"
    assert len(caught.value.details["path"]) < 100
    assert caught.value.details["path"].startswith('$.m["kkk')


@pytest.mark.parametrize("key", ["K" * 100, "abc\n", "short", "b c", "_ZN3foo3barEv" * 10, 'q"k'])
def test_json_path_matches_the_envelope_truncation_paths(key):
    # registry.py looks meta.truncations records up by _json_path, so it must agree with envelope._child_path.
    from bn_orchestrator import envelope

    expected = envelope._child_path(envelope._child_path("$", "data"), key)
    assert base._json_path(["data", key]) == expected


def test_requirement_help_covers_every_requirement():
    assert set(base.REQUIREMENT_HELP) == set(base.REQUIREMENTS)
    assert all(text.strip() for text in base.REQUIREMENT_HELP.values())


def test_context_reuses_preloaded_files(tmp_path):
    from bn_orchestrator.errors import InvalidPathError
    from bn_orchestrator.loader import LoadPolicy, load_binary

    target = tmp_path / "shared.bin"
    target.write_bytes(b"\x7fELF" + bytes(28))
    binary = load_binary(str(target), LoadPolicy(allowed_roots=(str(tmp_path.resolve()),)))
    ctx = CallContext("pe-triage.scan", RAW_BYTES, Config(), preloaded={str(target): binary})
    for _ in range(MAX_FILES_PER_CALL):
        assert ctx.load(str(target)) is binary  # no file access: Config() has file access disabled
    assert ctx.bytes_read == 32 * MAX_FILES_PER_CALL
    assert [item["sha256"] for item in ctx.meta()["inputs"]] == [binary.sha256] * MAX_FILES_PER_CALL
    with pytest.raises(LimitExceededError):
        ctx.load(str(target))  # preloaded files still count against the per-call file limit
    other = CallContext("pe-triage.scan", RAW_BYTES, Config(), preloaded={str(target): binary})
    with pytest.raises(InvalidPathError):
        other.load(5)  # anything but a matching path string goes through the loader
