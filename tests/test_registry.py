"""The registry: adapter discovery, catalogue rules and the dispatch safety net."""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import textwrap
import time
import uuid

import pytest

from bn_orchestrator import plugins
from bn_orchestrator.adapters.base import (
    BN_ANALYSIS,
    NONE,
    PATH_SCHEMA,
    RAW_BYTES,
    ToolResult,
    ToolSpec,
    current_context,
    define_tool,
    object_schema,
)
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.envelope import success
from bn_orchestrator.errors import RegistrationError
from bn_orchestrator.registry import Registry, alias_of, discover_adapter_specs
from conftest import FIXTURES_DIR, write_text

BUILTIN_NAMES = ["orchestrator.catalog", "orchestrator.file_info", "orchestrator.status"]
META_NAMES = ["orchestrator.analyze", "orchestrator.list_capabilities", "orchestrator.run_pipeline"]
ECHO_ADAPTER = """
from bn_orchestrator.adapters.base import NONE, define_tool, object_schema

def _echo(args, ctx):
    return {"echo": args.get("text")}

TOOLS = [
    define_tool(
        name="hashforge.echo",
        title="Echo",
        description="Echo the text back.",
        requirement=NONE,
        input_schema=object_schema({"text": {"type": "string", "description": "Text to echo."}}),
        impl=_echo,
    )
]
"""


def adapter_package(tmp_path, monkeypatch, modules) -> str:
    """Create a uniquely named adapter package with the given module sources; return its name."""
    name = f"sample_adapters_{uuid.uuid4().hex[:12]}"
    root = tmp_path / "packages"
    write_text(str(root / name / "__init__.py"), "")
    for module, source in modules.items():
        if module.endswith("/"):
            write_text(str(root / name / module / "__init__.py"), source)
        else:
            write_text(str(root / name / f"{module}.py"), source)
    monkeypatch.syspath_prepend(str(root))
    return name


def echo_tool(name="hashforge.echo", **overrides):
    kwargs = dict(
        name=name,
        title="Echo",
        description="Echo.",
        requirement=NONE,
        input_schema=object_schema({"text": {"type": "string", "description": "Text."}}),
        impl=lambda args, ctx: {"echo": args.get("text")},
    )
    kwargs.update(overrides)
    return define_tool(**kwargs)


def raw_spec(handler, name="hashforge.raw", **overrides):
    kwargs = dict(name=name, title="Raw", description="Hand-written handler.", requirement=NONE,
                  input_schema=object_schema({}), handler=handler)
    kwargs.update(overrides)
    return ToolSpec(**kwargs)


# ---------------------------------------------------------------------------
# discovery
# ---------------------------------------------------------------------------

def test_discover_the_shipped_adapters(config):
    registry = Registry.discover(config)
    names = registry.names()
    assert set(BUILTIN_NAMES) <= set(names) and set(META_NAMES) <= set(names)
    adapter_names = {spec.name for spec in discover_adapter_specs()}
    assert set(names) == set(BUILTIN_NAMES) | set(META_NAMES) | adapter_names
    # nothing was merged away: every tool of every module is registered exactly once
    assert len(names) == len(BUILTIN_NAMES) + len(META_NAMES) + len(discover_adapter_specs())
    assert registry.config is config


def _schema_patterns(schema, found):
    if isinstance(schema, dict):
        if isinstance(schema.get("pattern"), str):
            found.append(schema["pattern"])
        for value in schema.values():
            _schema_patterns(value, found)
    elif isinstance(schema, list):
        for value in schema:
            _schema_patterns(value, found)
    return found


def test_shipped_schema_patterns_validate_in_linear_time(config):
    """Every pattern is anchored and repeats no group without a bound.

    jsonschema runs the pattern of every string argument with Python's regex engine, which holds the GIL for
    the whole call: an unanchored pattern is tried at every position, and a repeated group (such as
    ``(?:[0-9a-f]{2})*``) costs seconds for a long string.  A client controls both the strings and their
    lengths, so a slow pattern would let one request freeze the server.
    """
    registry = Registry.discover(config)
    for spec in registry.list_tools():
        for pattern in _schema_patterns([spec.input_schema, spec.data_schema], []):
            assert pattern.startswith("^") and pattern.endswith("$"), (spec.name, pattern)
            assert not re.search(r"\)(?:\*|\+|\{[0-9]+,\})", pattern), (spec.name, pattern)


def test_shipped_tool_titles_are_unique(config):
    """A model picks tools by title and description: two tools of different plugins with one title (such as
    two "List the exports of a PE file") would make it guess, so every title says what sets its tool apart."""
    titles = {}
    for spec in Registry.discover(config).list_tools():
        titles.setdefault(spec.title.casefold(), []).append(spec.name)
    assert {title: names for title, names in titles.items() if len(names) > 1} == {}


def test_discover_uses_the_environment_by_default(monkeypatch, tmp_path):
    monkeypatch.setenv("BN_ORCH_ALLOWED_ROOTS", str(tmp_path))
    registry = Registry.discover()
    assert registry.config.allowed_roots == (os.path.realpath(str(tmp_path)),)


def test_discover_configures_the_plugin_manager(tmp_path, monkeypatch):
    before = plugins.default_manager()
    Registry.discover(Config(extension_paths=(str(tmp_path),)), configure_plugins=False)
    assert plugins.default_manager() is before
    Registry.discover(Config(extension_paths=(str(tmp_path),)))
    assert plugins.default_manager().search_paths == (str(tmp_path),)


def test_discover_a_custom_package(tmp_path, monkeypatch):
    package = adapter_package(tmp_path, monkeypatch, {
        "hashforge": ECHO_ADAPTER,
        "base": "raise RuntimeError('base is never imported as an adapter')\n",
        "_helpers": "raise RuntimeError('private modules are skipped')\n",
    })
    registry = Registry.discover(Config(), package=package)
    assert registry.names() == sorted(BUILTIN_NAMES + ["hashforge.echo"])
    only = Registry.discover(Config(), package=package, include_builtins=False)
    assert only.names() == ["hashforge.echo"]
    assert only.dispatch("hashforge.echo", {"text": "hi"})["data"] == {"echo": "hi"}


@pytest.mark.parametrize(
    "modules, fragment",
    [
        ({"hashforge": "raise ImportError('broken adapter')\n"}, "failed to import: ImportError: broken adapter"),
        ({"hashforge": "X = 1\n"}, "must define TOOLS"),
        ({"hashforge": "TOOLS = []\n"}, "must define TOOLS"),
        ({"hashforge": "TOOLS = (1,)\n"}, "must define TOOLS"),
        ({"hashforge": "TOOLS = ['not a spec']\n"}, "must define TOOLS"),
        ({"hashforge/": ""}, "must be a module, not a package"),
        ({"pe_triage": ECHO_ADAPTER}, "may only define tools of the plugin it is named after ('pe-triage')"),
        (
            {"hashforge": ECHO_ADAPTER.replace('name="hashforge.echo"', 'name="orchestrator.echo"')},
            "names are reserved for the built-in tools",
        ),
        ({"hashforge": ECHO_ADAPTER + "TOOLS = TOOLS * 2\n"}, "duplicate tool name 'hashforge.echo'"),
    ],
)
def test_discovery_fails_loudly(tmp_path, monkeypatch, modules, fragment):
    package = adapter_package(tmp_path, monkeypatch, modules)
    with pytest.raises(RegistrationError, match=fragment.replace("(", r"\(").replace(")", r"\)")):
        Registry.discover(Config(), package=package)


def test_missing_adapter_package():
    with pytest.raises(RegistrationError, match="failed to import"):
        discover_adapter_specs("no_such_adapter_package_" + uuid.uuid4().hex)


ISOLATED_DISCOVERY = r"""
import json
import sys

from bn_orchestrator import plugins

plugins.source_checkout_suite_dir = lambda: None
attempts = []


def refuse(self, plugin_id, pkg, module=""):
    attempts.append(plugin_id)
    raise RuntimeError(f"an adapter imported the core of {plugin_id} while it was being discovered")


plugins.PluginManager.import_core = refuse
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import load_fragments
from bn_orchestrator.registry import Registry

registry = Registry.discover(Config())
print(json.dumps({
    "listed": registry.names(),
    "manifest": sorted(tool["name"] for fragment in load_fragments() for tool in fragment["tools"]),
    "attempts": attempts,
    "imported": sorted(name for name in sys.modules
                       if name.startswith("_bn_orchestrator_plugins") or name.split(".")[0] in ("binaryninja", "binaryninjaui")),
}))
"""


def test_adapters_are_discovered_without_importing_any_plugin_core():
    """Run in a fresh interpreter: in-process, adapter modules may already be cached from tests with plugins."""
    env = {name: value for name, value in os.environ.items()
           if not name.startswith("BN_ORCH_") and name != plugins.ENV_EXTENSIONS_PATH}
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env["PYTHONPATH"] = os.pathsep.join(item for item in (repo, env.get("PYTHONPATH", "")) if item)
    completed = subprocess.run([sys.executable, "-c", ISOLATED_DISCOVERY], cwd=repo, env=env,
                               capture_output=True, text=True, timeout=300)
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    assert report["attempts"] == [] and report["imported"] == []
    assert set(report["manifest"]) <= set(report["listed"])  # every tool is listed with no plugin present
    assert set(BUILTIN_NAMES) <= set(report["listed"])


# ---------------------------------------------------------------------------
# catalogue
# ---------------------------------------------------------------------------

def test_names_aliases_and_resolution():
    echo = echo_tool()
    registry = Registry(builtin_tools() + [echo], Config(tool_name_style="underscore"))
    assert registry.names() == sorted(BUILTIN_NAMES + ["hashforge.echo"])
    assert [spec.name for spec in registry.list_tools()] == registry.names()
    assert registry.get("hashforge.echo") is echo and registry.get("hashforge__echo") is None
    assert registry.resolve("hashforge.echo") is echo
    assert registry.resolve("hashforge__echo") is echo
    assert registry.resolve("hashforge_echo") is None and registry.resolve("nope") is None
    assert registry.exposed_name(echo) == "hashforge__echo"
    assert Registry([echo]).exposed_name(echo) == "hashforge.echo"
    assert alias_of("pe-triage.find_paths") == "pe-triage__find_paths"


def test_duplicates_and_foreign_objects_are_refused():
    echo = echo_tool()
    with pytest.raises(RegistrationError, match="duplicate"):
        Registry([echo, echo_tool()])
    registry = Registry()
    with pytest.raises(RegistrationError, match="only ToolSpec"):
        registry.add("hashforge.echo")  # type: ignore[arg-type]


def test_timeout_for():
    registry = Registry(config=Config(tool_timeout_s=60))
    assert registry.timeout_for(echo_tool()) == 60.0
    assert registry.timeout_for(echo_tool(timeout_s=5)) == 5.0
    assert registry.timeout_for(echo_tool(timeout_s=600)) == 60.0  # the server-wide limit is a cap


# ---------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name, shown", [("nope", "nope"), ("", "(unnamed)"), (None, "(unnamed)"), (5, "(unnamed)")])
def test_unknown_tools(name, shown):
    result = Registry(config=Config(include_timing=False)).dispatch(name, {})
    assert result["ok"] is False and result["error"]["code"] == "unknown_tool"
    assert result["tool"] == shown and result["requirement"] == "none"


def test_unknown_tool_names_are_clipped():
    result = Registry(config=Config(include_timing=False)).dispatch("x" * 500, {})
    assert len(result["tool"]) == 128


@pytest.mark.parametrize(
    "arguments, code",
    [([], "invalid_input"), ("text", "invalid_input"), (None, "invalid_input"), ({"a": {1: 2}}, "invalid_input")],
)
def test_arguments_must_be_a_json_object(arguments, code):
    result = Registry([echo_tool()], Config(include_timing=False)).dispatch("hashforge.echo", arguments)
    assert result["error"]["code"] == code


def test_oversized_arguments_are_refused():
    deep = current = {}
    for _ in range(80):
        current["n"] = {}
        current = current["n"]
    result = Registry([echo_tool()], Config(include_timing=False)).dispatch("hashforge.echo", {"text": "x", "d": deep})
    assert result["error"]["code"] == "limit_exceeded"


def test_dispatch_through_an_alias_reports_the_canonical_name():
    result = Registry([echo_tool()], Config(include_timing=False)).dispatch("hashforge__echo", {"text": "a"})
    assert result["ok"] and result["tool"] == "hashforge.echo"


def test_timing_is_optional():
    registry = Registry([echo_tool()], Config(include_timing=True))
    timed = registry.dispatch("hashforge.echo", {})
    assert timed["meta"]["elapsed_ms"] >= 0
    assert "elapsed_ms" not in Registry([echo_tool()], Config(include_timing=False)).dispatch("hashforge.echo", {})["meta"]
    assert registry.dispatch("nope", {})["meta"]["elapsed_ms"] >= 0


def test_response_limit_keeps_room_for_the_timing_field():
    def big(size):
        return echo_tool("hashforge.big", impl=lambda args, ctx: "x" * size)

    edge = 65_536 - 140
    untimed = Registry([big(edge)], Config(include_timing=False, max_response_bytes=65_536)).dispatch("hashforge.big", {})
    assert untimed["ok"] is True
    timed = Registry([big(edge)], Config(include_timing=True, max_response_bytes=65_536)).dispatch("hashforge.big", {})
    assert timed["ok"] is False and timed["error"]["code"] == "limit_exceeded"
    fits = Registry([big(edge - 100)], Config(include_timing=True, max_response_bytes=65_536)).dispatch("hashforge.big", {})
    from bn_orchestrator.envelope import to_json

    assert fits["ok"] is True and len(to_json(fits).encode("utf-8")) <= 65_536


def test_deadline_and_cancellation_reach_the_implementation():
    seen = {}

    def impl(args, ctx):
        seen.update(deadline=ctx.deadline, event=ctx.cancel_event, registry=ctx.registry, timeout=ctx.timeout_s)
        return None

    tool = echo_tool(impl=impl, timeout_s=7)
    registry = Registry([tool], Config(include_timing=False))
    import threading

    event = threading.Event()
    deadline = time.monotonic() + 3
    registry.dispatch("hashforge.echo", {}, deadline=deadline, cancel_event=event)
    assert seen == {"deadline": deadline, "event": event, "registry": registry, "timeout": 7.0}
    registry.dispatch("hashforge.echo", {})
    assert seen["deadline"] <= time.monotonic() + 7


def test_a_tools_own_shorter_limit_holds_against_a_later_deadline():
    """A pipeline step passes the meta-tool's deadline; the tool's own timeout_s still bounds the run."""
    seen = {}

    def impl(args, ctx):
        seen.update(deadline=ctx.deadline, timeout=ctx.timeout_s)
        return None

    registry = Registry([echo_tool(impl=impl, timeout_s=7)], Config(include_timing=False))
    before = time.monotonic()
    late = before + 3600
    registry.dispatch("hashforge.echo", {}, deadline=late)
    after = time.monotonic()
    assert seen["timeout"] == 7.0
    assert before + 7 <= seen["deadline"] <= after + 7 < late  # started + timeout_s, not the caller's deadline


def test_handler_that_raises_is_contained(caplog):
    def handler(arguments):
        current_context().warn("before the crash")
        raise ValueError("bug")

    registry = Registry([raw_spec(handler)], Config(include_timing=False))
    with caplog.at_level(logging.ERROR, logger="bn_orchestrator.registry"):
        result = registry.dispatch("hashforge.raw", {})
    assert result["error"]["code"] == "internal_error"
    assert "failed unexpectedly (ValueError)" in result["error"]["message"]
    assert result["warnings"] == ["before the crash"]
    assert any(record.exc_info for record in caplog.records)


def test_handler_that_exits_is_contained():
    def handler(arguments):
        raise SystemExit(1)

    result = Registry([raw_spec(handler)], Config(include_timing=False)).dispatch("hashforge.raw", {})
    assert result["error"]["code"] == "internal_error"


@pytest.mark.parametrize(
    "returned, fragment",
    [
        (None, "an envelope must be a dict"),
        ({"ok": True}, "malformed envelope keys"),
        (success("hashforge.other", NONE, 1), "instead of 'hashforge.raw'/'none'"),
        (success("hashforge.raw", RAW_BYTES, 1), "instead of 'hashforge.raw'/'none'"),
        (success("hashforge.raw", NONE, {"blob": b"x"}), "not JSON-serializable"),
    ],
)
def test_handler_returning_a_bad_envelope(returned, fragment):
    result = Registry([raw_spec(lambda arguments: returned)], Config(include_timing=False)).dispatch("hashforge.raw", {})
    assert result["error"]["code"] == "internal_error"
    assert "returned an invalid result" in result["error"]["message"]
    assert fragment in result["error"]["message"]


def test_hand_written_envelopes_are_finalized_and_reconciled(tiny_pe):
    def handler(arguments):
        binary = current_context().load(tiny_pe)
        return success("hashforge.raw", NONE, {"pair": (binary.size, binary.format)})

    registry = Registry([raw_spec(handler)], Config(include_timing=False, allowed_roots=(FIXTURES_DIR,)))
    result = registry.dispatch("hashforge.raw", {})
    assert result["data"] == {"pair": [1024, "pe"]}
    assert result["meta"]["bytes_read"] == 1024


def test_data_schema_is_enforced():
    schema = {"type": "object", "required": ["count"], "properties": {"count": {"type": "integer"}}}
    good = echo_tool("hashforge.good", impl=lambda args, ctx: {"count": 1}, data_schema=schema)
    bad = echo_tool("hashforge.bad", impl=lambda args, ctx: ToolResult({"count": "one"}), data_schema=schema)
    failing = echo_tool("hashforge.fails", impl=lambda args, ctx: (_ for _ in ()).throw(ValueError("x")), data_schema=schema)
    registry = Registry([good, bad, failing], Config(include_timing=False))
    assert registry.dispatch("hashforge.good", {})["ok"] is True
    result = registry.dispatch("hashforge.bad", {})
    assert result["error"]["code"] == "internal_error" and "violates its data_schema at $.count" in result["error"]["message"]
    assert registry.dispatch("hashforge.fails", {})["error"]["code"] == "internal_error"  # failures are not schema-checked


def test_bn_analysis_tools_are_labelled():
    analysis = object_schema({"edges": {"type": "array", "maxItems": 10, "description": "Edges, from bn_callees."}},
                             description="Call graph data from Binary Ninja.")
    tool = define_tool(
        name="call-paths.count", title="Count", description="Count.", requirement=BN_ANALYSIS,
        input_schema=object_schema({"analysis": analysis}, ["analysis"]),
        bn_sources=["bn_callees"], impl=lambda args, ctx: len(args["analysis"]["edges"]),
    )
    result = Registry([tool], Config(include_timing=False)).dispatch("call-paths.count", {"analysis": {"edges": [1]}})
    assert result["requirement"] == "bn_analysis" and result["meta"]["analysis_source"] == "caller_supplied"
    assert result["data"] == 1


def test_timeout_envelopes():
    tool = echo_tool(timeout_s=12)
    registry = Registry([tool], Config(include_timing=True, max_concurrency=3))
    started = time.monotonic()
    overran = registry.timeout_envelope(tool, started=started)
    assert overran["error"]["code"] == "timeout"
    assert "did not finish within its time limit of 12 s" in overran["error"]["message"]
    assert overran["error"]["details"] == {"timeout_s": 12.0}
    assert overran["meta"]["elapsed_ms"] >= 0
    waited = registry.timeout_envelope(tool, started=started, waited_for_worker=True)
    assert "no worker became free within 12 s (3 tool calls were already running)" in waited["error"]["message"]


def test_raw_bytes_dispatch_reads_through_the_policy(config, tiny_pe, tmp_path):
    tool = define_tool(name="pe-triage.size", title="Size", description="Size.", requirement=RAW_BYTES,
                       input_schema=object_schema({"path": dict(PATH_SCHEMA)}, ["path"]),
                       impl=lambda args, ctx: ctx.binary.size)
    registry = Registry([tool], config)
    assert registry.dispatch("pe-triage.size", {"path": tiny_pe})["data"] == 1024
    outside = os.path.join(os.path.dirname(os.path.dirname(FIXTURES_DIR)), "pyproject.toml")
    denied = registry.dispatch("pe-triage.size", {"path": outside})
    assert denied["error"]["code"] == "access_denied" and denied["meta"]["bytes_read"] == 0


def test_sys_modules_are_untouched_by_discovery():
    before = {name for name in sys.modules if name.startswith("bn_orchestrator.adapters.")}
    Registry.discover(Config())
    after = {name for name in sys.modules if name.startswith("bn_orchestrator.adapters.")}
    expected = {f"bn_orchestrator.adapters.{spec.plugin.replace('-', '_')}" for spec in discover_adapter_specs()}
    assert after - before <= expected | {"bn_orchestrator.adapters._orchestrator"}


def test_adapter_package_helper_is_isolated(tmp_path, monkeypatch):
    package = adapter_package(tmp_path, monkeypatch, {"hashforge": ECHO_ADAPTER})
    assert textwrap.dedent(ECHO_ADAPTER).strip().splitlines()[0].startswith("from bn_orchestrator")
    assert discover_adapter_specs(package)[0].name == "hashforge.echo"


# ---------------------------------------------------------------------------
# orchestration meta-tools: discovery of the adapter package's _orchestrator module
# ---------------------------------------------------------------------------

META_ADAPTER = """
from bn_orchestrator.adapters.base import NONE, define_tool, object_schema

TOOLS = [
    define_tool(
        name="orchestrator.ping",
        title="Ping",
        description="Answer pong.",
        requirement=NONE,
        input_schema=object_schema({}),
        impl=lambda args, ctx: {"pong": True},
    )
]
"""


def test_the_shipped_meta_tools_are_discovered():
    from bn_orchestrator.registry import META_MODULE, discover_meta_specs

    assert META_MODULE == "_orchestrator"
    assert [spec.name for spec in discover_meta_specs()] == [
        "orchestrator.list_capabilities", "orchestrator.analyze", "orchestrator.run_pipeline",
    ]
    assert all(spec.plugin == "orchestrator" for spec in discover_meta_specs())


def test_meta_tools_of_a_custom_package(tmp_path, monkeypatch):
    package = adapter_package(tmp_path, monkeypatch, {"hashforge": ECHO_ADAPTER, "_orchestrator": META_ADAPTER})
    registry = Registry.discover(Config(include_timing=False), package=package)
    assert registry.names() == sorted(BUILTIN_NAMES + ["hashforge.echo", "orchestrator.ping"])
    assert registry.dispatch("orchestrator.ping", {})["data"] == {"pong": True}
    without = Registry.discover(Config(), package=package, include_builtins=False)
    assert without.names() == ["hashforge.echo"]  # meta-tools are built-in tools: they come with include_builtins


@pytest.mark.parametrize(
    "source, fragment",
    [
        ("raise ImportError('broken meta module')\n", "'_orchestrator' failed to import: ImportError: broken meta module"),
        ("X = 1\n", "'_orchestrator' must define TOOLS"),
        ("TOOLS = []\n", "'_orchestrator' must define TOOLS"),
        (ECHO_ADAPTER, "it may only define orchestrator.* meta-tools"),
        (META_ADAPTER.replace("orchestrator.ping", "orchestrator.status"), "duplicate tool name 'orchestrator.status'"),
        (META_ADAPTER + "TOOLS = TOOLS * 2\n", "duplicate tool name 'orchestrator.ping'"),
    ],
)
def test_meta_discovery_fails_loudly(tmp_path, monkeypatch, source, fragment):
    package = adapter_package(tmp_path, monkeypatch, {"_orchestrator": source})
    with pytest.raises(RegistrationError, match=fragment.replace("(", r"\(").replace(")", r"\)").replace("*", r"\*")):
        Registry.discover(Config(), package=package)


def test_a_meta_package_instead_of_a_module_is_refused(tmp_path, monkeypatch):
    package = adapter_package(tmp_path, monkeypatch, {"_orchestrator/": META_ADAPTER})
    with pytest.raises(RegistrationError, match="must be a module, not a package"):
        Registry.discover(Config(), package=package)


def test_adapter_modules_still_skip_private_modules(tmp_path, monkeypatch):
    package = adapter_package(tmp_path, monkeypatch, {"hashforge": ECHO_ADAPTER, "_orchestrator": META_ADAPTER})
    assert [spec.name for spec in discover_adapter_specs(package)] == ["hashforge.echo"]


def test_collisions_between_built_in_meta_and_adapter_tools_are_refused():
    from bn_orchestrator.registry import discover_meta_specs

    specs = builtin_tools() + discover_meta_specs() + discover_adapter_specs()
    assert len({spec.name for spec in specs}) == len(specs)  # the shipped catalogue has no collision
    with pytest.raises(RegistrationError, match="duplicate tool name 'orchestrator.analyze'"):
        Registry(specs + [discover_meta_specs()[1]])
    with pytest.raises(RegistrationError, match="duplicate tool name 'pe-triage.scan'"):
        Registry(specs + [echo_tool("pe-triage.scan")])


# ---------------------------------------------------------------------------
# dispatch options used by the meta-tools: preloaded files and tighter limits
# ---------------------------------------------------------------------------

def size_tool(seen):
    def impl(args, ctx):
        seen.append(ctx.binary)
        return {"size": ctx.binary.size}

    return define_tool(name="pe-triage.size", title="Size", description="Size.", requirement=RAW_BYTES,
                       input_schema=object_schema({"path": dict(PATH_SCHEMA)}, ["path"]), impl=impl)


def test_preloaded_files_are_reused_not_read_again(tmp_path):
    from bn_orchestrator.loader import load_binary

    target = tmp_path / "sample.bin"
    target.write_bytes(b"MZ" + bytes(62))
    config = Config(allowed_roots=(str(tmp_path),), include_timing=False)
    binary = load_binary(str(target), config.load_policy())
    target.unlink()  # a second read would now fail with file_not_found
    seen = []
    registry = Registry([size_tool(seen)], config)
    result = registry.dispatch("pe-triage.size", {"path": str(target)}, preloaded={str(target): binary})
    assert result["ok"] is True and result["data"] == {"size": 64}
    assert seen == [binary] and seen[0] is binary
    assert result["meta"]["bytes_read"] == 64 and result["meta"]["inputs"][0]["sha256"] == binary.sha256
    missing = registry.dispatch("pe-triage.size", {"path": str(target)})
    assert missing["error"]["code"] == "file_not_found"


def test_preloaded_files_only_match_their_exact_path(tmp_path, tiny_pe):
    from bn_orchestrator.loader import load_binary

    other = tmp_path / "other.bin"
    other.write_bytes(b"\x7fELF" + bytes(60))
    config = Config(allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
    shared = load_binary(tiny_pe, config.load_policy())
    seen = []
    result = Registry([size_tool(seen)], config).dispatch("pe-triage.size", {"path": str(other)},
                                                         preloaded={tiny_pe: shared})
    assert result["data"] == {"size": 64} and seen[0] is not shared


def test_limits_override_can_only_tighten():
    from bn_orchestrator.envelope import Limits

    tool = echo_tool("hashforge.many", impl=lambda args, ctx: {"items": list(range(50)), "text": "x" * 1000})
    registry = Registry([tool], Config(include_timing=False, max_list_items=100, max_string_chars=500))
    plain = registry.dispatch("hashforge.many", {})
    assert len(plain["data"]["items"]) == 50 and len(plain["data"]["text"]) == 500
    tight = registry.dispatch("hashforge.many", {}, limits=Limits(max_list_items=10, max_string_chars=300))
    assert len(tight["data"]["items"]) == 10 and len(tight["data"]["text"]) == 300
    assert tight["meta"]["truncated"] is True
    assert {record["kind"] for record in tight["meta"]["truncations"]} == {"list", "string"}
    loose = registry.dispatch("hashforge.many", {}, limits=Limits(max_list_items=10_000, max_string_chars=100_000))
    assert loose == plain  # an override above the configuration changes nothing


def test_limits_override_keeps_room_for_timing():
    from bn_orchestrator.envelope import Limits

    registry = Registry([echo_tool()], Config(include_timing=True))
    assert registry._limits(Limits(max_response_bytes=10)).max_response_bytes == 1
    result = registry.dispatch("hashforge.echo", {"text": "hello"}, limits=Limits(max_response_bytes=10))
    assert result["ok"] is False and result["error"]["code"] == "limit_exceeded"


def test_limits_override_reaches_the_handler_before_the_response_check():
    from bn_orchestrator.envelope import Limits

    seen = []

    def impl(args, ctx):
        seen.append(ctx.config.limits())
        return {"items": ["A" * 200_000 for _ in range(20)]}

    registry = Registry([echo_tool("pe-triage.big", impl=impl)], Config(include_timing=False))
    full = registry.dispatch("pe-triage.big", {})
    assert full["ok"] is False and full["error"]["code"] == "limit_exceeded"  # too large at the configured bounds
    step = Limits(max_list_items=250, max_string_chars=4096, max_depth=56, max_response_bytes=2 * 1024 * 1024)
    result = registry.dispatch("pe-triage.big", {}, limits=step)
    assert result["ok"] is True and result["meta"]["truncated"] is True
    assert [len(item) for item in result["data"]["items"]] == [4096] * 20
    assert seen[-1].max_string_chars == 4096 and seen[-1].max_list_items == 250
    assert registry.config.max_string_chars == 262_144  # the registry's own configuration is unchanged


def test_data_schema_tolerates_the_cuts_of_the_output_bounds():
    schema = {
        "type": "object",
        "properties": {
            "pair": {"type": "array", "minItems": 2, "maxItems": 2, "items": {"type": "integer"}},
            "text": {"type": "string", "minLength": 300, "pattern": "^x+y$"},
            "count": {"type": "integer"},
        },
    }
    good = echo_tool("hashforge.cut", impl=lambda args, ctx: {"pair": [1, 2], "text": "x" * 999 + "y", "count": 1},
                     data_schema=schema)
    bad = echo_tool("hashforge.cutbad", impl=lambda args, ctx: {"pair": [1, 2], "count": "one"}, data_schema=schema)
    registry = Registry([good, bad], Config(include_timing=False, max_list_items=1, max_string_chars=256))
    result = registry.dispatch("hashforge.cut", {})
    assert result["ok"] is True and result["meta"]["truncated"] is True
    assert result["data"]["pair"] == [1] and len(result["data"]["text"]) == 256
    assert result["meta"]["truncations"][0]["path"] == "$.data.pair"  # the list bound also cuts this record list
    broken = registry.dispatch("hashforge.cutbad", {})  # a violation the cuts do not explain is still reported
    assert broken["error"]["code"] == "internal_error" and "violates its data_schema at $.count" in broken["error"]["message"]


def test_limits_override_keeps_the_allowed_roots_fixed_at_start_up(tmp_path, monkeypatch):
    from bn_orchestrator import config as config_module
    from bn_orchestrator.envelope import Limits

    seen = []

    def impl(args, ctx):
        seen.append(ctx.config)
        return {"ok": True}

    registry = Registry([echo_tool("pe-triage.roots", impl=impl)],
                        Config(allowed_roots=(str(tmp_path),), include_timing=False))
    roots = registry.config.allowed_roots

    def resolve_again(root):
        raise AssertionError(f"allowed root {root!r} resolved again for a call")

    monkeypatch.setattr(config_module, "normalize_root", resolve_again)
    step = Limits(max_list_items=250, max_string_chars=4096, max_depth=56, max_response_bytes=2 * 1024 * 1024)
    result = registry.dispatch("pe-triage.roots", {}, limits=step)
    assert result["ok"] is True
    assert seen[-1] is not registry.config and seen[-1].allowed_roots == roots
    assert seen[-1].max_list_items == 250 and seen[-1].max_string_chars == 4096
    assert registry.config.max_list_items == 10_000 and registry.config.allowed_roots == roots
    registry.dispatch("pe-triage.roots", {})
    assert seen[-1] is registry.config  # no override: the registry's own configuration


def test_data_schema_cut_errors_do_not_use_up_the_error_cap():
    schema = {
        "type": "object",
        "properties": {
            "names": {"type": "array", "items": {"type": "string", "pattern": "^a+b$", "minLength": 300}},
            "count": {"type": "integer"},
        },
    }
    tool = echo_tool("hashforge.many", data_schema=schema,
                     impl=lambda args, ctx: {"names": ["a" * 300 + "b"] * 30, "count": "one"})
    registry = Registry([tool], Config(include_timing=False, max_string_chars=256))
    result = registry.dispatch("hashforge.many", {})  # 60 errors from the 30 cuts come before the real one
    assert result["ok"] is False and result["error"]["code"] == "internal_error"
    assert "violates its data_schema at $.count" in result["error"]["message"]


def test_data_schema_cut_lookup_matches_long_and_odd_keys():
    long_key = "k" * 100
    schema = {
        "type": "object",
        "properties": {
            long_key: {"type": "array", "minItems": 2},
            "odd key": {"type": "array", "minItems": 2},
        },
    }
    tool = echo_tool("hashforge.keys", data_schema=schema,
                     impl=lambda args, ctx: {long_key: [1, 2, 3], "odd key": [1, 2, 3]})
    registry = Registry([tool], Config(include_timing=False, max_list_items=1))
    result = registry.dispatch("hashforge.keys", {})
    assert result["ok"] is True and result["meta"]["truncated"] is True
    assert result["data"] == {long_key: [1], "odd key": [1]}


def test_timeout_override_can_only_shorten_and_is_reported():
    def wait(args, ctx):
        seen.append(ctx.timeout_s)
        while not ctx.should_stop():
            time.sleep(0.01)
        ctx.check()

    seen = []
    observed = []
    registry = Registry([echo_tool("hashforge.wait", impl=wait, timeout_s=60),
                         echo_tool("hashforge.probe", impl=lambda args, ctx: observed.append(ctx.timeout_s))],
                        Config(include_timing=False))
    result = registry.dispatch("hashforge.wait", {}, timeout_s=0.2)
    assert result["error"]["code"] == "timeout" and seen == [0.2]
    assert result["error"]["message"] == "hashforge.wait did not finish within its time limit of 0.2 s"
    registry.dispatch("hashforge.probe", {}, timeout_s=600)
    assert observed == [120.0]  # an override above the tool's limit (the server-wide 120 s here) changes nothing
