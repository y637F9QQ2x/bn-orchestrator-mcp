"""End to end: the console entry point over real stdio, and the command-line modes in-process."""

from __future__ import annotations

import io
import json
import logging
import os
import queue
import shutil
import subprocess
import sys
import threading

import pytest

from bn_orchestrator import __version__
from bn_orchestrator import server as server_module
from bn_orchestrator.adapters.base import NONE, define_tool, object_schema
from bn_orchestrator.builtin import builtin_tools
from bn_orchestrator.config import Config
from bn_orchestrator.errors import RegistrationError
from bn_orchestrator.registry import Registry, discover_adapter_specs, discover_meta_specs
from conftest import FIXTURES_DIR, REPO_ROOT, TINY_PE, make_plugin

#: The complete catalogue: built-in tools, orchestration meta-tools and every adapter tool.
FULL_CATALOGUE = len(builtin_tools()) + len(discover_meta_specs()) + len(discover_adapter_specs())

INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}},
}


def child_environment():
    env = {name: value for name, value in os.environ.items()
           if not name.startswith("BN_ORCH_") and name != "BN_EXTENSIONS_PATH"}
    env["BN_ORCH_ALLOWED_ROOTS"] = FIXTURES_DIR
    env["BN_ORCH_TIMING"] = "0"
    env["PYTHONPATH"] = os.pathsep.join(item for item in (REPO_ROOT, env.get("PYTHONPATH", "")) if item)
    return env


def test_stdio_end_to_end():
    process = subprocess.Popen(
        [sys.executable, "-m", "bn_orchestrator"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=REPO_ROOT,
        env=child_environment(),
    )
    lines: "queue.Queue" = queue.Queue()
    errors = []

    def pump_stdout():
        for line in process.stdout:
            lines.put(line)
        lines.put(None)

    threading.Thread(target=pump_stdout, daemon=True).start()
    threading.Thread(target=lambda: errors.append(process.stderr.read()), daemon=True).start()

    def send(message):
        data = message if isinstance(message, bytes) else (json.dumps(message) + "\n").encode("utf-8")
        process.stdin.write(data)
        process.stdin.flush()

    def receive():
        line = lines.get(timeout=120)
        assert line is not None, f"the server closed stdout; stderr: {errors}"
        return json.loads(line)

    try:
        send(INITIALIZE)
        initialized = receive()
        assert initialized["id"] == 1
        assert initialized["result"]["protocolVersion"] == "2025-06-18"
        assert initialized["result"]["serverInfo"] == {"name": "bn-orchestrator-mcp", "version": __version__}
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        listed = receive()
        assert {tool["name"] for tool in listed["result"]["tools"]} >= {"orchestrator.status", "orchestrator.file_info"}
        assert len(listed["result"]["tools"]) == FULL_CATALOGUE
        send({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
              "params": {"name": "orchestrator.file_info", "arguments": {"path": TINY_PE}}})
        called = receive()
        envelope = called["result"]["structuredContent"]
        assert envelope["ok"] is True and envelope["data"]["format"] == "pe" and "elapsed_ms" not in envelope["meta"]
        send(b"not json\n")
        assert receive()["error"]["code"] == -32700
        process.stdin.close()
        assert process.wait(timeout=120) == 0
        assert lines.get(timeout=10) is None  # nothing but protocol lines was written to stdout
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


class StdioClient:
    """A JSON-RPC client for a server subprocess (one request at a time)."""

    def __init__(self, command, cwd, env):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, cwd=cwd, env=env)
        self.lines: "queue.Queue" = queue.Queue()
        self.errors = []
        self.last_id = 0
        threading.Thread(target=self._pump, daemon=True).start()
        threading.Thread(target=lambda: self.errors.append(self.process.stderr.read()), daemon=True).start()

    def _pump(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def notify(self, method):
        self.process.stdin.write((json.dumps({"jsonrpc": "2.0", "method": method}) + "\n").encode("utf-8"))
        self.process.stdin.flush()

    def request(self, method, params=None):
        self.last_id += 1
        message = {"jsonrpc": "2.0", "id": self.last_id, "method": method}
        if params is not None:
            message["params"] = params
        self.process.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
        self.process.stdin.flush()
        line = self.lines.get(timeout=300)
        assert line is not None, f"the server closed stdout; stderr: {self.errors}"
        reply = json.loads(line)
        assert reply["id"] == self.last_id
        return reply

    def call(self, name, arguments):
        return self.request("tools/call", {"name": name, "arguments": arguments})["result"]

    def finish(self):
        self.process.stdin.close()
        return self.process.wait(timeout=120)

    def kill(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()


def test_server_module_lists_every_tool_when_plugins_are_missing(tmp_path):
    """``python -m bn_orchestrator.server`` from an installed-like copy whose plugin roots hold almost nothing.

    The copy has no pyproject.toml next to it, so the only plugin roots are BN_EXTENSIONS_PATH: one root with a
    single (fake) plugin and one root that does not exist.  The server must start, list the complete catalogue,
    and answer every call -- the meta-tools with a full report, the tools of missing plugins with
    plugin_unavailable.
    """
    package = tmp_path / "site" / "bn_orchestrator"
    shutil.copytree(os.path.join(REPO_ROOT, "bn_orchestrator"), str(package),
                    ignore=shutil.ignore_patterns("__pycache__"))
    roots = tmp_path / "plugins"
    make_plugin(str(roots), "pe-triage")
    env = child_environment()
    env["PYTHONPATH"] = str(tmp_path / "site")
    env["BN_EXTENSIONS_PATH"] = os.pathsep.join([str(roots), str(tmp_path / "not-mounted")])
    client = StdioClient([sys.executable, "-m", "bn_orchestrator.server"], str(tmp_path), env)
    try:
        initialized = client.request("initialize", INITIALIZE["params"])
        assert initialized["result"]["serverInfo"]["name"] == "bn-orchestrator-mcp"
        assert "orchestrator.list_capabilities" in initialized["result"]["instructions"]
        client.notify("notifications/initialized")
        tools = client.request("tools/list")["result"]["tools"]
        names = [tool["name"] for tool in tools]
        assert len(names) == len(set(names)) == FULL_CATALOGUE
        assert {"orchestrator.list_capabilities", "orchestrator.analyze", "orchestrator.run_pipeline"} <= set(names)

        capabilities = client.call("orchestrator.list_capabilities", {"include_descriptions": False})
        summary = capabilities["structuredContent"]["data"]["summary"]
        assert capabilities["isError"] is False and summary["tools"] == FULL_CATALOGUE
        assert summary["plugins_available"] == ["pe-triage"] and len(summary["plugins_unavailable"]) == 39
        assert capabilities["structuredContent"]["data"]["tools"]["total"] == FULL_CATALOGUE

        analysis = client.call("orchestrator.analyze", {"path": TINY_PE, "now": 0})
        report = analysis["structuredContent"]["data"]
        assert analysis["isError"] is False and report["file"]["format"] == "pe"
        assert report["battery"]["ok"] == 0 and report["battery"]["failed"] == report["battery"]["ran"] == 18
        assert {error["code"] for error in report["errors"]} == {"plugin_unavailable"}
        assert report["synthesis"]["summary"][0].startswith("tiny_pe.bin: pe data (x86_64, 64-bit)")

        missing = client.call("go-recover.identify", {"path": TINY_PE})
        assert missing["isError"] is True and missing["structuredContent"]["error"]["code"] == "plugin_unavailable"
        assert client.finish() == 0
        assert client.lines.get(timeout=10) is None  # nothing but protocol lines was written to stdout
    finally:
        client.kill()


RUNAWAY_SERVER = r"""
import sys
import time

import anyio

from bn_orchestrator import server
from bn_orchestrator.adapters.base import NONE, define_tool, object_schema
from bn_orchestrator.config import Config
from bn_orchestrator.registry import Registry

server.HARD_TIMEOUT_GRACE_S = 0.1


def spin(args, ctx):
    while True:  # a runaway core: it never looks at ctx.should_stop()
        time.sleep(0.05)


tool = define_tool(name="hashforge.spin", title="Spin", description="Never returns.", requirement=NONE,
                   input_schema=object_schema({}), impl=spin, timeout_s=0.3)
anyio.run(server.serve, Registry([tool], Config(include_timing=False)), sys.stdin.buffer, sys.stdout.buffer)
"""


def test_an_abandoned_runaway_call_never_keeps_the_process_alive():
    """The client closes stdin after a call was abandoned at its hard time limit: the server must still exit."""
    process = subprocess.Popen(
        [sys.executable, "-c", RUNAWAY_SERVER],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=REPO_ROOT,
        env=child_environment(),
    )
    lines: "queue.Queue" = queue.Queue()
    errors = []
    threading.Thread(target=lambda: [lines.put(line) for line in process.stdout] and None, daemon=True).start()
    threading.Thread(target=lambda: errors.append(process.stderr.read()), daemon=True).start()
    try:
        for message in (INITIALIZE, {"jsonrpc": "2.0", "method": "notifications/initialized"},
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "hashforge.spin"}}):
            process.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
            process.stdin.flush()
        assert json.loads(lines.get(timeout=120))["id"] == 1
        called = json.loads(lines.get(timeout=120))
        assert called["id"] == 2 and called["result"]["structuredContent"]["error"]["code"] == "timeout"
        process.stdin.close()
        try:
            code = process.wait(timeout=60)
        except subprocess.TimeoutExpired:  # pragma: no cover - the regression this test guards against
            pytest.fail(f"the server did not exit after end of input; stderr: {errors}")
        assert code == 0
    finally:
        if process.poll() is None:  # pragma: no cover - only after a failure
            process.kill()
            process.wait()


# ---------------------------------------------------------------------------
# command-line modes, in-process
# ---------------------------------------------------------------------------

@pytest.fixture
def no_suite(monkeypatch):
    from bn_orchestrator import plugins

    monkeypatch.setattr(plugins, "source_checkout_suite_dir", lambda: None)


@pytest.fixture
def builtins_only(monkeypatch):
    """Discovery yields only the built-in tools, so the test does not depend on which adapters exist."""
    monkeypatch.setattr(server_module.Registry, "discover",
                        classmethod(lambda cls, config=None, **kwargs: Registry(builtin_tools(), config)))


def test_version(capsys):
    with pytest.raises(SystemExit) as info:
        server_module.main(["--version"])
    assert info.value.code == 0
    assert capsys.readouterr().out.strip() == f"bn-orchestrator-mcp {__version__}"


def test_list_tools(capsys, no_suite):
    assert server_module.main(["--list-tools"]) == 0
    tools = json.loads(capsys.readouterr().out)
    assert {tool["name"] for tool in tools} >= {"orchestrator.status", "orchestrator.catalog", "orchestrator.file_info"}
    assert all("inputSchema" in tool and "outputSchema" in tool for tool in tools)


def test_check_healthy(capsys, no_suite, builtins_only):
    assert server_module.main(["--check"]) == 0
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["ok"] is True and envelope["tool"] == "orchestrator.status"


def test_check_reports_unavailable_plugins(capsys, monkeypatch, no_suite):
    tool = define_tool(name="pe-triage.scan", title="Scan", description="Scan.", requirement=NONE,
                       input_schema=object_schema({}), impl=lambda args, ctx: None)
    monkeypatch.setattr(server_module.Registry, "discover",
                        classmethod(lambda cls, config=None, **kwargs: Registry(builtin_tools() + [tool], config)))
    assert server_module.main(["--check"]) == 1
    rows = {row["plugin_id"]: row for row in json.loads(capsys.readouterr().out)["data"]["plugins"]}
    assert rows["pe-triage"]["state"] == "unavailable" and rows["pe-triage"]["tools"] == ["pe-triage.scan"]


def test_check_fails_for_an_unavailable_plugin_cut_from_the_listing(capsys, monkeypatch, no_suite):
    """BN_ORCH_MAX_LIST_ITEMS cuts the printed plugin rows; the verdict must still see every plugin."""
    tool = define_tool(name="pe-triage.scan", title="Scan", description="Scan.", requirement=NONE,
                       input_schema=object_schema({}), impl=lambda args, ctx: None)
    monkeypatch.setattr(server_module.Registry, "discover",
                        classmethod(lambda cls, config=None, **kwargs: Registry(builtin_tools() + [tool], config)))
    monkeypatch.setenv("BN_ORCH_MAX_LIST_ITEMS", "1")
    assert server_module.main(["--check"]) == 1
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["meta"]["truncated"] is True
    assert [row["plugin_id"] for row in envelope["data"]["plugins"]] != ["pe-triage"]  # its row was cut


def test_check_output_does_not_depend_on_the_console_code_page(monkeypatch, no_suite, builtins_only, tmp_path):
    """A non-cp1252 character in the report (here a configured path) must not crash a redirected --check."""
    missing = str(tmp_path / "not-→-mounted")
    monkeypatch.setenv("BN_EXTENSIONS_PATH", missing)
    raw = io.BytesIO()
    stdout = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", stdout)
    assert server_module.main(["--check"]) == 0
    stdout.flush()
    envelope = json.loads(raw.getvalue().decode("ascii"))
    assert envelope["data"]["config"]["missing_extension_paths"] == [missing]


def test_a_missing_plugin_root_does_not_stop_the_server(capsys, caplog, monkeypatch, no_suite, builtins_only, tmp_path):
    missing = str(tmp_path / "not-mounted")
    monkeypatch.setenv("BN_EXTENSIONS_PATH", missing)
    with caplog.at_level(logging.WARNING, logger="bn_orchestrator.server"):
        assert server_module.main(["--check"]) == 0
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["data"]["config"]["missing_extension_paths"] == [missing]
    assert any(missing in item for item in envelope["warnings"])
    assert any(missing in record.getMessage() for record in caplog.records)


def test_configuration_errors_stop_the_server(capsys, monkeypatch, no_suite):
    monkeypatch.setenv("BN_ORCH_MAX_FILE_BYTES", "lots")
    assert server_module.main([]) == 2
    assert "BN_ORCH_MAX_FILE_BYTES" in capsys.readouterr().err


def test_registration_errors_stop_the_server(capsys, monkeypatch, no_suite):
    def broken(cls, config=None, **kwargs):
        raise RegistrationError("two tools named pe-triage.scan")

    monkeypatch.setattr(server_module.Registry, "discover", classmethod(broken))
    assert server_module.main([]) == 2
    assert "two tools named pe-triage.scan" in capsys.readouterr().err


class _Stdin:
    def __init__(self, data: bytes):
        self.buffer = io.BytesIO(data)


def test_main_serves_until_end_of_input(monkeypatch, caplog, no_suite):
    output = io.BytesIO()
    monkeypatch.setattr(server_module, "_isolate_stdout", lambda: output)
    request = json.dumps(dict(INITIALIZE, id=5)).encode("utf-8") + b"\n"
    monkeypatch.setattr(sys, "stdin", _Stdin(request))
    with caplog.at_level(logging.WARNING, logger="bn_orchestrator.server"):
        assert server_module.main([]) == 0
    assert any("file access is disabled" in record.getMessage() for record in caplog.records)
    response = json.loads(output.getvalue().splitlines()[0])
    assert response["id"] == 5 and response["result"]["serverInfo"]["name"] == "bn-orchestrator-mcp"


def test_main_with_file_access_configured(monkeypatch, caplog, no_suite):
    monkeypatch.setenv("BN_ORCH_ALLOWED_ROOTS", FIXTURES_DIR)
    monkeypatch.setattr(server_module, "_isolate_stdout", lambda: io.BytesIO())
    monkeypatch.setattr(sys, "stdin", _Stdin(b""))
    with caplog.at_level(logging.WARNING, logger="bn_orchestrator.server"):
        assert server_module.main([]) == 0
    assert not any("file access is disabled" in record.getMessage() for record in caplog.records)


def test_keyboard_interrupt_exits_cleanly(monkeypatch, no_suite):
    monkeypatch.setattr(server_module, "_isolate_stdout", lambda: io.BytesIO())
    monkeypatch.setattr(sys, "stdin", _Stdin(b""))

    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(server_module.anyio, "run", interrupted)
    assert server_module.main([]) == 130


def test_log_level(monkeypatch, caplog):
    monkeypatch.setenv("BN_ORCH_LOG_LEVEL", "LOUD")
    with caplog.at_level(logging.WARNING, logger="bn_orchestrator.server"):
        server_module._configure_logging()
    assert any("not a logging level" in record.getMessage() for record in caplog.records)
    monkeypatch.setenv("BN_ORCH_LOG_LEVEL", "info")
    server_module._configure_logging()


def test_catalogue_matches_tools_list():
    registry = Registry(builtin_tools(), Config())
    entries = server_module.catalogue(registry)
    assert [entry["name"] for entry in entries] == registry.names()
    assert all(entry["_meta"]["bn-orchestrator/canonical-name"] == entry["name"] for entry in entries)
