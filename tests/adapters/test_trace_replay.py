"""trace-replay adapter tests (need a trace-replay checkout: see conftest.PLUGIN_ROOTS).

The Tenet trace below is bundled as a zlib-compressed, base64-encoded constant.  It is
synthetic (no real program, no third-party code) and was generated with the trace-replay
test builder ``tests/tracegen.py`` of the plugin repository:

* ``TRACE``: ``tracegen.generate("x86_64", steps=80, seed=3).text`` encoded as ASCII -- an
  80-step x86-64 Tenet trace (one line per instruction, changed registers then mr=/mw=/mrw=
  memory accesses) with straight-line code, calls, returns and stack/data/heap accesses.
  Step 0's instruction writes 2 bytes at 0x14fea0; the entry program counter is 0x140001000.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import threading
import zlib
from types import SimpleNamespace

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS

from bn_orchestrator import plugins
from bn_orchestrator.adapters import trace_replay as adapter
from bn_orchestrator.adapters.base import RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

TRACE_SHA256 = "8e4931a86a844754d626e982a6b5e3412aec56accc00c32317f7256e154a3146"
TRACE = zlib.decompress(base64.b64decode("""
eNp9WEmOHDkSvOdb6kBf6CQDmMeQTjrQhwYGNYfp548xM7KUEd0aCBIQFBdfzczzu//1r/RXK6Pk1Fh8DYmYX99jLzOZ4E+rI3Mb2r++fS+
vXkYekfMa2ajr1/fcy6Xl0bit1luv6XnJv/fdOnjUmD1xiHb7+v7PXiaNSAkff+w9I1W8Pim5lZgNN+7lVXvFy5Ekr+icv77rfqdSNM91mm
mOjs0Nq3WmJHW5suVkCqMoYVmIjJWLjJg0RbBMWB6lFWy3WIubFhhFvC/pZaqMXKqJpLIvkb3scD7NMo05W4EdpFi23HvzyqUFax1whjKWp9
sIWtSltaiMqP3xcjilRPj7eJ2u8ElU0powZA79+vO/r7Csng6dXm7n+HH9Lqdxo5sVG2KZPHOW0xWbOlqfYw2fFHk9fsK+on5ezammX29HPV
LdVurL2Ke9z2RM5Nup50qzd2Tqdkf5+vP7/OSUZjpWh2cFju2Ejj4er5rqnDoC7GLJtZV2mhuOGLaQqUuVXG63+5k33Rmf3BtPSSr9/WiEr
cMdyW4rs6Wsw6ar9YlMJASiTb8EkFMjHP4JeRy4d2XUTvbILCs/Xi/2lZX6RBMUr3WMM/coexYEvgaPMfrN3rZP71qwCC8Elyb+p+R529Ye
Z/3btKSmbXZdkejr+9mWzDQXEXfC+9n8drqfbdIZnZULpzCyGHr1s6czdj05t5ZDkzZUtJyP5FWpGeWwNoR8nVWsXsTmkKIzTVx/OjQTa1n
qngf6ZMrZ5IhQnVGXpTqbtna1tL9rNWofgBdLhpCsGTdL55kRftad0DHzCRB9ttxkKEc0Ep2Pd95XbcdE9JrwmlMLKmtdH//pyyJl2JqlUW
UXr5fHuX92yKwvqAHmtKYBsOm9e6XLzYwQXmqejjWvl6Kr3wke0jLPOTogUOwMm3RBGF2XuHTbLb2hDFXsixglW6fOSbc7x+nPQsdTQYWwpI
jhP72w8jrUZfaWcrXarKWLXQKQvn53/nW42SHTu9oaMGtxmmicZ6VI1LnSIs0F/90vAIU76pnktmSQ6VR1lCTX21Nxw7H66+l/AJ8LW9xOz
tfJV7V4OZAnNYAd8GKlNMpJV8Q55kiRU63bqseJm4RaYAU6VmB1ezcJx5Q2d0O09PRxZ2RxKOGrBcjHW71B87rWgR0b70CoKktKbZoHtULs
01zQ6kxvvH3uj3UsSmVFlhzooVzDgUUqFMD1RPD8NJl1TPCrlIZq6dEu7cJxJJsbnb2MaQOYcDWT9KR1UpIMTC5ApsHtZEo3qd68i1utruM
abMonbcmMEY2JxLEx30JB9XbsrQIMLQTMBjSU7G0T7rMvcusuy2qkzEtqnFyzWxTP9JHgzYb5y6WMjnhmtkTpgl6mWntW8ds2Obd5QhekUV
ULdkq8ov+KWqfDi47byfr42DLqwWrjhQhGMVbj8LlxrtrtYL+6z+uktzEceIrYVlg88hvgwY4zVx3EtYBO6HzDCuQJQJ3x0Oh0vVPSR6/yw
cucyugnKLi1vniapDpQ3Lcsyhv0izhYPNU8dLHSvG3TlyFtp6pUYFaAhZadfCMZwASoJwnAY9Hb4Xz7vsVE01kSfVResTk6WVCZZwcGjWoM
jkd59kW329ROD3RkvE5o86lh9YYq6m+tClE5opS81rAsfsHSLHYWHLoeLi3u2Wlw0q/rNn/BAFSyuwD+MjupvR1x1BRoEUQRLlvU/qipASg
QNOMTARTixQCnM3hTYq8AUonHz2afRwOMrTr69Xnd/b+riHPBWQZRtwVdo6cWaaUWgBZxgrfA59vpfGXZdNNBKX8We2vH6NBoiYYjFh3ml8
lerUO+CEMg1FcsOuo1A1U1FN2RbnIwtTfxoS9F0Qgleu473q+WBKEzQRuWBovbh/it8yhRW9J14/HUr3bTGxXXQntjxBCtQJG7xqIfsI3Ic
cCtlrpVklllC4pmEKhlSx+qkF9Xmfwpi0n5xkwftObXysI3GPY1gDRdaeM19GjUrNdjiuZ+Dk+g9cKBVcS0+1bX7dlpDVycJ6Mmckp2O1wf
n9T5/wzkJ/r/jkrJ1vW78IXR0jwk7UHmNVkUWQtCW6asMI03lkFCkqdhXvvccv93gURf02/tpHbVZdT8rVMNw1IxzHkVfVr6bdv8+njw6h5
mtl9dtuqRO1rldwZk+dAc2H2OAUYTwrlCrjgDlu5n5CJF2mHzBjT1PTOyoxOASQMEX7WdMDVnhhPSgBXCGF0enwIh24F5m01CiqfOhcft+X
jh9QCVDgE8A7MTWutxg5FPI8mPlefC7JIzZEeGYro8KhUycMAZDN7QJj2z/g1XfqrvH4P6kY6vazqQu13d3pYacCtjmMIT/p620fw8VoH01
A3Jt8N+slDrUPMb76osLbwuKTb6rTXrKlnc3wN5X6jriXlHQck6xm0bXcJjGydPg2eew2SYQvRB8rZTZjXM/hCRNSiSPtnict97wHQMlRiq
1Xybm/227Q2kVR1sFygRRCtxuzQoxaFJQEs/TQr/i5CunmMJ5oTH5/bAdA6bOJZSTQU8bOdvOFbdwFQY+PAvyPVmTLxRPTo41ebCG2DgK8M
/Jfblu3wWnulRSB2gDU1MIAcum1U9BgA8mqW4X3f+wgM6MnGISPyYJFTWq+Zr95wH5nDUKX4KqR+4s7v0GQzAFX5kgSBehJ+3+JqJqf74H8
hiMQE=
"""))

SUMMARIZE = "trace-replay.summarize"
REGISTERS = "trace-replay.registers_at"
MEMORY = "trace-replay.memory_at"
ACCESSES = "trace-replay.accesses_at"
FIND_EXECUTION = "trace-replay.find_execution"
FIND_ACCESS = "trace-replay.find_access"
STEP_OVER = "trace-replay.step_over"
EXECUTION_COUNT = "trace-replay.execution_count"
TOOL_NAMES = [SUMMARIZE, REGISTERS, MEMORY, ACCESSES, FIND_EXECUTION, FIND_ACCESS, STEP_OVER, EXECUTION_COUNT]

ENTRY_PC = "0x140001000"
WRITE_ADDR = "0x14fea0"  # step 0's instruction writes 2 bytes here


def representative(name: str, path: str) -> dict:
    """Arguments that exercise a representative, non-empty result of each tool on the bundled trace."""
    return {
        SUMMARIZE: {"path": path},
        REGISTERS: {"path": path, "step": 0},
        MEMORY: {"path": path, "step": 0, "address": WRITE_ADDR, "length": 2},
        ACCESSES: {"path": path, "step": 0},
        FIND_EXECUTION: {"path": path, "address": ENTRY_PC},
        FIND_ACCESS: {"path": path, "address": WRITE_ADDR, "length": 2},
        STEP_OVER: {"path": path, "from_step": 0},
        EXECUTION_COUNT: {"path": path, "address": ENTRY_PC},
    }[name]


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def trace_registry(tmp_path):
    """A registry over the real trace-replay checkout (skips without one, fails on CI)."""

    def build(**overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir("trace-replay") is None:
            message = "plugin checkout not found: trace-replay (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        settings = dict(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)),
                        include_timing=False)
        settings.update(overrides)
        config = Config(**settings)
        plugins.configure(config.extension_paths)
        return Registry.discover(config)

    return build


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


@pytest.fixture
def trace_path(tmp_path) -> str:
    assert hashlib.sha256(TRACE).hexdigest() == TRACE_SHA256
    return write(tmp_path, "run.tenet", TRACE)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def code(result) -> str:
    assert result["ok"] is False and result["data"] is None
    return result["error"]["code"]


# ---------------------------------------------------------------------------
# the specs and the manifest
# ---------------------------------------------------------------------------


def test_tool_specs_are_valid_and_documented():
    names = [spec.name for spec in adapter.TOOLS]
    assert names == TOOL_NAMES
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == "trace-replay" and len(spec.name) <= 63
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) >= set(spec.data_schema.get("properties", {}))
        assert spec.input_schema["additionalProperties"] is False and "path" in spec.input_schema["required"]
        for argument in spec.input_schema["properties"].values():
            assert argument["description"].strip()
        assert spec.requirement == RAW_BYTES and spec.bn_sources == ()
    assert adapter.PLUGIN_ID == "trace-replay" and adapter.PACKAGE == plugins.KNOWN_PLUGINS["trace-replay"]


def test_manifest_fragment_lists_exactly_the_tools():
    path = os.path.join(os.path.dirname(adapter.__file__), "..", "manifest", "trace-replay.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "trace-replay.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/trace-replay", "ref": "1.0.4"}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    plugins.configure(())
    registry = Registry(adapter.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "run.tenet", TRACE)
    for name in TOOL_NAMES:
        assert registry.get(name) is not None
        assert code(registry.dispatch(name, representative(name, path))) == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# conformance: every tool returns data that validates against its data_schema
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", TOOL_NAMES)
def test_each_tool_conforms_to_its_data_schema(trace_registry, trace_path, name):
    # The registry validates the returned data against the tool's data_schema on every successful
    # call (a violation becomes internal_error), so ok True proves the data conforms.
    result = trace_registry().dispatch(name, representative(name, trace_path))
    assert result["ok"] is True, result["error"]


# ---------------------------------------------------------------------------
# the individual tools on the bundled trace
# ---------------------------------------------------------------------------


def test_summarize(trace_registry, trace_path):
    data = ok(trace_registry().dispatch(SUMMARIZE, {"path": trace_path}))
    arch = data["architecture"]
    assert arch["name"] == "x86_64" and arch["title"] == "x86-64" and arch["value_digits"] == 16
    assert "rip" in arch["register_names"] and "rsp" in arch["register_names"]
    assert arch["pc_index"] == arch["register_names"].index("rip")
    assert arch["sp_index"] == arch["register_names"].index("rsp")
    assert data["step_count"] == 80 and data["stats"]["steps"] == 80
    assert data["stats"]["lines"] >= 80 and data["stats"]["accesses"] >= 1
    assert data["most_executed_pages"]
    page = data["most_executed_pages"][0]
    assert page["page"].startswith("0x") and page["weight"] >= 1


def test_summarize_can_force_the_architecture(trace_registry, trace_path):
    data = ok(trace_registry().dispatch(SUMMARIZE, {"path": trace_path, "architecture": "x86_64"}))
    assert data["architecture"]["name"] == "x86_64" and data["step_count"] == 80


def test_registers_at(trace_registry, trace_path):
    data = ok(trace_registry().dispatch(REGISTERS, {"path": trace_path, "step": 0}))
    assert data["step"] == 0 and data["pc"] == ENTRY_PC
    by_name = {row["name"]: row for row in data["registers"]}
    assert by_name["rip"]["role"] == "pc" and by_name["rip"]["value"] == ENTRY_PC
    assert by_name["rsp"]["role"] == "sp" and by_name["rsp"]["value"].startswith("0x")
    assert all(row["role"] == "" for name, row in by_name.items() if name not in ("rip", "rsp"))


def test_registers_at_clamps_a_step_past_the_end(trace_registry, trace_path):
    result = trace_registry().dispatch(REGISTERS, {"path": trace_path, "step": 9999})
    data = ok(result)
    assert data["step"] == 79
    assert any("clamped to 79" in warning for warning in result["warnings"])


def test_memory_at(trace_registry, trace_path):
    result = trace_registry().dispatch(MEMORY, {"path": trace_path, "step": 0, "address": WRITE_ADDR, "length": 2})
    data = ok(result)
    assert data["address"] == WRITE_ADDR and data["length"] == 2
    assert len(data["states"]) == 2 and len(data["access"]) == 2 and len(data["after"]) == 2
    assert data["access"] == [2, 2]  # step 0's instruction writes both bytes
    assert all(value is not None and 0 <= value <= 255 for value in data["after"])
    assert data["complete"] is True and len(data["data_hex"]) == 4


def test_memory_at_rejects_a_window_past_the_address_space(trace_registry, trace_path):
    result = trace_registry().dispatch(MEMORY, {"path": trace_path, "step": 0,
                                                "address": "0xffffffffffffffff", "length": 2})
    assert code(result) == "invalid_input"


def test_accesses_at(trace_registry, trace_path):
    data = ok(trace_registry().dispatch(ACCESSES, {"path": trace_path, "step": 0}))
    page = data["accesses"]
    assert page["total"] >= 1
    item = next(entry for entry in page["items"] if entry["address"] == WRITE_ADDR)
    assert item["kind"] == "write" and item["length"] == 2 and len(item["data_hex"]) == 4


def test_find_execution(trace_registry, trace_path):
    registry = trace_registry()
    forward = ok(registry.dispatch(FIND_EXECUTION, {"path": trace_path, "address": ENTRY_PC}))
    assert forward["found"] == 0 and forward["from_step"] == -1 and forward["direction"] == "forward"
    backward = ok(registry.dispatch(FIND_EXECUTION, {"path": trace_path, "address": ENTRY_PC,
                                                     "direction": "backward"}))
    assert backward["found"] == 0 and backward["from_step"] == 80
    result = registry.dispatch(FIND_EXECUTION, {"path": trace_path, "address": "0xdeadbeef"})
    assert ok(result)["found"] is None
    assert any("does not execute" in warning for warning in result["warnings"])


def test_find_access(trace_registry, trace_path):
    registry = trace_registry()
    data = ok(registry.dispatch(FIND_ACCESS, {"path": trace_path, "address": WRITE_ADDR, "length": 2}))
    assert data["found"] == 0 and data["kinds"] == "readwrite" and data["length"] == 2
    writes = ok(registry.dispatch(FIND_ACCESS, {"path": trace_path, "address": WRITE_ADDR, "length": 2,
                                                "kinds": "write"}))
    assert writes["found"] == 0
    reads = ok(registry.dispatch(FIND_ACCESS, {"path": trace_path, "address": WRITE_ADDR, "length": 2,
                                               "kinds": "read"}))
    assert reads["found"] is None or reads["found"] >= 0


def test_step_over(trace_registry, trace_path):
    registry = trace_registry()
    forward = ok(registry.dispatch(STEP_OVER, {"path": trace_path, "from_step": 0}))
    assert forward["found"] == 1 and forward["from_step"] == 0 and forward["direction"] == "forward"
    backward = ok(registry.dispatch(STEP_OVER, {"path": trace_path, "from_step": 79, "direction": "backward"}))
    assert isinstance(backward["found"], int) and 0 <= backward["found"] <= 79


def test_execution_count(trace_registry, trace_path):
    data = ok(trace_registry().dispatch(EXECUTION_COUNT, {"path": trace_path, "address": ENTRY_PC}))
    assert data["address"] == ENTRY_PC and data["count"] == 1 and data["exact"] is True
    absent = ok(trace_registry().dispatch(EXECUTION_COUNT, {"path": trace_path, "address": "0xdeadbeef"}))
    assert absent["count"] == 0 and absent["exact"] is True


# ---------------------------------------------------------------------------
# empty, garbage and schema-rejected inputs
# ---------------------------------------------------------------------------


def test_empty_file_is_analysis_failed(trace_registry, tmp_path):
    path = write(tmp_path, "empty.tenet", b"")
    result = trace_registry().dispatch(SUMMARIZE, {"path": path})
    assert code(result) == "analysis_failed" and "is empty" in result["error"]["message"]


def test_a_file_that_is_not_a_trace_is_analysis_failed(trace_registry, tmp_path):
    path = write(tmp_path, "garbage.bin", b"this file holds no trace line at all\nnor this one\n")
    result = trace_registry().dispatch(SUMMARIZE, {"path": path})
    assert code(result) == "analysis_failed" and "not a usable Tenet trace" in result["error"]["message"]


def test_bad_arguments_are_rejected_by_the_schema(trace_registry, trace_path):
    registry = trace_registry()
    assert code(registry.dispatch(REGISTERS, {"path": trace_path})) == "invalid_input"  # step required
    assert code(registry.dispatch(MEMORY, {"path": trace_path, "step": 0, "address": "xyz",
                                           "length": 2})) == "invalid_input"
    assert code(registry.dispatch(MEMORY, {"path": trace_path, "step": 0, "address": "0x14fea0",
                                           "length": 0})) == "invalid_input"
    assert code(registry.dispatch(SUMMARIZE, {"path": trace_path, "architecture": "sparc"})) == "invalid_input"
    assert code(registry.dispatch(FIND_ACCESS, {"path": trace_path, "address": "0x1",
                                                "kinds": "execute"})) == "invalid_input"


# ---------------------------------------------------------------------------
# backward searches and the truncation branches, on real traces
# ---------------------------------------------------------------------------


def test_find_access_searches_backward(trace_registry, trace_path):
    # the forward search is covered above; the backward path reads prev_access instead of next_access
    registry = trace_registry()
    data = ok(registry.dispatch(FIND_ACCESS, {"path": trace_path, "address": WRITE_ADDR, "length": 2,
                                              "direction": "backward"}))
    assert data["found"] == 0 and data["from_step"] == 80 and data["direction"] == "backward"
    writes = ok(registry.dispatch(FIND_ACCESS, {"path": trace_path, "address": WRITE_ADDR, "length": 2,
                                                "direction": "backward", "kinds": "write"}))
    assert writes["found"] == 0 and writes["kinds"] == "write"


def _trace_lines(program: list) -> bytes:
    """A minimal x86-64 Tenet trace: one instruction per line, each line giving only the program counter."""
    return ("\n".join(f"rip={pc:#x}" for pc in program) + "\n").encode("ascii")


def test_summarize_truncates_when_more_pages_execute_than_the_cap(trace_registry, tmp_path):
    # a trace whose instructions fall in more than MOST_EXECUTED_PAGES distinct 4 KiB pages: the summary
    # keeps only the top ones and must report the data as truncated
    registry = trace_registry()
    pages = adapter.MOST_EXECUTED_PAGES + 6
    program = [0x140001000 + index * 0x1000 for index in range(pages)]
    path = write(tmp_path, "pages.tenet", _trace_lines(program))
    result = registry.dispatch(SUMMARIZE, {"path": path, "architecture": "x86_64"})
    data = ok(result)
    assert data["step_count"] == pages
    assert len(data["most_executed_pages"]) == adapter.MOST_EXECUTED_PAGES
    assert all(entry["weight"] == 1 for entry in data["most_executed_pages"])
    assert result["meta"]["truncated"] is True
    assert any(f"{pages} pages" in warning for warning in result["warnings"])


def test_execution_count_is_partial_past_the_segment_budget(trace_registry, tmp_path):
    # 4097 steps over four addresses: a segment closes at 4096 steps, so the first address runs in both of
    # the trace's two segments (1024 times in the first, once in the second).  A one-segment budget counts
    # only the first segment and reports the count as not exact; the whole trace counts both.
    registry = trace_registry()
    program = [0x140001000 + 4 * (index % 4) for index in range(4097)]
    path = write(tmp_path, "loop.tenet", _trace_lines(program))
    address = "0x140001000"
    result = registry.dispatch(EXECUTION_COUNT, {"path": path, "architecture": "x86_64",
                                                 "address": address, "max_segments": 1})
    partial = ok(result)
    assert partial["exact"] is False and partial["count"] == 1024
    assert result["meta"]["truncated"] is True
    assert any("segments" in warning for warning in result["warnings"])
    full = ok(registry.dispatch(EXECUTION_COUNT, {"path": path, "architecture": "x86_64", "address": address}))
    assert full["exact"] is True and full["count"] == 1025


# ---------------------------------------------------------------------------
# defensive branches reached with a stand-in core (see test_go_recover.stand_in_recover)
# ---------------------------------------------------------------------------


def stand_in(monkeypatch, overrides):
    """Replace the named trace-replay core modules (the rest stay real) with ``override(real_module)``."""
    real_import = plugins.import_core

    def fake(plugin_id, pkg, module=""):
        real = real_import(plugin_id, pkg, module)
        maker = overrides.get(module)
        return maker(real) if maker else real

    monkeypatch.setattr(plugins, "import_core", fake)


def test_a_core_that_rejects_the_architecture_is_invalid_input(trace_registry, trace_path, monkeypatch):
    # the schema already restricts the architecture, so this defensive branch needs a core whose
    # IndexOptions rejects it anyway; the adapter turns the ValueError into invalid_input
    registry = trace_registry()

    def indexer(real):
        def index_options(architecture=None):
            raise ValueError(f"unknown architecture {architecture!r}")
        return SimpleNamespace(IndexOptions=index_options, index_trace=real.index_trace)

    stand_in(monkeypatch, {"indexer": indexer})
    result = registry.dispatch(SUMMARIZE, {"path": trace_path, "architecture": "x86_64"})
    assert code(result) == "invalid_input" and "unknown architecture" in result["error"]["message"]


def test_memory_search_hitting_its_budget_is_reported_incomplete(trace_registry, trace_path, monkeypatch):
    # a window the core could not fully settle within its search budget (complete=False): the adapter
    # must mark the result truncated and keep the rest of the snapshot intact
    registry = trace_registry()

    def tracedb(real):
        class _IncompleteDB:
            def __init__(self, db):
                self._db = db

            def __getattr__(self, name):
                return getattr(self._db, name)

            def memory(self, *args, **kwargs):
                return dataclasses.replace(self._db.memory(*args, **kwargs), complete=False)

        class _FakeTraceDB:
            @staticmethod
            def from_file(handle, owns=False, cache_bytes=real.DEFAULT_CACHE_BYTES):
                return _IncompleteDB(real.TraceDB.from_file(handle, owns, cache_bytes))

        return SimpleNamespace(TraceDB=_FakeTraceDB)

    stand_in(monkeypatch, {"tracedb": tracedb})
    result = registry.dispatch(MEMORY, {"path": trace_path, "step": 0, "address": WRITE_ADDR, "length": 2})
    data = ok(result)
    assert data["complete"] is False and result["meta"]["truncated"] is True
    assert len(data["data_hex"]) == 4 and len(data["states"]) == 2 and len(data["access"]) == 2
    assert any("stopped at its budget" in warning for warning in result["warnings"])


_CANCEL_CASES = {
    "index": (SUMMARIZE, {}),
    "find_execution": (FIND_EXECUTION, {"address": ENTRY_PC}),
    "find_access": (FIND_ACCESS, {"address": WRITE_ADDR, "length": 2}),
    "step_over": (STEP_OVER, {"from_step": 0}),
}


def _cancel_overrides(case: str, errors, event):
    """Core overrides that make the one search ``case`` runs raise Cancelled, as a real cancel would.

    With ``event`` the event is set first, so the call is genuinely cancelled; without it the Cancelled
    is raised while no cancellation is in effect (the adapter's defensive re-raise).
    """

    def raise_cancelled(*_args, **_kwargs):
        if event is not None:
            event.set()
        raise errors.Cancelled("the operation was cancelled")

    if case == "index":
        def indexer(real):
            def index_trace(source, cache, options, cancelled=None):
                return raise_cancelled()
            return SimpleNamespace(IndexOptions=real.IndexOptions, index_trace=index_trace)
        return {"indexer": indexer}
    if case == "step_over":
        def calls(real):
            return SimpleNamespace(step_over_forward=raise_cancelled, step_over_backward=raise_cancelled)
        return {"calls": calls}

    def tracedb(real):
        class _CancellingDB:
            def __init__(self, db):
                self._db = db

            def __getattr__(self, name):
                return getattr(self._db, name)

            def next_execution(self, *args, **kwargs):
                return raise_cancelled()

            def prev_execution(self, *args, **kwargs):
                return raise_cancelled()

            def next_access(self, *args, **kwargs):
                return raise_cancelled()

            def prev_access(self, *args, **kwargs):
                return raise_cancelled()

        class _FakeTraceDB:
            @staticmethod
            def from_file(handle, owns=False, cache_bytes=real.DEFAULT_CACHE_BYTES):
                return _CancellingDB(real.TraceDB.from_file(handle, owns, cache_bytes))

        return SimpleNamespace(TraceDB=_FakeTraceDB)

    return {"tracedb": tracedb}


@pytest.mark.parametrize("really_cancelled", [True, False])
@pytest.mark.parametrize("case", list(_CANCEL_CASES))
def test_core_cancellation_is_surfaced(trace_registry, trace_path, monkeypatch, case, really_cancelled):
    registry = trace_registry()
    errors = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "errors")
    event = threading.Event() if really_cancelled else None
    stand_in(monkeypatch, _cancel_overrides(case, errors, event))
    tool, extra = _CANCEL_CASES[case]
    result = registry.dispatch(tool, {"path": trace_path, **extra}, cancel_event=event)
    # A genuine cancel (ctx.check sees the set event) becomes a clean "cancelled"; a Cancelled raised with
    # no cancellation in effect is re-raised and surfaces as internal_error rather than being swallowed.
    assert code(result) == ("cancelled" if really_cancelled else "internal_error")
