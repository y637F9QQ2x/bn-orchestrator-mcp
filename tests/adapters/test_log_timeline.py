"""log-timeline adapter tests (need a log-timeline checkout: see the lt_registry fixture).

Every timeline below is a bundled synthetic fixture written by the test itself, in the formats the plugin
exports (JSON, JSON Lines, CSV, text).  Tests that read uncontrolled system binaries are gated behind
BN_ORCH_REAL_BINARIES.
"""

from __future__ import annotations

import json
import os
import sys
import time
import types

import pytest
from jsonschema import Draft202012Validator

from bn_orchestrator import plugins
from bn_orchestrator.adapters import log_timeline
from bn_orchestrator.adapters.base import RAW_BYTES, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import load_fragments
from bn_orchestrator.registry import Registry
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REQUIRE_PLUGINS, TINY_PE
from realbin import requires_real_binaries, system_binaries

PARSE = "log-timeline.parse_timeline"
FIND = "log-timeline.find_entries"
T0 = 1764436863.125  # 2025-11-29T17:21:03.125Z

ENTRIES = [
    {"timestamp": T0, "level": "INFO", "logger": "BinaryView", "message": "Analysis started", "session": "1",
     "thread": 1234, "sequence": 1},
    {"timestamp": T0 + 1.375, "level": "WARNING", "logger": "PE", "message": "Bad section .text", "session": "1",
     "thread": 1234, "sequence": 2},
    {"timestamp": T0 + 6.875, "level": "ERROR", "logger": "Python", "message": "Traceback in plugin",
     "session": "0", "stack_trace": "frame 1\nframe 2", "sequence": 3},
    {"timestamp": T0 + 9.875, "level": "DEBUG", "logger": "", "message": "idle", "session": "1", "thread": 77,
     "sequence": 4},
]
MESSAGES = [item["message"] for item in ENTRIES]


def jsonl_text(entries=ENTRIES) -> str:
    return "".join(json.dumps(item) + "\n" for item in entries)


def json_document(entries=ENTRIES) -> str:
    return json.dumps({"format": "log-timeline", "version": 1, "entries": entries}, indent=2) + "\n"


def csv_text() -> str:
    rows = ["timestamp,level,logger,message,session,thread,sequence,stack_trace"]
    for item in ENTRIES:
        trace = item.get("stack_trace", "")
        trace = f'"{trace}"' if "\n" in trace else trace
        rows.append(
            f"{item['timestamp']!r},{item['level']},{item['logger']},{item['message']},{item['session']},"
            f"{item.get('thread', '')},{item['sequence']},{trace}"
        )
    return "\r\n".join(rows) + "\r\n"


TEXT_EXPORT = """\
# Log Timeline export of the captured entries
# Time origin: 2025-11-29T17:21:00.000000Z (relative times count from here)
2025-11-29T17:21:03.125Z INFO    #1 T1234 [BinaryView] Analysis started
2025-11-29T17:21:04.500Z WARNING #1 T1234 [PE] Bad section .text
2025-11-29T17:21:10.000Z ERROR   #0 [Python] Traceback in plugin
    | frame 1
    | frame 2
2025-11-29T17:21:13.000Z DEBUG   #1 T77 [-] idle
"""


@pytest.fixture
def lt_registry(tmp_path):
    """A registry of this adapter's tools with the real log-timeline core (skips locally without a checkout)."""
    manager = plugins.PluginManager(PLUGIN_ROOTS)
    if manager.package_dir("log-timeline") is None:
        message = "plugin checkout not found: log-timeline (set BN_EXTENSIONS_PATH)"
        if REQUIRE_PLUGINS:
            pytest.fail(message)
        pytest.skip(message)

    def build(*extra_roots: str) -> Registry:
        config = Config(
            extension_paths=PLUGIN_ROOTS,
            allowed_roots=(FIXTURES_DIR, str(tmp_path), *extra_roots),
            include_timing=False,
        )
        plugins.configure(config.extension_paths)
        return Registry(log_timeline.TOOLS, config)

    return build


def test_json_timelines_beyond_the_document_limit_are_refused(lt_registry, tmp_path):
    lt_registry()  # skips (or fails on CI) without a checkout
    registry = Registry(log_timeline.TOOLS, Config(extension_paths=PLUGIN_ROOTS, allowed_roots=(str(tmp_path),),
                                                   include_timing=False, max_document_bytes=64 * 1024))
    entries = ENTRIES * (70_000 // len(jsonl_text()) + 1)
    for name, content in (("big.jsonl", jsonl_text(entries)), ("big.json", json_document(entries))):
        result = registry.dispatch(PARSE, {"path": write(tmp_path, name, content)})
        assert result["error"]["code"] == "limit_exceeded", (name, result["error"])
        assert "BN_ORCH_MAX_DOCUMENT_BYTES" in result["error"]["message"]
    # text and CSV lines stay well below 50 times their size once parsed: they are not limited
    text = TEXT_EXPORT + "".join(f"2025-11-29T17:22:{index % 60:02d}.000Z INFO    #1 T1 [App] message {index}\n"
                                 for index in range(2000))
    assert len(text) > 64 * 1024
    result = registry.dispatch(PARSE, {"path": write(tmp_path, "big.log", text), "format": "text"})
    assert result["ok"] is True, result["error"]


def write(tmp_path, name, content) -> str:
    path = tmp_path / name
    if isinstance(content, str):
        path.write_bytes(content.encode("utf-8"))
    else:
        path.write_bytes(content)
    return str(path)


def call(lt_registry, tmp_path, tool, content, name="timeline.jsonl", **arguments):
    arguments["path"] = write(tmp_path, name, content)
    return lt_registry().dispatch(tool, arguments)


def ok_data(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def messages(data):
    return [item["message"] for item in data["entries"]["items"]]


# ---------------------------------------------------------------------------
# tool specifications and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    assert [spec.name for spec in log_timeline.TOOLS] == [PARSE, FIND]
    for spec in log_timeline.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.requirement == RAW_BYTES and spec.bn_sources == ()
        Draft202012Validator.check_schema(spec.input_schema)
        Draft202012Validator.check_schema(spec.data_schema)
        assert spec.input_schema["required"] == ["path"] and "analysis" not in spec.input_schema["properties"]
        assert spec.input_schema["additionalProperties"] is False
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        for argument in spec.input_schema["properties"].values():
            assert argument["description"]
            if argument["type"] == "string":
                assert "maxLength" in argument or "enum" in argument
    assert log_timeline.PLUGIN_ID == "log-timeline" and log_timeline.PACKAGE == "log_timeline"
    assert plugins.KNOWN_PLUGINS[log_timeline.PLUGIN_ID] == log_timeline.PACKAGE


def test_manifest_lists_exactly_the_tools():
    fragment = {item["plugin_id"]: item for item in load_fragments()}["log-timeline"]
    assert fragment["package"] == "log_timeline" and fragment["source"]["ref"] == "1.0.4"
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in log_timeline.TOOLS}


def test_missing_plugin_still_lists_the_tools(tmp_path):
    registry = Registry(log_timeline.TOOLS, Config(allowed_roots=(str(tmp_path),), include_timing=False))
    path = write(tmp_path, "t.jsonl", jsonl_text())
    for name in (PARSE, FIND):
        assert registry.get(name) is not None
        assert registry.dispatch(name, {"path": path})["error"]["code"] == "plugin_unavailable"


# ---------------------------------------------------------------------------
# parse_timeline: happy paths in every format
# ---------------------------------------------------------------------------

def test_parse_jsonl(lt_registry, tmp_path):
    result = call(lt_registry, tmp_path, PARSE, jsonl_text())
    data = ok_data(result)
    timeline = data["timeline"]
    assert timeline["format"] == "jsonl" and timeline["entries"] == 4 and timeline["skipped"] == 0
    assert timeline["incomplete_tail"] is False and timeline["dropped"] == 0 and timeline["origin"] is None
    assert timeline["earliest"] == {"timestamp": 1764436863, "time": "2025-11-29T17:21:03.125000Z"}
    assert timeline["latest"]["time"] == "2025-11-29T17:21:13.000000Z"
    assert timeline["duration_s"] == pytest.approx(9.875) and timeline["chronological"] is True
    assert timeline["chars"] == sum(len(item["message"]) + len(item["logger"]) + len(item["session"])
                                    + len(item.get("stack_trace", "")) for item in ENTRIES)
    assert data["levels"] == {"debug": 1, "info": 1, "warning": 1, "error": 1, "alert": 0}
    assert data["sessions"] == {"items": [{"name": "1", "count": 3}, {"name": "0", "count": 1}], "distinct": 2}
    assert data["loggers"]["distinct"] == 4 and {"name": None, "count": 1} in data["loggers"]["items"]
    assert data["threads"] == {"distinct": 2}
    first, third, last = data["entries"]["items"][0], data["entries"]["items"][2], data["entries"]["items"][3]
    assert first == {
        "index": 0, "timestamp": 1764436863, "time": "2025-11-29T17:21:03.125000Z", "level": "info",
        "logger": "BinaryView", "session": "1", "thread": "0x4d2", "sequence": 1, "message": "Analysis started",
        "stack_trace": None, "clipped": False, "text": None,
    }
    assert third["stack_trace"] == "frame 1\nframe 2" and third["thread"] is None
    assert last["logger"] is None and last["level"] == "debug"
    assert result["warnings"] == [] and result["meta"]["truncated"] is False
    assert result["meta"]["inputs"][0]["format"] == "raw"


@pytest.mark.parametrize(
    "name, content, fmt",
    [
        ("export.json", json_document(), "json"),
        ("export.csv", csv_text(), "csv"),
        ("export.jsonl", jsonl_text(), "jsonl"),
        ("export.txt", TEXT_EXPORT, "text"),
        ("no_extension", json_document(), "json"),  # detected from the content
        ("csv_by_content", csv_text(), "csv"),
        ("text_by_content", TEXT_EXPORT, "text"),
    ],
)
def test_parse_every_format(lt_registry, tmp_path, name, content, fmt):
    data = ok_data(call(lt_registry, tmp_path, PARSE, content, name=name))
    assert data["timeline"]["format"] == fmt
    assert messages(data) == MESSAGES
    assert [item["level"] for item in data["entries"]["items"]] == ["info", "warning", "error", "debug"]
    assert data["entries"]["items"][2]["stack_trace"] == "frame 1\nframe 2"


def test_text_export_reports_its_origin_and_precision(lt_registry, tmp_path):
    result = call(lt_registry, tmp_path, PARSE, TEXT_EXPORT, name="export.txt")
    data = ok_data(result)
    assert data["timeline"]["origin"] == {"timestamp": 1764436860, "time": "2025-11-29T17:21:00.000000Z"}
    assert "Text files keep the times with the precision they were written with." in result["warnings"]


def test_relative_text_times_count_from_the_origin(lt_registry, tmp_path):
    text = "# Time origin: 2025-11-29T17:21:00Z\n     +3.125s INFO    #1 [a] first\n     +4.000s ERROR   #1 [b] second\n"
    data = ok_data(call(lt_registry, tmp_path, PARSE, text, name="relative.txt"))
    assert [item["time"] for item in data["entries"]["items"]] == [
        "2025-11-29T17:21:03.125000Z", "2025-11-29T17:21:04.000000Z"]


def test_explicit_format_skips_detection(lt_registry, tmp_path):
    data = ok_data(call(lt_registry, tmp_path, PARSE, json_document(), name="export.dat", format="json"))
    assert data["timeline"]["format"] == "json" and data["timeline"]["entries"] == 4


def test_render_text_uses_the_plugin_record_form(lt_registry, tmp_path):
    data = ok_data(call(lt_registry, tmp_path, PARSE, jsonl_text(), render_text=True))
    texts = [item["text"] for item in data["entries"]["items"]]
    assert texts[0] == "2025-11-29T17:21:03.125Z INFO    #1 T1234 [BinaryView] Analysis started"
    assert texts[2] == "2025-11-29T17:21:10.000Z ERROR   #0 [Python] Traceback in plugin\n    | frame 1\n    | frame 2"
    local = ok_data(call(lt_registry, tmp_path, PARSE, jsonl_text(), render_text=True, utc_offset_minutes=90, limit=1))
    assert local["entries"]["items"][0]["text"].startswith("2025-11-29T18:51:03.125+01:30 INFO")
    assert local["entries"]["items"][0]["time"] == "2025-11-29T17:21:03.125000Z"  # data times stay UTC


def test_unordered_timeline_is_reported(lt_registry, tmp_path):
    data = ok_data(call(lt_registry, tmp_path, PARSE, jsonl_text(list(reversed(ENTRIES)))))
    assert data["timeline"]["chronological"] is False
    assert data["timeline"]["earliest"]["time"] == "2025-11-29T17:21:03.125000Z"


# ---------------------------------------------------------------------------
# paging, limits, clipping
# ---------------------------------------------------------------------------

def test_pages_the_entries(lt_registry, tmp_path):
    result = call(lt_registry, tmp_path, PARSE, jsonl_text(), offset=1, limit=2)
    page = ok_data(result)["entries"]
    assert messages({"entries": page}) == MESSAGES[1:3]
    assert [item["index"] for item in page["items"]] == [1, 2]
    assert page["total"] == 4 and page["next_offset"] == 3 and page["truncated"] is True
    assert result["meta"]["truncated"] is True


def test_newest_first(lt_registry, tmp_path):
    data = ok_data(call(lt_registry, tmp_path, PARSE, jsonl_text(), order="newest_first", limit=2))
    assert messages(data) == [MESSAGES[3], MESSAGES[2]] and data["order"] == "newest_first"
    assert [item["index"] for item in data["entries"]["items"]] == [3, 2]


def test_max_entries_keeps_the_newest(lt_registry, tmp_path):
    for name, content in (("t.jsonl", jsonl_text()), ("t.json", json_document()), ("t.csv", csv_text())):
        result = call(lt_registry, tmp_path, PARSE, content, name=name, max_entries=3)
        data = ok_data(result)
        assert messages(data) == MESSAGES[1:], name
        assert data["timeline"]["dropped"] == 1 and data["timeline"]["dropped_reason"] == "more than 3 entries"
        assert result["meta"]["truncated"] is True
        assert any("so the 1 oldest entry was left out" in item for item in result["warnings"]), name
    result = call(lt_registry, tmp_path, PARSE, jsonl_text(), max_entries=1)
    assert any("the 3 oldest entries were left out" in item for item in result["warnings"])


def test_long_messages_are_clipped(lt_registry, tmp_path):
    result = call(lt_registry, tmp_path, PARSE, jsonl_text(), max_message_chars=5, render_text=True, limit=3)
    items = ok_data(result)["entries"]["items"]
    assert items[0]["message"] == "Analy" and items[0]["clipped"] is True
    assert items[2]["stack_trace"] == "frame" and items[2]["text"].endswith("[Python] Trace\n    | frame")
    assert result["meta"]["truncated"] is True
    assert any("3 entries on this page" in item for item in result["warnings"])
    one = call(lt_registry, tmp_path, PARSE, jsonl_text(), max_message_chars=17, limit=2)
    assert [item["clipped"] for item in ok_data(one)["entries"]["items"]] == [False, False]
    single = call(lt_registry, tmp_path, PARSE, jsonl_text(), max_message_chars=16, offset=1, limit=1)
    assert any("1 entry on this page" in item and "was cut" in item for item in single["warnings"])


def test_unrepresentable_sequence_numbers_become_null(lt_registry, tmp_path):
    entries = [dict(ENTRIES[0], sequence=2**60)]
    result = call(lt_registry, tmp_path, PARSE, jsonl_text(entries))
    assert ok_data(result)["entries"]["items"][0]["sequence"] is None
    assert any("2**53-1" in item for item in result["warnings"])


# ---------------------------------------------------------------------------
# empty, truncated and garbage input
# ---------------------------------------------------------------------------

def test_empty_file(lt_registry, tmp_path):
    result = call(lt_registry, tmp_path, PARSE, b"", name="empty.log")
    data = ok_data(result)
    assert data["timeline"]["entries"] == 0 and data["timeline"]["earliest"] is None
    assert data["timeline"]["duration_s"] is None and data["entries"]["items"] == []
    assert data["levels"] == dict.fromkeys(log_timeline.LEVELS, 0)
    assert result["meta"]["inputs"][0]["format"] == "empty"
    assert "The file holds no log entries." in result["warnings"]


def test_empty_json_file_is_damaged(lt_registry, tmp_path):
    result = call(lt_registry, tmp_path, PARSE, b"", name="empty.json")
    assert result["error"]["code"] == "analysis_failed"


def test_truncated_jsonl_tail_is_skipped(lt_registry, tmp_path):
    content = jsonl_text() + '{"timestamp": 1764436880.0, "level": "INFO", "mess'
    result = call(lt_registry, tmp_path, PARSE, content)
    data = ok_data(result)
    assert data["timeline"]["incomplete_tail"] is True and messages(data) == MESSAGES
    assert any("incomplete last record" in item for item in result["warnings"])


def test_truncated_json_document_fails(lt_registry, tmp_path):
    content = json_document()[:150]
    result = call(lt_registry, tmp_path, PARSE, content, name="cut.json")
    assert result["error"]["code"] == "analysis_failed" and result["data"] is None
    assert "cut.json cannot be read as JSON: " in result["error"]["message"]
    assert result["error"]["details"]["format"] == "json"


def test_garbage_is_not_a_timeline(lt_registry, tmp_path):
    for tool in (PARSE, FIND):
        result = call(lt_registry, tmp_path, tool, bytes(range(256)) * 4, name="garbage.bin")
        assert result["ok"] is False and result["error"]["code"] == "unsupported_binary"
        assert "is not a Log Timeline export or log file: unrecognized format" in result["error"]["message"]


def test_utf16_is_refused(lt_registry, tmp_path):
    result = call(lt_registry, tmp_path, PARSE, "\ufeff".encode("utf-16-le") + jsonl_text().encode("utf-16-le"),
                  name="utf16.log")
    assert result["error"]["code"] == "unsupported_binary" and "UTF-16" in result["error"]["message"]


def test_executables_are_refused(lt_registry, tmp_path):
    registry = lt_registry()
    elf = write(tmp_path, "x.json", b"\x7fELF" + bytes(60))
    for path, fmt in ((TINY_PE, "pe"), (elf, "elf")):
        for tool in (PARSE, FIND):
            result = registry.dispatch(tool, {"path": path, "format": "json"})
            assert result["error"]["code"] == "unsupported_binary", (path, tool)
            assert result["error"]["details"]["format"] == fmt
            assert "not a Log Timeline export or log file" in result["error"]["message"]


def test_strict_reading_fails_on_a_bad_record(lt_registry, tmp_path):
    lines = jsonl_text().splitlines(keepends=True)
    content = lines[0] + '{"timestamp": "late", "level": "INFO", "message": "x"}\n' + "".join(lines[1:])
    result = call(lt_registry, tmp_path, PARSE, content)
    assert result["error"]["code"] == "analysis_failed"
    assert "line 2: 'timestamp' must be a number" in result["error"]["message"]
    assert result["error"]["message"].endswith("pass lenient=true to skip the records that cannot be read")
    assert result["error"]["details"]["line"] == 2


def test_lenient_reading_skips_bad_records(lt_registry, tmp_path):
    lines = jsonl_text().splitlines(keepends=True)
    content = lines[0] + "not json\n" + "".join(lines[1:])
    result = call(lt_registry, tmp_path, PARSE, content, lenient=True)
    data = ok_data(result)
    assert messages(data) == MESSAGES and data["timeline"]["skipped"] == 1
    assert data["timeline"]["first_problem"].startswith("line 2: invalid JSON")
    assert any(item.startswith("Skipped 1 record that could not be read") for item in result["warnings"])


def test_lenient_does_not_apply_to_json(lt_registry, tmp_path):
    result = call(lt_registry, tmp_path, PARSE, json_document(), name="t.json", lenient=True)
    assert ok_data(result)["timeline"]["entries"] == 4
    assert any("JSON documents are always read strictly" in item for item in result["warnings"])


def test_wrong_explicit_format(lt_registry, tmp_path):
    result = call(lt_registry, tmp_path, PARSE, jsonl_text(), format="json")
    assert result["error"]["code"] == "analysis_failed"
    assert result["error"]["message"].endswith("omit format to detect it from the file")


def test_invalid_arguments_are_rejected_by_the_schema(lt_registry, tmp_path):
    for arguments in ({"format": "xml"}, {"limit": 0}, {"max_entries": 0}, {"utc_offset_minutes": 1440},
                      {"unknown": 1}):
        result = call(lt_registry, tmp_path, PARSE, jsonl_text(), **arguments)
        assert result["error"]["code"] == "invalid_input", arguments


# ---------------------------------------------------------------------------
# find_entries
# ---------------------------------------------------------------------------

def find(lt_registry, tmp_path, content=None, name="timeline.jsonl", **arguments):
    return call(lt_registry, tmp_path, FIND, jsonl_text() if content is None else content, name=name, **arguments)


def test_find_without_a_filter_returns_everything(lt_registry, tmp_path):
    data = ok_data(find(lt_registry, tmp_path))
    assert data["matched"] == 4 and messages(data) == MESSAGES
    assert data["filter"]["description"] == "none" and data["filter"]["empty"] is True
    assert data["filter"]["now"]["time"] == "2025-11-29T17:21:13.000000Z"
    assert data["filter"]["origin"]["time"] == "2025-11-29T17:21:03.125000Z"
    assert data["filter"]["since"] is None and data["filter"]["until"] is None


@pytest.mark.parametrize(
    "arguments, expected",
    [
        ({"levels": "warning+"}, [1, 2]),
        ({"levels": "info, debug"}, [0, 3]),
        ({"logger_pattern": "p*"}, [1, 2]),
        ({"logger_pattern": "P*", "ignore_case": False}, [1, 2]),
        ({"logger_pattern": "p*", "ignore_case": False}, []),
        ({"exclude_loggers": "python, binary*"}, [1, 3]),
        ({"message_regex": "section|plugin"}, [1, 2]),
        ({"message_regex": "section|plugin", "invert_message": True}, [0, 3]),
        ({"message_regex": "frame 2"}, [2]),
        ({"message_regex": "frame 2", "search_traces": False}, []),
        ({"sessions": "0"}, [2]),
        ({"threads": "0x4d2"}, [0, 1]),
        ({"threads": "77"}, [3]),
        ({"since": "2025-11-29T17:21:05Z"}, [2, 3]),
        ({"until": "2025-11-29T17:21:05Z"}, [0, 1]),
        ({"since": "-4s"}, [2, 3]),
        ({"until": "+2s"}, [0, 1]),
        ({"since": "17:21:10"}, [2, 3]),
        ({"since": "18:21:10", "utc_offset_minutes": 60}, [2, 3]),
        ({"since": "2025-11-29 18:21:05", "utc_offset_minutes": 60}, [2, 3]),
        ({"levels": "all", "sessions": "*", "threads": "", "since": "", "until": ""}, [0, 1, 2, 3]),
    ],
)
def test_find_applies_the_plugin_filter(lt_registry, tmp_path, arguments, expected):
    result = find(lt_registry, tmp_path, **arguments)
    data = ok_data(result)
    assert [item["index"] for item in data["entries"]["items"]] == expected
    assert messages(data) == [MESSAGES[index] for index in expected]
    assert data["matched"] == len(expected)
    assert sum(data["levels"].values()) == len(expected)
    if not expected:
        assert "No entry of the 4 entries matches the filter." in result["warnings"]


def test_find_describes_and_resolves_the_filter(lt_registry, tmp_path):
    data = ok_data(find(lt_registry, tmp_path, levels="warning+", since="-4s", until="2025-11-29T17:21:12Z"))
    filt = data["filter"]
    assert filt["description"] == (
        "levels WARNING, ERROR, ALERT; since -4s (2025-11-29T17:21:09.000Z); until 2025-11-29T17:21:12Z "
        "(2025-11-29T17:21:12.000Z)"
    )
    assert filt["empty"] is False
    assert filt["since"] == {"timestamp": 1764436869, "time": "2025-11-29T17:21:09.000000Z"}
    assert filt["until"] == {"timestamp": 1764436872, "time": "2025-11-29T17:21:12.000000Z"}
    assert data["levels"] == {"debug": 0, "info": 0, "warning": 0, "error": 1, "alert": 0}


def test_find_uses_the_text_origin(lt_registry, tmp_path):
    data = ok_data(find(lt_registry, tmp_path, TEXT_EXPORT, name="export.txt", until="+5s"))
    assert data["filter"]["origin"]["time"] == "2025-11-29T17:21:00.000000Z"
    assert messages(data) == MESSAGES[:2]


def test_find_pages_newest_first_with_original_indexes(lt_registry, tmp_path):
    result = find(lt_registry, tmp_path, levels="debug, info, error", order="newest_first", limit=2, render_text=True)
    data = ok_data(result)
    assert [item["index"] for item in data["entries"]["items"]] == [3, 2]
    assert data["entries"]["items"][0]["text"] == "2025-11-29T17:21:13.000Z DEBUG   #1 T77 [-] idle"
    assert data["entries"]["next_offset"] == 2 and result["meta"]["truncated"] is True


def test_find_on_an_empty_file(lt_registry, tmp_path):
    result = find(lt_registry, tmp_path, b"", name="empty.log", levels="error", since="2025-01-01T00:00:00Z")
    data = ok_data(result)
    assert data["matched"] == 0 and data["entries"]["items"] == []
    assert data["filter"]["now"] is None and data["filter"]["origin"] is None
    assert data["filter"]["since"]["time"] == "2025-01-01T00:00:00.000000Z"
    assert data["filter"]["description"].startswith("levels ERROR; since 2025-01-01T00:00:00Z")


@pytest.mark.parametrize(
    "arguments, fragment",
    [
        ({"levels": "loud"}, "unknown level 'loud'"),
        ({"message_regex": "(unclosed"}, "invalid message regex"),
        ({"threads": "T-1"}, "invalid thread id"),
        ({"since": "yesterday"}, "invalid time 'yesterday'"),
        ({"since": "2025-02-30"}, "invalid date"),
    ],
)
def test_find_rejects_invalid_filters(lt_registry, tmp_path, arguments, fragment):
    result = find(lt_registry, tmp_path, **arguments)
    assert result["error"]["code"] == "invalid_input"
    assert result["error"]["message"].startswith("the filter is invalid: ")
    assert fragment in result["error"]["message"]


def test_find_reports_read_problems_too(lt_registry, tmp_path):
    assert find(lt_registry, tmp_path, json_document()[:100], name="cut.json")["error"]["code"] == "analysis_failed"


# ---------------------------------------------------------------------------
# defensive branches, reached with stand-in core modules
# ---------------------------------------------------------------------------

def stand_in(monkeypatch, **overrides):
    """Replace attributes of core modules (``importers={...}``, ``filters={...}``) for this test."""
    real = plugins.import_core

    def fake(plugin_id, pkg, module=""):
        loaded = real(plugin_id, pkg, module)
        if module not in overrides:
            return loaded
        namespace = types.SimpleNamespace(**vars(loaded))
        for name, value in overrides[module].items():
            setattr(namespace, name, value)
        return namespace

    monkeypatch.setattr(plugins, "import_core", fake)


def core_module(module):
    return plugins.import_core("log-timeline", "log_timeline", module)


def test_oversized_json_document_is_a_limit(lt_registry, tmp_path, monkeypatch):
    registry = lt_registry()
    stand_in(monkeypatch, importers={"MAX_INPUT_BYTES": 64})
    for name in ("big.json", "big_by_content"):
        result = registry.dispatch(FIND, {"path": write(tmp_path, name, json_document())})
        assert result["error"]["code"] == "limit_exceeded", name
        assert result["error"]["details"] == {"size": len(json_document()), "max_bytes": 64, "format": "json"}
        assert "JSON Lines, CSV and text files are read line by line" in result["error"]["message"]


def test_line_formats_are_bounded_by_the_loader_only(lt_registry, tmp_path, monkeypatch):
    """As the plugin streams them, JSON Lines, CSV and text files may exceed the core's in-memory JSON limit."""
    registry = lt_registry()
    stand_in(monkeypatch, importers={"MAX_INPUT_BYTES": 64})
    for name, content in (("big.jsonl", jsonl_text()), ("big.csv", csv_text()), ("big.txt", TEXT_EXPORT),
                          ("big_text", TEXT_EXPORT)):
        assert len(content) > 64
        assert messages(ok_data(registry.dispatch(PARSE, {"path": write(tmp_path, name, content)}))) == MESSAGES, name
    small = Config(extension_paths=PLUGIN_ROOTS, allowed_roots=(str(tmp_path),), include_timing=False, max_file_bytes=64)
    result = Registry(log_timeline.TOOLS, small).dispatch(PARSE, {"path": write(tmp_path, "t.jsonl", jsonl_text())})
    assert result["error"]["code"] == "limit_exceeded"  # the loader's file size limit (BN_ORCH_MAX_FILE_BYTES)


def test_pages_stay_within_the_response_limit(lt_registry, tmp_path):
    entries = [dict(ENTRIES[0], message=f"{index:04d}" + "x" * 3000, stack_trace="y" * 3000, sequence=index)
               for index in range(600)]
    path = write(tmp_path, "long.jsonl", jsonl_text(entries))
    registry = lt_registry()
    budget = int(registry._config.limits().max_response_bytes * log_timeline.PAGE_BUDGET_SHARE)
    for tool in (PARSE, FIND):
        result = registry.dispatch(tool, {"path": path, "limit": 1000, "render_text": True, "max_message_chars": 65536})
        page = ok_data(result)["entries"]
        returned = page["returned"]
        assert 1 <= returned < 600 and len(page["items"]) == returned
        assert page["truncated"] is True and page["next_offset"] == returned and page["total"] == 600
        assert [item["index"] for item in page["items"]] == list(range(returned))
        assert sum(log_timeline._json_size(item) + 1 for item in page["items"]) <= budget
        assert result["meta"]["truncated"] is True
        assert any(f"shortened to {returned} entries" in item and f"offset={returned}" in item
                   for item in result["warnings"])
        following = ok_data(registry.dispatch(tool, {"path": path, "offset": returned, "limit": 1000,
                                                     "render_text": True, "max_message_chars": 65536}))["entries"]
        assert following["items"][0]["index"] == returned
    clipped = registry.dispatch(PARSE, {"path": path, "limit": 1000, "max_message_chars": 5000})
    returned = ok_data(clipped)["entries"]["returned"]
    assert not any("on this page had a message" in item for item in clipped["warnings"])  # nothing was cut
    cut = registry.dispatch(PARSE, {"path": path, "limit": 1000, "max_message_chars": 3000})
    count = ok_data(cut)["entries"]["returned"]
    assert count > returned
    assert any(item.startswith(f"{count:,} entries on this page") for item in cut["warnings"])


def small_response_registry(tmp_path) -> Registry:
    """A registry at the lowest response limit the configuration allows (BN_ORCH_MAX_RESPONSE_BYTES=65536)."""
    return Registry(log_timeline.TOOLS, Config(extension_paths=PLUGIN_ROOTS, allowed_roots=(str(tmp_path),),
                                               include_timing=False, max_response_bytes=64 * 1024))


def test_an_oversized_first_entry_is_cut_to_fit_instead_of_failing(lt_registry, tmp_path):
    lt_registry()  # skips (or fails on CI) without a checkout
    long_message = chr(0x3042) * 20_000  # 60,000 bytes of UTF-8, twice with render_text
    entries = [dict(ENTRIES[0], message=long_message), dict(ENTRIES[1], message=long_message)]
    path = write(tmp_path, "huge.jsonl", jsonl_text(entries))
    registry = small_response_registry(tmp_path)
    for tool in (PARSE, FIND):
        result = registry.dispatch(tool, {"path": path, "max_message_chars": 65536, "render_text": True})
        page = ok_data(result)["entries"]
        assert page["returned"] == 1 and page["truncated"] is True and page["next_offset"] == 1
        item = page["items"][0]
        assert item["index"] == 0 and item["clipped"] is True
        assert 0 < len(item["message"]) < len(long_message) and long_message.startswith(item["message"])
        assert result["meta"]["truncated"] is True
        assert any(warning.startswith("The entry at index 0 was cut to ") for warning in result["warnings"])
        # max_message_chars did not cut it: no warning claims that it did
        assert not any("longer than max_message_chars" in warning for warning in result["warnings"])
    # cut by max_message_chars (10,000 characters, still too long with render_text) and then to fit
    clipped = registry.dispatch(PARSE, {"path": path, "max_message_chars": 10_000, "render_text": True})
    item = ok_data(clipped)["entries"]["items"][0]
    assert item["clipped"] is True and len(item["message"]) < 10_000
    assert any(warning.startswith("1 entry on this page had a message") for warning in clipped["warnings"])
    assert any(warning.startswith("The entry at index 0 was cut to ") for warning in clipped["warnings"])


def test_the_page_budget_leaves_room_for_the_rest_of_the_result(lt_registry, tmp_path):
    lt_registry()
    # 50 listed loggers of 256 three-byte characters take about 38 KB of the 64 KiB response limit
    entries = [dict(ENTRIES[0], logger=chr(0x3042 + index) * 256, session=str(index), message="m" * 2000,
                    sequence=index) for index in range(60)]
    path = write(tmp_path, "loggers.jsonl", jsonl_text(entries))
    registry = small_response_registry(tmp_path)
    for tool in (PARSE, FIND):
        result = registry.dispatch(tool, {"path": path, "limit": 1000})
        data = ok_data(result)
        page = data["entries"]
        assert 1 <= page["returned"] < 60 and page["truncated"] is True and page["next_offset"] == page["returned"]
        rest = {key: value for key, value in data.items() if key != "entries"}
        assert log_timeline._json_size(rest) + log_timeline._json_size(page) <= 64 * 1024
    assert len(ok_data(registry.dispatch(PARSE, {"path": path, "limit": 1000}))["loggers"]["items"]) == 50


def test_find_refuses_exponential_message_regexes(lt_registry, tmp_path):
    content = jsonl_text([dict(ENTRIES[0], message="a" * 12 + "!")])
    for regex in ("(a+)+$", "(a|aa)*b", "(?:\\w+\\s?)*$"):
        result = find(lt_registry, tmp_path, content, message_regex=regex)
        assert result["error"]["code"] == "invalid_input", regex
        assert result["error"]["message"].startswith("the filter is invalid: the message regex has a repeat inside")
    # unambiguous repeats inside a repeat are fine
    assert ok_data(find(lt_registry, tmp_path, content, message_regex="([a-z]+\\.)+"))["matched"] == 0


def test_find_refuses_regexes_too_costly_for_the_longest_message(lt_registry, tmp_path):
    # ``error.*failed`` rescans the rest of the message from every "error": quadratic in the message length
    entries = [dict(ENTRIES[0], message="error " * 1000), dict(ENTRIES[1], message="error then failed")]
    content = jsonl_text(entries)
    result = find(lt_registry, tmp_path, content, message_regex="error.*failed")
    assert result["error"]["code"] == "invalid_input"
    message = result["error"]["message"]
    assert message.startswith("the filter cannot be applied to timeline.jsonl: the message regex is too costly")
    assert "(6,000 characters)" in message and "cannot be interrupted" in message
    assert result["error"]["details"] == {"longest_chars": 6000}
    # the same expression over short messages, and cheap expressions over long ones, still run
    short = jsonl_text([dict(ENTRIES[1], message="error then failed")])
    assert ok_data(find(lt_registry, tmp_path, short, message_regex="error.*failed"))["matched"] == 1
    assert ok_data(find(lt_registry, tmp_path, content, message_regex="then failed"))["matched"] == 1
    # a long stack trace counts only when the regex searches stack traces
    traced = jsonl_text([dict(ENTRIES[1], message="error then failed", stack_trace="error " * 1000)])
    assert find(lt_registry, tmp_path, traced, message_regex="error.*failed")["error"]["code"] == "invalid_input"
    data = ok_data(find(lt_registry, tmp_path, traced, message_regex="error.*failed", search_traces=False))
    assert data["matched"] == 1


def test_regex_filters_poll_the_stop_callback_between_short_calls(lt_registry, tmp_path, monkeypatch):
    registry = lt_registry()
    calls = []

    def behaviour(step, value, extra):
        if step == "resolved":
            return value
        calls.append(len(value))
        extra(0, len(value))
        return list(value)

    filter_stand_in(monkeypatch, behaviour)
    entries = [dict(ENTRIES[0], sequence=index) for index in range(40)]
    path = write(tmp_path, "many.jsonl", jsonl_text(entries))
    data = ok_data(registry.dispatch(FIND, {"path": path, "message_regex": "Analysis", "limit": 1000}))
    assert data["matched"] == 40 and [item["index"] for item in data["entries"]["items"]] == list(range(40))
    assert calls == [16, 16, 8] and log_timeline.REGEX_APPLY_CHUNK == 16
    calls.clear()
    assert ok_data(registry.dispatch(FIND, {"path": path, "levels": "info", "limit": 1000}))["matched"] == 40
    assert calls == [40]  # without a regex the core's own polling is short enough


def test_core_limit_errors_become_limit_exceeded(lt_registry, tmp_path, monkeypatch):
    registry = lt_registry()
    errors = core_module("errors")

    def read_jsonl(*args, **kwargs):
        raise errors.LimitError("more than 3 records", line=4)

    stand_in(monkeypatch, importers={"read_jsonl": read_jsonl})
    result = registry.dispatch(PARSE, {"path": write(tmp_path, "t.jsonl", jsonl_text())})
    assert result["error"]["code"] == "limit_exceeded"
    assert "exceeds a limit of the Log Timeline reader: line 4: more than 3 records" in result["error"]["message"]


def test_reader_cancellation_becomes_a_timeout(lt_registry, tmp_path, monkeypatch):
    registry = lt_registry()

    def read_jsonl(data, *, progress, **kwargs):
        while True:  # a long read: the stop callback ends it
            time.sleep(0.01)
            progress(0, 0)

    stand_in(monkeypatch, importers={"read_jsonl": read_jsonl})
    path = write(tmp_path, "t.jsonl", jsonl_text())
    result = registry.dispatch(PARSE, {"path": path}, deadline=time.monotonic() + 0.3)
    assert result["error"]["code"] == "timeout"


def test_unrequested_core_cancellation_is_a_defect(lt_registry, tmp_path, monkeypatch):
    registry = lt_registry()
    errors = core_module("errors")

    def read_jsonl(*args, **kwargs):
        raise errors.Cancelled("nobody asked")

    stand_in(monkeypatch, importers={"read_jsonl": read_jsonl})
    result = registry.dispatch(PARSE, {"path": write(tmp_path, "t.jsonl", jsonl_text())})
    assert result["error"]["code"] == "internal_error"


class _StandInFilter:
    """Wraps the real LogFilter; ``resolved()`` returns itself and ``apply`` runs ``behaviour``."""

    def __init__(self, real, behaviour):
        self._real = real
        self._behaviour = behaviour
        self.is_empty = real.is_empty
        self.since = real.since
        self.until = real.until

    def describe(self, utc_offset=0):
        return self._real.describe(utc_offset)

    def resolved(self, **kwargs):
        return self._behaviour("resolved", self, kwargs)

    def apply(self, entries, *, progress=None):
        return self._behaviour("apply", entries, progress)


def filter_stand_in(monkeypatch, behaviour):
    filters = core_module("filters")

    def log_filter(*args, **kwargs):
        return _StandInFilter(filters.LogFilter(*args, **kwargs), behaviour)

    stand_in(monkeypatch, filters={"LogFilter": log_filter})


def test_filter_cancellation_becomes_a_timeout(lt_registry, tmp_path, monkeypatch):
    registry = lt_registry()

    def behaviour(step, value, extra):
        if step == "resolved":
            return value
        while True:
            time.sleep(0.01)
            extra(0, 0)

    filter_stand_in(monkeypatch, behaviour)
    path = write(tmp_path, "t.jsonl", jsonl_text())
    result = registry.dispatch(FIND, {"path": path, "levels": "info"}, deadline=time.monotonic() + 0.3)
    assert result["error"]["code"] == "timeout"


def test_unrequested_filter_cancellation_is_a_defect(lt_registry, tmp_path, monkeypatch):
    registry = lt_registry()
    errors = core_module("errors")

    def behaviour(step, value, extra):
        if step == "resolved":
            return value
        raise errors.Cancelled("nobody asked")

    filter_stand_in(monkeypatch, behaviour)
    result = registry.dispatch(FIND, {"path": write(tmp_path, "t.jsonl", jsonl_text())})
    assert result["error"]["code"] == "internal_error"


def test_filter_resolution_errors_become_input_errors(lt_registry, tmp_path, monkeypatch):
    registry = lt_registry()
    errors = core_module("errors")

    def behaviour(step, value, extra):
        raise errors.FilterError("+12s counts from the time origin, which this timeline does not have")

    filter_stand_in(monkeypatch, behaviour)
    result = registry.dispatch(FIND, {"path": write(tmp_path, "t.jsonl", jsonl_text())})
    assert result["error"]["code"] == "invalid_input"
    assert result["error"]["message"] == (
        "the filter cannot be applied to t.jsonl: +12s counts from the time origin, which this timeline does not have"
    )


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

@requires_real_binaries
def test_real_system_binaries_are_not_timelines(lt_registry):
    binaries = system_binaries()
    if not binaries:
        pytest.skip("no system binaries found on this platform")
    lt_registry()  # points the plugin manager at the checkout
    detect = core_module("importers").detect_format
    parse_error = core_module("errors").ParseError
    for path in binaries:
        registry = lt_registry(os.path.dirname(path))
        for tool in (PARSE, FIND):
            result = registry.dispatch(tool, {"path": path})
            assert result["ok"] is False and result["error"]["code"] == "unsupported_binary", (path, tool)
            assert result["meta"]["inputs"][0]["format"] in ("pe", "elf", "macho", "macho_fat")
        with open(path, "rb") as handle:  # the core itself does not take the executable for a timeline either
            head = handle.read(1 << 20)
        with pytest.raises(parse_error, match="unrecognized format"):
            detect(head)


@requires_real_binaries
@pytest.mark.skipif(sys.platform != "win32", reason="Windows system files")
def test_real_windows_files(lt_registry):
    system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    registry = lt_registry(system32)
    for name in ("notepad.exe", "cmd.exe"):
        path = os.path.join(system32, name)
        if os.path.isfile(path):
            result = registry.dispatch(PARSE, {"path": path})
            assert result["error"]["code"] == "unsupported_binary"
            assert result["error"]["details"]["format"] == "pe"
            assert result["meta"]["inputs"][0]["format"] == "pe"
    hosts = os.path.join(system32, "drivers", "etc", "hosts")
    if os.path.isfile(hosts):  # a text file, but not a timeline
        result = registry.dispatch(FIND, {"path": hosts})
        assert result["error"]["code"] == "unsupported_binary"
        assert "unrecognized format" in result["error"]["message"]
