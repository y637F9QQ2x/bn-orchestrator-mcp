"""deep-search adapter tests (need a deep-search checkout: see ``ds_registry``).

Every input is synthetic and built here or taken from ``tests/fixtures``; the tests that read real system
binaries are gated behind BN_ORCH_REAL_BINARIES and never carry coverage.
"""

from __future__ import annotations

import base64
import os
import re
import struct
import sys
import time
import types

import pytest
from jsonschema import Draft202012Validator

import realbin
from bn_orchestrator import plugins
from bn_orchestrator.adapters import deep_search
from bn_orchestrator.adapters.base import (
    BN_ANALYSIS,
    NONE,
    RAW_BYTES,
    StrictValidator,
    ToolSpec,
)
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import load_fragments
from bn_orchestrator.registry import Registry

TESTS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES_DIR = os.path.join(TESTS_DIR, "fixtures")
TINY_PE = os.path.join(FIXTURES_DIR, "tiny_pe.bin")
PLUGIN_ROOTS = plugins.search_paths_from_env(dict(os.environ))
REQUIRE_PLUGINS = bool(os.environ.get("BN_ORCH_REQUIRE_PLUGINS"))

FIND_BYTES = "deep-search.find_bytes"
FIND_MAPPED = "deep-search.find_mapped_bytes"
FIND_TEXT = "deep-search.find_text"
PARSE = "deep-search.parse_pattern"


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def ds_registry(tmp_path):
    """A registry with the deep-search tools, the plugin roots of the test run and file access to the fixtures.

    Built from ``deep_search.TOOLS`` directly (not by discovering every adapter), so this test module does not
    depend on the other adapters.  A missing checkout skips -- or fails on CI (BN_ORCH_REQUIRE_PLUGINS).
    """

    def build(*extra_roots: str) -> Registry:
        if plugins.PluginManager(PLUGIN_ROOTS).package_dir("deep-search") is None:
            message = "plugin checkout not found: deep-search (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        config = Config(extension_paths=PLUGIN_ROOTS, allowed_roots=(FIXTURES_DIR, str(tmp_path)) + extra_roots,
                        include_timing=False)
        plugins.configure(config.extension_paths)
        return Registry(deep_search.TOOLS, config)

    return build


@pytest.fixture
def ds(ds_registry):
    return ds_registry()


@pytest.fixture
def core():
    """The real deep-search core package (``deep_search.core``) for constant and stand-in checks."""
    if plugins.PluginManager(PLUGIN_ROOTS).package_dir("deep-search") is None:
        if REQUIRE_PLUGINS:
            pytest.fail("plugin checkout not found: deep-search")
        pytest.skip("plugin checkout not found: deep-search")
    plugins.configure(PLUGIN_ROOTS)
    return lambda module="": plugins.import_core("deep-search", "deep_search", module)


SECRET = b"secret-key"
XOR_KEY = 0x5A


def sample_bytes() -> bytes:
    """A synthetic file with one instance of every kind of pattern, at known offsets."""
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    data[0x40:0x46] = b"Hello\0"  # ascii, NUL-terminated
    data[0x60:0x6A] = "Hello".encode("utf-16-le")
    data[0x80 : 0x80 + len(SECRET)] = bytes(value ^ XOR_KEY for value in SECRET)
    encoded = base64.b64encode(b"base64 me please")
    data[0xC0 : 0xC0 + len(encoded)] = encoded
    data[0x100:0x104] = struct.pack("<I", 0x401000)
    data[0x110:0x114] = struct.pack(">I", 0x401000)
    data[0x140:0x150] = b"user@example.org"
    data[0x200:0x203] = b"\x31\xc0\xc3"
    return bytes(data)


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(sample_bytes())
    return str(path)


def write(tmp_path, name, content):
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def offsets(data):
    return [item["file_offset"] for item in data["matches"]["items"]]


# ---------------------------------------------------------------------------
# specifications and manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid():
    names = [spec.name for spec in deep_search.TOOLS]
    assert names == [FIND_BYTES, FIND_MAPPED, FIND_TEXT, PARSE]
    requirements = {spec.name: spec.requirement for spec in deep_search.TOOLS}
    assert requirements == {FIND_BYTES: RAW_BYTES, FIND_MAPPED: BN_ANALYSIS, FIND_TEXT: BN_ANALYSIS, PARSE: NONE}
    for spec in deep_search.TOOLS:
        assert isinstance(spec, ToolSpec)
        StrictValidator.check_schema(spec.input_schema)
        Draft202012Validator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object"
        assert set(spec.data_schema["required"]) == set(spec.data_schema["properties"])
        assert spec.input_schema["additionalProperties"] is False
        for name, schema in spec.input_schema["properties"].items():
            assert schema["description"].strip(), name
            if schema.get("type") == "string":
                assert "maxLength" in schema or "enum" in schema, name
        if spec.requirement == BN_ANALYSIS:
            for field in spec.input_schema["properties"]["analysis"]["properties"].values():
                assert field["maxItems"] <= 100_000
        assert len(spec.name) <= 40


def test_manifest_lists_exactly_the_tools():
    fragment = next(item for item in load_fragments() if item["plugin_id"] == "deep-search")
    assert fragment["package"] == deep_search.PACKAGE and fragment["source"]["ref"] == "1.0.3"
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in deep_search.TOOLS}


def test_manifest_file_is_lf_utf8_json():
    path = os.path.join(os.path.dirname(deep_search.__file__), "..", "manifest", "deep-search.json")
    with open(path, "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw
    raw.decode("utf-8")


def test_constants_mirror_the_core(core):
    pattern, query, text_search = core("pattern"), core("query"), core("text_search")
    assert deep_search.KINDS == pattern.KINDS
    assert deep_search.STRING_VARIANTS == pattern.STRING_VARIANTS
    assert deep_search.VALUE_WIDTHS == pattern.VALUE_WIDTHS
    assert deep_search.ENDIANS == pattern.ENDIANS
    assert deep_search.MAX_PATTERN_CHARS == pattern.MAX_PATTERN_CHARS
    assert deep_search.MAX_ENCODING_TEXT == pattern.MAX_ENCODING_TEXT
    assert deep_search.MATCH_MODES == text_search.MATCH_MODES
    assert deep_search.MAX_QUERY_CHARS == text_search.MAX_QUERY_CHARS
    assert deep_search.MAX_LINE_CHARS == text_search.MAX_LINE_CHARS
    assert deep_search.IL_LEVELS == query.IL_LEVELS
    assert deep_search.MAX_FUNCTION_FILTER == query.MAX_FUNCTION_FILTER
    assert deep_search.MAX_GROUPS == core("matcher").MAX_GROUPS
    assert deep_search.MAX_RESULTS <= core("scanner").MAX_RESULTS_LIMIT
    assert deep_search.DEFAULT_CHUNK_SIZE == core("scanner").DEFAULT_CHUNK_SIZE
    assert deep_search.DEFAULT_UNBOUNDED_OVERLAP == core("scanner").DEFAULT_UNBOUNDED_OVERLAP
    assert deep_search.MAX_OVERLAP == core("scanner").MAX_OVERLAP
    assert deep_search.SEARCH_WINDOW == core("matcher").SEARCH_WINDOW
    assert deep_search.MIN_SCAN_BLOCK <= core("scanner").MAX_CHUNK_SIZE


def test_missing_plugin_still_lists_the_tools(tmp_path, sample):
    config = Config(allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
    registry = Registry(deep_search.TOOLS, config)  # the plugin manager has no roots (conftest)
    calls = {
        FIND_BYTES: {"path": sample, "pattern": "4D 5A"},
        FIND_MAPPED: {"analysis": {"regions": []}, "pattern": "4D 5A"},
        FIND_TEXT: {"analysis": {"lines": []}, "query": "x"},
        PARSE: {"pattern": "4D 5A"},
    }
    for name, arguments in calls.items():
        assert registry.get(name) is not None
        result = registry.dispatch(name, arguments)
        assert result["error"]["code"] == "plugin_unavailable", name


# ---------------------------------------------------------------------------
# deep-search.find_bytes
# ---------------------------------------------------------------------------

def test_find_bytes_hex_in_the_bundled_pe(ds):
    result = ds.dispatch(FIND_BYTES, {"path": TINY_PE, "pattern": "31 C0 C3"})
    data = ok(result)
    assert offsets(data) == [0x200]
    item = data["matches"]["items"][0]
    assert item["bytes"] == {"hex": "31c0c3", "size": 3, "truncated": False}
    assert item["length"] == 3 and item["complete"] is True and item["variant"] is None and item["groups"] == []
    assert data["file"] == {"name": "tiny_pe.bin", "size": 1024, "format": "pe"}
    assert data["pattern"]["canonical"] == "31 C0 C3" and data["pattern"]["engine"] == "regex"
    assert data["scan"]["bytes_total"] == 1024 and data["scan"]["bytes_scanned"] == 1024
    assert data["scan"]["exact"] is True and data["scan"]["stopped_at_max_results"] is False
    assert data["range"] == {"file_offset": 0, "end_offset": 1024}
    assert result["meta"]["bytes_read"] == 1024 and result["meta"]["truncated"] is False
    assert result["requirement"] == RAW_BYTES


def test_find_bytes_every_pattern_kind(ds, sample):
    def find(**arguments):
        return ok(ds.dispatch(FIND_BYTES, dict({"path": sample}, **arguments)))

    assert offsets(find(pattern="4D 5A ?? ??")) == [0]
    assert offsets(find(pattern="{ 48 65 [2-3] 6F ( 00 | 01 ) }", kind="yara_hex")) == [0x40]
    hello = find(pattern="hello", kind="string", encoding="ascii+utf16le", ignore_case=True)
    assert offsets(hello) == [0x40, 0x60]
    assert [item["variant"] for item in hello["matches"]["items"]] == ["ascii", "utf16le"]
    assert offsets(find(pattern="Hello", kind="string", null_terminated=True)) == [0x40]
    xor = find(pattern="secret-key", kind="string", variant="xor", xor_keys="0x50-0x5f")
    assert offsets(xor) == [0x80] and xor["matches"]["items"][0]["variant"] == "xor 0x5a"
    assert xor["pattern"]["variant_count"] == 16
    b64 = find(pattern="base64 me", kind="string", variant="base64")
    assert offsets(b64) == [0xC0] and b64["matches"]["items"][0]["variant"] == "base64"
    value = find(pattern="0x401000", kind="value", endian="both")
    assert offsets(value) == [0x100, 0x110]
    assert [item["variant"] for item in value["matches"]["items"]] == ["little endian", "big endian"]
    regex = find(pattern=r"(?P<user>[a-z]+)@([a-z]+)\.org", kind="regex")
    item = regex["matches"]["items"][0]
    assert item["file_offset"] == 0x140 and item["ascii"] == "user@example.org"
    assert item["groups"] == [
        {"group": 1, "name": "user", "offset": 0, "length": 4, "bytes": {"hex": b"user".hex(), "size": 4, "truncated": False}},
        {"group": 2, "name": None, "offset": 5, "length": 7, "bytes": {"hex": b"example".hex(), "size": 7, "truncated": False}},
    ]
    assert regex["pattern"]["capture_groups"] == ["user", None]


def test_find_bytes_regex_optional_group_and_overlapping(ds, sample):
    data = ok(ds.dispatch(FIND_BYTES, {"path": sample, "pattern": r"MZ(\x01)?", "kind": "regex"}))
    assert data["matches"]["items"][0]["groups"][0] == {"group": 1, "name": None, "offset": None, "length": None,
                                                         "bytes": None}
    runs = ok(ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "00 00", "file_offset": 0x3F0, "overlapping": True}))
    assert offsets(runs)[:3] == [0x3F0, 0x3F1, 0x3F2] and runs["matches"]["total"] == 15


def test_find_bytes_group_beyond_the_kept_bytes(ds, tmp_path):
    path = write(tmp_path, "long.bin", b"A" * 5000 + b"Z")
    data = ok(ds.dispatch(FIND_BYTES, {"path": path, "pattern": "A{5000}(Z)", "kind": "regex"}))
    item = data["matches"]["items"][0]
    assert item["length"] == 5001 and item["complete"] is False and item["bytes"]["truncated"] is True
    assert item["groups"] == [{"group": 1, "name": None, "offset": 5000, "length": 1, "bytes": None}]


def test_find_bytes_group_before_the_match_start_has_no_bytes(ds, tmp_path):
    # a group captured inside a lookbehind lies before the match: its span is negative, and slicing the
    # match's bytes with it would show an empty or a wrong preview
    path = write(tmp_path, "behind.bin", b"\x00\x00MZ\x90\x00")
    data = ok(ds.dispatch(FIND_BYTES, {"path": path, "pattern": r"(?<=(MZ))\x90", "kind": "regex"}))
    item = data["matches"]["items"][0]
    assert item["file_offset"] == 4 and item["length"] == 1
    assert item["groups"] == [{"group": 1, "name": None, "offset": -2, "length": 2, "bytes": None}]
    data = ok(ds.dispatch(FIND_BYTES, {"path": path, "pattern": r"(?<=M(?=(Z\x90)))Z", "kind": "regex"}))
    item = data["matches"]["items"][0]
    assert item["file_offset"] == 3 and item["groups"][0]["offset"] == 0
    assert item["groups"][0]["bytes"] is None  # the group runs past the one kept byte of the match
    data = ok(ds.dispatch(FIND_BYTES, {"path": path, "pattern": r"(?<=(M(?=Z)))Z", "kind": "regex"}))
    group = data["matches"]["items"][0]["groups"][0]
    assert group["offset"] == -1 and group["length"] == 1 and group["bytes"] is None


def test_find_bytes_pages_the_matches(ds, sample):
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "00 00 00 00", "limit": 2, "offset": 1})
    page = ok(result)["matches"]
    assert page["returned"] == 2 and page["offset"] == 1 and page["next_offset"] == 3 and page["total"] > 3
    assert result["meta"]["truncated"] is True


def test_find_bytes_stops_at_max_results(ds, sample):
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "00", "max_results": 5})
    data = ok(result)
    assert data["matches"]["total"] == 5 and data["scan"]["stopped_at_max_results"] is True
    assert data["scan"]["max_results"] == 5
    assert result["meta"]["truncated"] is True
    assert any("stopped after 5 matches" in item for item in result["warnings"])


def test_find_bytes_range(ds, sample):
    data = ok(ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "48 65", "file_offset": 0x41}))
    assert offsets(data) == [] and data["range"] == {"file_offset": 0x41, "end_offset": 0x400}
    data = ok(ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "48 65", "file_offset": 0x40, "length": 2}))
    assert offsets(data) == [0x40] and data["scan"]["bytes_total"] == 2
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "31 C0", "file_offset": 0x3F0, "length": 0x100})
    assert ok(result)["range"]["end_offset"] == 0x400
    assert any("cut at the end of the file" in item for item in result["warnings"])
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "00", "file_offset": 0x400})
    assert ok(result)["matches"]["total"] == 0
    assert any("range is empty" in item for item in result["warnings"])
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "00", "file_offset": 0x401})
    assert result["error"]["code"] == "invalid_input" and "past the end" in result["error"]["message"]


def test_find_bytes_empty_file(ds, tmp_path):
    result = ds.dispatch(FIND_BYTES, {"path": write(tmp_path, "empty.bin", b""), "pattern": "4D 5A"})
    data = ok(result)
    assert data["matches"]["total"] == 0 and data["file"]["format"] == "empty" and data["scan"]["bytes_total"] == 0
    assert any("is empty" in item for item in result["warnings"])


def test_find_bytes_truncated_pe_is_still_searched(ds, tmp_path):
    with open(TINY_PE, "rb") as handle:
        truncated = handle.read()[:0x50]
    data = ok(ds.dispatch(FIND_BYTES, {"path": write(tmp_path, "cut.exe", truncated), "pattern": "50 45 00 00 64 86"}))
    assert offsets(data) == [0x40] and data["file"]["size"] == 0x50
    data = ok(ds.dispatch(FIND_BYTES, {"path": write(tmp_path, "cut.exe", truncated), "pattern": "31 C0 C3"}))
    assert offsets(data) == []  # the code lies past the cut


def test_find_bytes_any_format(ds, tmp_path):
    elf = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x02\x00\x3e\x00" + b"needle" + bytes(20)
    data = ok(ds.dispatch(FIND_BYTES, {"path": write(tmp_path, "x.elf", elf), "pattern": "needle", "kind": "string"}))
    assert data["file"]["format"] == "elf" and offsets(data) == [20]
    garbage = bytes((index * 37 + 11) & 0xFF for index in range(4096))
    data = ok(ds.dispatch(FIND_BYTES, {"path": write(tmp_path, "garbage.bin", garbage), "pattern": "UPX!", "kind": "string"}))
    assert data["file"]["format"] == "raw" and data["matches"]["total"] == 0


@pytest.mark.parametrize(
    "arguments, fragment",
    [
        ({"pattern": "4D 5Z"}, "invalid character 'Z' in hex pattern (at character 4)"),
        ({"pattern": "4D 5"}, "incomplete byte"),
        ({"pattern": "{ [2] 4D }", "kind": "yara_hex"}, "cannot start with a jump"),
        ({"pattern": "(", "kind": "regex"}, "invalid regular expression"),
        ({"pattern": "a*", "kind": "regex"}, "can match an empty string"),
        ({"pattern": "x", "kind": "string", "encoding": "no-such-codec"}, "unknown encoding"),
        ({"pattern": "x", "kind": "string", "variant": "xor", "xor_keys": "300"}, "XOR keys"),
        ({"pattern": "x", "kind": "string", "variant": "base64", "ignore_case": True}, "base64"),
        ({"pattern": "0x1ff", "kind": "value", "width": 1}, "does not fit"),
        ({"pattern": "twelve", "kind": "value"}, "is not an integer"),
    ],
)
def test_find_bytes_rejects_bad_patterns(ds, sample, arguments, fragment):
    result = ds.dispatch(FIND_BYTES, dict({"path": sample}, **arguments))
    assert result["ok"] is False and result["data"] is None
    assert result["error"]["code"] == "invalid_input"
    assert result["error"]["message"].startswith("the pattern is invalid: ")
    assert fragment in result["error"]["message"]


def test_find_bytes_error_position_is_in_the_details(ds, sample):
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "4D 5Z"})
    assert result["error"]["details"] == {"position": 4}
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "twelve", "kind": "value"})
    assert "details" not in result["error"]


@pytest.mark.parametrize(
    "arguments, location",
    [
        ({}, "$"),
        ({"pattern": ""}, "$.pattern"),
        ({"pattern": "4D", "kind": "bytes"}, "$.kind"),
        ({"pattern": "4D", "max_results": 0}, "$.max_results"),
        ({"pattern": "4D", "width": 3}, "$.width"),
        ({"pattern": "4D", "unknown": 1}, "$"),
    ],
)
def test_find_bytes_schema_rejections(ds, sample, arguments, location):
    result = ds.dispatch(FIND_BYTES, dict({"path": sample}, **arguments))
    assert result["error"]["code"] == "invalid_input"
    assert result["error"]["details"]["path"] == location


def test_find_bytes_missing_and_outside_files(ds, tmp_path):
    result = ds.dispatch(FIND_BYTES, {"path": str(tmp_path / "missing.bin"), "pattern": "4D"})
    assert result["error"]["code"] == "file_not_found"


def test_options_that_do_not_apply_are_reported(ds, sample):
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "4D 5A", "ignore_case": True, "encoding": "utf8",
                                      "width": 2})
    ok(result)
    warnings = " | ".join(result["warnings"])
    assert "ignore_case applies only to string and regex patterns" in warnings
    assert "encoding applies only to string patterns" in warnings
    assert "width applies only to value patterns" in warnings
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "Hello", "kind": "string", "xor_keys": "1-5"})
    assert any("xor_keys applies only with variant xor" in item for item in result["warnings"])


def test_pattern_warnings_of_the_plugin(ds, sample):
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "4D 5A // 90 00", "kind": "yara_hex"})
    assert ok(result)["pattern"]["canonical"] == "4D 5A"
    assert any("this part is not searched: '90 00'" in item for item in result["warnings"])
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": r"[a-z]+@", "kind": "regex"})
    ok(result)
    assert any("unbounded repeat" in item for item in result["warnings"])


def test_unbounded_pattern_note_becomes_a_warning(ds, sample):
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "4D 5A [-] 31 C0", "kind": "yara_hex"})
    data = ok(result)
    assert offsets(data) == [0] and data["scan"]["exact"] is False and data["pattern"]["max_length"] is None
    assert any("no maximum length" in item for item in result["warnings"])


# ---------------------------------------------------------------------------
# deep-search.find_mapped_bytes
# ---------------------------------------------------------------------------

REGIONS = [
    {"address": "0x401000", "data_hex": "554889e5" + "c3"},
    {"address": 0x401005, "data_hex": "90" * 3 + "e8"},  # adjacent: joined with the first region
    {"address": "4202496", "data_hex": "48656c6c6f00"},  # 0x402000
]


def test_find_mapped_bytes(ds):
    result = ds.dispatch(FIND_MAPPED, {"analysis": {"regions": REGIONS}, "pattern": "c3 90 90"})
    data = ok(result)
    assert [item["address"] for item in data["matches"]["items"]] == ["0x401004"]  # crosses the region border
    assert data["regions"] == {
        "supplied": 3,
        "empty": 0,
        "bytes": 15,
        "ranges": [{"start": "0x401000", "end": "0x401009"}, {"start": "0x402000", "end": "0x402006"}],
    }
    assert data["scan"]["bytes_total"] == 15
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["meta"]["bytes_read"] == 0
    hello = ok(ds.dispatch(FIND_MAPPED, {"analysis": {"regions": REGIONS}, "pattern": "Hello", "kind": "string"}))
    assert hello["matches"]["items"][0]["address"] == "0x402000"
    assert hello["matches"]["items"][0]["ascii"] == "Hello"


def test_find_mapped_bytes_does_not_join_separate_regions(ds):
    regions = [{"address": "0x1000", "data_hex": "4d"}, {"address": "0x1002", "data_hex": "5a"}]
    result = ds.dispatch(FIND_MAPPED, {"analysis": {"regions": regions}, "pattern": "4D ?? 5A"})
    assert ok(result)["matches"]["total"] == 0
    assert any("bytes that were not supplied were not searched" in item for item in result["warnings"])


def test_find_mapped_bytes_without_bytes(ds):
    result = ds.dispatch(FIND_MAPPED, {"analysis": {"regions": []}, "pattern": "4D"})
    data = ok(result)
    assert data["matches"]["total"] == 0 and data["regions"]["ranges"] == []
    assert any("nothing was searched" in item for item in result["warnings"])
    result = ds.dispatch(FIND_MAPPED, {"analysis": {"regions": [{"address": 0, "data_hex": ""}, REGIONS[2]]},
                                       "pattern": "6c 6c"})
    data = ok(result)
    assert data["regions"]["empty"] == 1 and data["matches"]["items"][0]["address"] == "0x402002"
    assert any("hold no bytes" in item for item in result["warnings"])


def test_find_mapped_bytes_rejects_inconsistent_regions(ds):
    overlapping = [{"address": "0x1000", "data_hex": "00112233"}, {"address": "0x1002", "data_hex": "44"}]
    result = ds.dispatch(FIND_MAPPED, {"analysis": {"regions": overlapping}, "pattern": "00"})
    assert result["error"]["code"] == "invalid_input"
    assert "$.analysis.regions[1] (at 0x1002) overlaps $.analysis.regions[0]" in result["error"]["message"]
    wrapping = [{"address": "0xffffffffffffffff", "data_hex": "0011"}]
    result = ds.dispatch(FIND_MAPPED, {"analysis": {"regions": wrapping}, "pattern": "00"})
    assert result["error"]["code"] == "invalid_input" and "64-bit address space" in result["error"]["message"]
    for bad in ({"address": "0x10", "data_hex": "abc"}, {"address": "-1", "data_hex": "00"}, {"address": 0}):
        result = ds.dispatch(FIND_MAPPED, {"analysis": {"regions": [bad]}, "pattern": "00"})
        assert result["error"]["code"] == "invalid_input"
        assert result["error"]["details"]["path"].startswith("$.analysis.regions[0]")
    result = ds.dispatch(FIND_MAPPED, {"analysis": {"regions": REGIONS, "extra": []}, "pattern": "00"})
    assert result["error"]["code"] == "invalid_input"
    result = ds.dispatch(FIND_MAPPED, {"analysis": {"regions": REGIONS}, "pattern": "4D 5Z"})
    assert result["error"]["code"] == "invalid_input"


# ---------------------------------------------------------------------------
# deep-search.find_text
# ---------------------------------------------------------------------------

LISTING = {
    "lines": [
        {"address": "0x401000", "text": "push    rbp", "function": "0x401000"},
        {"address": "0x401001", "text": "mov     rbp, rsp", "function": "0x401000"},
        {"address": "0x401004", "text": "mov     eax, [rbp - 4]", "function": "0x401000"},
        {"address": "0x401008", "text": "call    strcpy", "function": "0x401000"},
        {"address": "0x402000", "text": "mov     eax_1, 1", "function": "0x402000"},
        {"address": "0x402004", "text": "call    MessageBoxW", "function": "0x402000"},
        {"address": "0x403000", "text": "MOV EAX, [RBP-4]"},
    ],
    "functions": [{"address": "0x401000", "name": "main"}, {"address": 0x402000, "name": "show_box"}],
}


def find_text(ds, **arguments):
    arguments.setdefault("analysis", LISTING)
    return ds.dispatch(FIND_TEXT, arguments)


def addresses(data):
    return [item["address"] for item in data["matches"]["items"]]


def test_find_text_substring_ignores_spacing_and_case(ds):
    result = find_text(ds, query="mov eax,[rbp-4]")
    data = ok(result)
    assert addresses(data) == ["0x401004", "0x403000"]
    first, last = data["matches"]["items"]
    assert first == {"address": "0x401004", "text": "mov     eax, [rbp - 4]",
                     "function": {"address": "0x401000", "name": "main"}}
    assert last["function"] is None
    assert data["query"] == {"text": "mov eax,[rbp-4]", "label": "hlil text 'mov eax,[rbp-4]'", "level": "hlil",
                             "match_mode": "substring", "case_sensitive": False, "function": None,
                             "function_filter": None}
    assert data["searched"] == {"lines_supplied": 7, "lines_searched": 7, "functions": 2, "lines_without_function": 1}
    assert data["complete"] is True
    assert result["meta"]["analysis_source"] == "caller_supplied" and result["requirement"] == BN_ANALYSIS


def test_find_text_modes(ds):
    assert addresses(ok(find_text(ds, query="eax", match_mode="word"))) == ["0x401004", "0x403000"]
    assert addresses(ok(find_text(ds, query="eax", match_mode="substring"))) == ["0x401004", "0x402000", "0x403000"]
    assert addresses(ok(find_text(ds, query="MOV EAX", case_sensitive=True))) == ["0x403000"]
    data = ok(find_text(ds, query=r"call\s+\w+(cpy|Box\w)", match_mode="regex", level="disassembly"))
    assert addresses(data) == ["0x401008", "0x402004"] and data["query"]["level"] == "disassembly"


def test_find_text_scopes(ds):
    data = ok(find_text(ds, query="call", function="0x402000"))
    assert addresses(data) == ["0x402004"] and data["query"]["function"] == "0x402000"
    assert data["searched"]["lines_searched"] == 2
    result = find_text(ds, query="call", function_filter="MAIN")
    data = ok(result)
    assert addresses(data) == ["0x401008"] and data["query"]["function_filter"] == "MAIN"
    assert any("lines without a named function were not searched" in item for item in result["warnings"])
    result = find_text(ds, query="call", function="0x999000")
    assert ok(result)["matches"]["total"] == 0
    assert any("no supplied line belongs to the function at 0x999000" in item for item in result["warnings"])


def test_find_text_without_function_names(ds):
    analysis = {"lines": LISTING["lines"][:4]}
    result = find_text(ds, query="call", analysis=analysis, function_filter="main")
    assert ok(result)["matches"]["total"] == 0
    assert any("function_filter matches function names" in item for item in result["warnings"])
    data = ok(find_text(ds, query="call", analysis=analysis))
    assert data["matches"]["items"][0]["function"] == {"address": "0x401000", "name": None}


def test_find_text_unknown_function_and_conflicting_names(ds):
    analysis = {"lines": [{"address": 1, "text": "nop", "function": 0x5000}], "functions": LISTING["functions"]}
    result = find_text(ds, query="nop", analysis=analysis)
    assert ok(result)["matches"]["items"][0]["function"] == {"address": "0x5000", "name": None}
    assert any("does not list" in item for item in result["warnings"])
    functions = LISTING["functions"] + [{"address": "0x401000", "name": "other"}, {"address": "0x401000", "name": "main"}]
    result = find_text(ds, query="nop", analysis={"lines": [], "functions": functions})
    assert result["error"]["code"] == "invalid_input" and "$.analysis.functions[2]" in result["error"]["message"]
    duplicate = {"lines": [], "functions": LISTING["functions"] + LISTING["functions"]}
    assert ok(find_text(ds, query="nop", analysis=duplicate))["matches"]["total"] == 0


def test_find_text_empty_and_no_match(ds):
    result = find_text(ds, query="anything", analysis={"lines": []})
    data = ok(result)
    assert data["matches"]["total"] == 0 and data["searched"]["lines_supplied"] == 0
    assert any("analysis.lines is empty" in item for item in result["warnings"])
    result = find_text(ds, query="xor")
    assert ok(result)["matches"]["total"] == 0
    assert any("no supplied line matches" in item for item in result["warnings"])


def test_find_text_limits(ds):
    result = find_text(ds, query="mov", max_results=2)
    data = ok(result)
    assert addresses(data) == ["0x401001", "0x401004"] and data["complete"] is False
    assert result["meta"]["truncated"] is True
    assert any("stopped after 2 matching lines" in item for item in result["warnings"])
    early = ok(find_text(ds, query="MessageBox", max_results=1))
    assert early["complete"] is False  # one line after the match was not searched, so more matches may exist
    paged = find_text(ds, query="mov", limit=1, offset=1)
    assert addresses(ok(paged)) == ["0x401004"] and paged["meta"]["truncated"] is True
    long_line = {"lines": [{"address": 0, "text": "x" * 5000 + " needle"}]}
    item = ok(find_text(ds, query="needle", analysis=long_line))["matches"]["items"][0]
    assert len(item["text"]) == deep_search.MAX_SHOWN_CHARS and item["text"].endswith("...")


def test_find_text_last_line_match_at_the_limit_is_complete(ds):
    analysis = {"lines": [{"address": 0, "text": "a"}, {"address": 1, "text": "b"}, {"address": 2, "text": "a"}]}
    data = ok(find_text(ds, query="a", analysis=analysis, max_results=2))
    assert addresses(data) == ["0x0", "0x2"] and data["complete"] is True


@pytest.mark.parametrize(
    "arguments, fragment",
    [
        ({"query": "("}, "invalid regular expression"),
        ({"query": "x?"}, "matches an empty line"),
        ({"query": "   ", "match_mode": "substring"}, "empty query"),
    ],
)
def test_find_text_rejects_bad_queries(ds, arguments, fragment):
    if "match_mode" not in arguments:
        arguments["match_mode"] = "regex"
    result = find_text(ds, **arguments)
    assert result["error"]["code"] == "invalid_input"
    assert result["error"]["message"].startswith("the query is invalid: ") and fragment in result["error"]["message"]


def test_find_text_schema_rejections(ds):
    result = find_text(ds, query="x", analysis={"lines": [{"address": "0x1"}]})
    assert result["error"]["code"] == "invalid_input" and "$.analysis.lines[0]" in result["error"]["message"]
    result = find_text(ds, query="x", analysis={"functions": []})
    assert result["error"]["code"] == "invalid_input"
    result = find_text(ds, query="x", level="asm")
    assert result["error"]["details"]["path"] == "$.level"


def test_find_text_checks_the_deadline(ds, core, monkeypatch):
    real_text_search = core("text_search")

    class SlowTextSearch:
        @staticmethod
        def line_matcher(query, case_sensitive, mode):
            predicate = real_text_search.line_matcher(query, case_sensitive, mode)

            def slow(line):
                time.sleep(0.4) if line == "first" else None
                return predicate(line)

            return slow

    with_stand_in(monkeypatch, core, text_search=SlowTextSearch())
    lines = [{"address": 0, "text": "first"}] + [{"address": index, "text": "add"} for index in range(1, 4200)]
    result = ds.dispatch(FIND_TEXT, {"analysis": {"lines": lines}, "query": "nop"}, deadline=time.monotonic() + 0.2)
    assert result["error"]["code"] == "timeout"


# ---------------------------------------------------------------------------
# deep-search.parse_pattern
# ---------------------------------------------------------------------------

def test_parse_pattern(ds):
    result = ds.dispatch(PARSE, {"pattern": "4d5a ?? b0100???? 48&F8"})
    data = ok(result)
    assert data["pattern"]["kind"] == "hex" and data["pattern"]["min_length"] == 5 == data["pattern"]["max_length"]
    assert data["regex_source"].startswith("\\x4d\\x5a.")
    assert result["requirement"] == NONE and result["meta"]["bytes_read"] == 0
    yara = ok(ds.dispatch(PARSE, {"pattern": "{ 4D 5A [4-64] 50 45 00 00 }", "kind": "yara_hex"}))["pattern"]
    assert yara["engine"] == "join" and yara["min_length"] == 10 and yara["max_length"] == 70
    nested = ok(ds.dispatch(PARSE, {"pattern": "{ 01 ( 02 [0-100] 03 | 04 ) 05 }", "kind": "yara_hex"}))["pattern"]
    assert nested["engine"] == "exact"
    text = ok(ds.dispatch(PARSE, {"pattern": "a\u00e9", "kind": "string", "encoding": "utf8"}))
    assert text["pattern"]["min_length"] == 3 and "\\xc3\\xa9" in text["regex_source"]
    regex = ok(ds.dispatch(PARSE, {"pattern": "\\x00\n", "kind": "regex"}))
    assert regex["regex_source"] == "\\x00\\n"  # the regex text as written, its newline shown escaped
    result = ds.dispatch(PARSE, {"pattern": "{ 4D", "kind": "yara_hex"})
    assert result["error"]["code"] == "invalid_input" and "missing closing '}'" in result["error"]["message"]


# ---------------------------------------------------------------------------
# cancellation and defensive branches (stand-in cores)
# ---------------------------------------------------------------------------

class StandIn:
    """A core module whose selected attributes are replaced."""

    def __init__(self, real, **replacements):
        self._real = real
        self.__dict__.update(replacements)

    def __getattr__(self, name):
        return getattr(self._real, name)


def with_stand_in(monkeypatch, core, **modules):
    real_import = plugins.import_core

    def fake(plugin_id, pkg, module=""):
        if module in modules:
            return modules[module]
        return real_import(plugin_id, pkg, module)

    core()  # make sure the real core is configured first
    monkeypatch.setattr(plugins, "import_core", fake)


def test_core_cancellation_becomes_a_timeout(ds, core, sample, monkeypatch):
    real = core("scanner")

    def scan(read, segments, pattern, *, cancelled, **kwargs):
        while not cancelled():
            time.sleep(0.01)
        result = real.ScanResult()
        result.cancelled = True
        return result

    with_stand_in(monkeypatch, core, scanner=StandIn(real, scan=scan))
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "4D"}, deadline=time.monotonic() + 0.2)
    assert result["error"]["code"] == "timeout"


def test_unrequested_core_stop_is_reported_as_truncated(ds, core, sample, monkeypatch):
    real = core("scanner")

    def scan(read, segments, pattern, **kwargs):
        result = real.scan(read, segments, pattern, **kwargs)
        result.cancelled = True
        return result

    with_stand_in(monkeypatch, core, scanner=StandIn(real, scan=scan))
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "31 C0 C3"})
    assert ok(result)["matches"]["total"] == 1 and result["meta"]["truncated"] is True
    assert any("before it covered every byte" in item for item in result["warnings"])


# ---------------------------------------------------------------------------
# hardening: inputs the core cannot interrupt, address-space edge, response size
# ---------------------------------------------------------------------------

def test_region_ending_at_the_top_of_the_address_space(ds):
    regions = [{"address": "0xfffffffffffffffe", "data_hex": "4d5a"}]
    data = ok(ds.dispatch(FIND_MAPPED, {"analysis": {"regions": regions}, "pattern": "4D 5A"}))
    assert data["matches"]["items"][0]["address"] == "0xfffffffffffffffe"
    assert data["regions"]["ranges"] == [{"start": "0xfffffffffffffffe", "end": "0x10000000000000000"}]
    last = ok(ds.dispatch(FIND_MAPPED, {"analysis": {"regions": [{"address": "0xffffffffffffffff", "data_hex": "c3"}]},
                                        "pattern": "C3"}))
    assert last["matches"]["items"][0]["address"] == "0xffffffffffffffff"


EXPONENTIAL_BYTES = [rb"(a+)+b", rb"(a|aa)*b", rb"(a*)*", rb"(.*a)*", rb"(?:\w+\s?)*", rb"(a{1,2})+", rb"(a+){10}",
                     rb"(?:a+|b)+", rb"((ab)*c)*x", rb"(?:a*a\.)+", rb"(?:[a-z]+[a-z.])+", rb"(?:\d+\.?)+",
                     rb"((?!x)a+)+", rb"(?:a+(?!b))+", rb"(?:[^a]+b)+", rb"(?:[^ab]*[^b])+",
                     rb"(a)(?:a+\1)+", rb"(?:(a)?(?(1)a+|b))+", rb"(?:(?:ab|a)\w+)+",
                     rb"x(?=(a+)+b)", rb"x(?!(a+)+b)", rb"(a)?(?(1)(b+)+|c)x", rb"(a)?(?(1)c|(b+)+)x", rb"(?:x|(a+)+)y",
                     rb"(?:(a)(?(1)b|c))+"]  # the last one is safe: conditional groups count as ambiguous (conservative)


def test_byte_regex_case_folding_is_ascii_only():
    assert deep_search.exponential_regex(rb"(?:[a-z]+K)+", re.DOTALL | re.IGNORECASE)
    assert not deep_search.exponential_regex(rb"(?:[a-z]+K)+", re.DOTALL)
    assert not deep_search.exponential_regex(rb"(?:[\xe0-\xfe]+\xc0)+", re.DOTALL | re.IGNORECASE)  # not ASCII
    assert not deep_search.exponential_regex(rb"(?:[^k]+K)+", re.DOTALL | re.IGNORECASE)
SAFE_BYTES = [rb"(?:GET|POST)+", rb"(?:[a-z]+\.)+com", rb'("[^"]*")+', rb"(?:\d+,)+", rb"(ab|a)+", rb"(ab?)+", rb"a+b",
              rb"(?P<user>[a-z]+)@([a-z]+)\.org", rb"(?:[0-9a-f]{2})+", rb"(\d+\.){3}\d+", rb"MZ(\x01)?", rb"A{5000}(Z)",
              rb"^(?:[A-Z]+_)+", rb"(?:[a-z]+\x00)+", rb"(?:[^a]+a)+", rb"(?:\bx+y)+", rb"(?:a{3}b+)+", rb"(?=a)(?:a+b)+",
              rb"(?!x)a+", rb"(?:a+b)*?", rb"(?:x|xy)+"]


@pytest.mark.parametrize("source", EXPONENTIAL_BYTES)
def test_exponential_byte_regexes_are_detected(source):
    assert deep_search.exponential_regex(source, re.DOTALL), source


@pytest.mark.parametrize("source", SAFE_BYTES)
def test_unambiguous_byte_regexes_are_allowed(source):
    assert not deep_search.exponential_regex(source, re.DOTALL), source


@pytest.mark.skipif(sys.version_info < (3, 11), reason="atomic groups and possessive repeats need Python 3.11")
def test_atomic_and_possessive_repeats_are_allowed():
    for source in (rb"(?>a+)+", rb"(?:a+)++", rb"(?:(?>a+)b)+"):
        assert not deep_search.exponential_regex(source, re.DOTALL), source
    for source in (rb"(?>(a+)+)", rb"(?:(a+)+)++"):  # the danger inside an atomic part still counts
        assert deep_search.exponential_regex(source, re.DOTALL), source


@pytest.mark.parametrize(
    "source, flags, expected",
    [
        (r"(\w+\s?)*", re.IGNORECASE, True),
        (r"(?:\S+\s*)+", 0, True),
        (r"(?:\w+\W?)+", 0, True),
        (r"(?:\w+\s)+", re.IGNORECASE, False),
        (r"(?:\w+, )+", 0, False),
        (r"(?:\d+\s)+", 0, False),
        (r"(?:[^,]+,)+", 0, False),
        (r"(?:[a-z]+\.)+", re.IGNORECASE, False),
        (r"(?:[a-z]+K)+", re.IGNORECASE, True),
        (r"(?:[a-z]+\u212a)+", re.IGNORECASE, True),  # the Kelvin sign matches k when case is ignored
        (r"(?:[a-z]+\u212a)+", 0, False),
        (r"(?:\u0100+\u0101)+", 0, False),
        (r"(?:\u0100+\u0100)+", 0, True),
        (r"(?:[\u0100-\u017f]+s)+", re.IGNORECASE, True),
        (r"(?:[\u0100-\u017f]+\u0180)+", 0, False),
        (r"(?:[\u0100-\u017f]+\u0150)+", 0, True),
        (r"(?:[\u0100-\u017f]+[\u0170-\u0200])+", 0, True),
        (r"(?:[\u0100-\u017f]+[\u0200-\u0300])+", 0, False),
        (r"(?:\d+[\u0660])+", 0, True),  # an Arabic-Indic digit is a \d
        (r"(?:\s+\u0100)+", 0, False),
        (r"(?:[\u0100-\u0200]+\d)+", 0, True),
        (r"(?:\u0100+[^x])+", 0, True),
        (r"(?:[^x]+\u0100)+", 0, True),
        (r"(?:[^x]+y)+", re.IGNORECASE, True),
        (r"(?:[^xy]+[xy])+", re.IGNORECASE, False),
        (r"(?:[^x]+x)+", re.IGNORECASE, False),
        (r"(?:\D+\d)+", 0, False),
        (r"(?:\W+\w)+", 0, False),
        (r"(?:\w+\s)+", re.ASCII, False),
        (r"(?:\u0100+\u0101)+", re.IGNORECASE, True),  # A with macron in both cases
        (r"(?i:(?:k+\u212a)+)", 0, True),
        (r"(?-i:(?:k+\u212a)+)", re.IGNORECASE, False),
    ],
)
def test_exponential_text_regexes(source, flags, expected):
    assert deep_search.exponential_regex(source, flags) is expected, source


def test_exponential_regex_on_unparsable_input_is_not_detected():
    assert deep_search.exponential_regex(b"(", 0) is False


def test_searches_refuse_exponential_regexes(ds, sample):
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "(a+)+b", "kind": "regex"})
    assert result["error"]["code"] == "invalid_input"
    assert result["error"]["message"].startswith("the pattern is invalid: the regular expression has a repeat inside")
    result = ds.dispatch(FIND_MAPPED, {"analysis": {"regions": REGIONS}, "pattern": "(?:\\x90|\\x90\\x90)+\\xe8",
                                       "kind": "regex"})
    assert result["error"]["code"] == "invalid_input" and "repeat inside a repeat" in result["error"]["message"]
    result = find_text(ds, query=r"(\w+\s?)*;", match_mode="regex")
    assert result["error"]["code"] == "invalid_input"
    assert result["error"]["message"].startswith("the query is invalid: the regular expression has a repeat inside")
    # unambiguous nested repeats still search, with the same results as the plugin
    data = ok(ds.dispatch(FIND_BYTES, {"path": sample, "pattern": r"(?:[a-z]+[@.])+org", "kind": "regex"}))
    assert offsets(data) == [0x140]
    assert addresses(ok(find_text(ds, query=r"(?:\w+,\s)+\[", match_mode="regex"))) == ["0x401004", "0x403000"]


def test_parse_pattern_warns_about_an_exponential_regex(ds):
    result = ds.dispatch(PARSE, {"pattern": "(a+)+b", "kind": "regex"})
    ok(result)
    assert any(item.startswith("A search refuses this pattern: the pattern is invalid: the regular expression has a")
               for item in result["warnings"])
    assert not any("refuses" in item for item in ok_warnings(ds.dispatch(PARSE, {"pattern": "a+b", "kind": "regex"})))


def ok_warnings(result):
    ok(result)
    return result["warnings"]


def test_xor_strings_beyond_the_variant_limit_are_refused_before_compiling(ds, sample, core, monkeypatch):
    real_query = core("query")

    class NoCompile:
        @staticmethod
        def SearchQuery(**kwargs):  # noqa: N802 - mirrors the core name
            raise AssertionError("the core must not be asked to build every XOR variant")

    with_stand_in(monkeypatch, core, query=StandIn(real_query, SearchQuery=NoCompile.SearchQuery))
    message = "the pattern is invalid: the text has too many variants to search at once; shorten it or narrow the XOR keys"
    for arguments in (
        {"pattern": "x" * 9000, "variant": "xor"},  # 9000 bytes x 255 keys
        {"pattern": "x" * 4200, "variant": "xor", "encoding": "utf16le"},  # 8400 bytes x 255 keys
        {"pattern": "x" * 4200, "variant": "xor", "encoding": "ascii+utf16le"},
        {"pattern": "x" * 9000, "variant": "xor", "ignore_case": True},
        {"pattern": "\u4e00" + "x" * 4200, "variant": "xor", "encoding": "ascii+utf16le"},  # ascii fails: left out
        {"pattern": "x" * 8300, "variant": "xor", "null_terminated": True, "xor_keys": "0-252"},
    ):
        result = ds.dispatch(FIND_BYTES, dict({"path": sample, "kind": "string"}, **arguments))
        assert result["error"]["code"] == "invalid_input" and result["error"]["message"] == message, arguments


def test_xor_strings_within_the_variant_limit_reach_the_core(ds, sample):
    # within the limit (identical encodings count once, as in the core) the core compiles and searches
    data = ok(ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "x" * 500, "kind": "string", "variant": "xor",
                                       "encoding": "ascii+latin1"}))
    assert data["pattern"]["variant_count"] == 255
    # "x" XOR 0x78 is NUL, and the sample ends with a run of 509 NUL bytes
    assert offsets(data) == [0x203] and data["matches"]["items"][0]["variant"] == "xor 0x78 ascii"
    # options the core rejects are left to the core's precise message
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "x", "kind": "string", "variant": "xor",
                                      "xor_keys": "300"})
    assert "XOR keys" in result["error"]["message"]
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "\u4e00", "kind": "string", "variant": "xor",
                                      "encoding": "ascii", "xor_keys": "1"})
    assert "cannot be encoded" in result["error"]["message"]
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "x", "kind": "string", "variant": "xor",
                                      "encoding": "+"})
    assert "no encoding given" in result["error"]["message"]


def test_pages_are_cut_to_fit_the_response_limit(ds_registry, tmp_path):
    registry = ds_registry()
    small = Registry(deep_search.TOOLS, Config(extension_paths=PLUGIN_ROOTS, allowed_roots=(str(tmp_path),),
                                               include_timing=False, max_response_bytes=64 * 1024))
    lines = [{"address": index, "text": "\u4e00" * 1000 + " needle", "function": 1} for index in range(200)]
    result = small.dispatch(FIND_TEXT, {"analysis": {"lines": lines}, "query": "needle", "limit": 200})
    page = ok(result)["matches"]
    assert page["total"] == 200 and 0 < page["returned"] < 200 and page["truncated"] is True
    assert page["next_offset"] == page["offset"] + page["returned"]
    assert result["meta"]["truncated"] is True
    assert any(f"continue with offset={page['next_offset']}" in item for item in result["warnings"])
    rest = ok(small.dispatch(FIND_TEXT, {"analysis": {"lines": lines}, "query": "needle", "limit": 200,
                                         "offset": page["next_offset"]}))["matches"]
    assert rest["items"][0]["address"] == hex(page["next_offset"])
    groups = "".join("(.)" for _ in range(16))
    path = write(tmp_path, "groups.bin", bytes(range(256)) * 64)
    result = small.dispatch(FIND_BYTES, {"path": path, "pattern": groups, "kind": "regex", "limit": 1000})
    page = ok(result)["matches"]
    assert page["returned"] < 1000 and page["truncated"] is True and page["next_offset"] == page["returned"]
    # the default page of the default limits fits without cutting
    assert ok(registry.dispatch(FIND_TEXT, {"analysis": {"lines": lines}, "query": "needle"}))["matches"]["returned"] == 100


def test_page_budget_leaves_room_for_the_echoed_query(ds_registry, tmp_path):
    # control characters JSON-escape to 6 bytes each: the echoed 4096-character query alone is about 24 KiB,
    # which must come off the page's share instead of pushing the result over the 64 KiB limit
    ds_registry()  # skips when the plugin checkout is missing
    small = Registry(deep_search.TOOLS, Config(extension_paths=PLUGIN_ROOTS, allowed_roots=(str(tmp_path),),
                                               include_timing=False, max_response_bytes=64 * 1024))
    query = "\x01" * deep_search.MAX_QUERY_CHARS
    lines = [{"address": index, "text": query, "function": 1} for index in range(20)]
    result = small.dispatch(FIND_TEXT, {"analysis": {"lines": lines}, "query": query, "limit": 20})
    data = ok(result)
    assert data["query"]["text"] == query and data["complete"] is True
    page = data["matches"]
    assert page["total"] == 20 and 0 < page["returned"] < 20 and page["truncated"] is True
    assert page["next_offset"] == page["returned"]
    assert any(f"continue with offset={page['next_offset']}" in item for item in result["warnings"])
    # the same holds for a long echoed canonical pattern and many echoed region ranges
    regions = [{"address": hex(0xFFFF_0000_0000_0000 + index * 0x1000), "data_hex": "01" * 16} for index in range(256)]
    pattern = "".join("(.)" for _ in range(16))
    result = small.dispatch(FIND_MAPPED, {"analysis": {"regions": regions}, "pattern": pattern, "kind": "regex",
                                          "limit": 1000})
    page = ok(result)["matches"]
    assert page["returned"] < page["total"] and page["truncated"] is True


# ---------------------------------------------------------------------------
# bounded regex engine calls: the step model, block sizes and line limits
# ---------------------------------------------------------------------------

def steps(source, length, flags=re.DOTALL, overlapping=False):
    return deep_search.regex_step_estimate(source, flags, length, overlapping)


def growth(source, flags=re.DOTALL, overlapping=False):
    """How the per-start work grows when the text after a start doubles: about 1 (constant), 2 (linear), 4 ..."""
    return steps(source, 8192, flags, overlapping) / steps(source, 4096, flags, overlapping)


@pytest.mark.parametrize("source", [rb"MZ.{58}PE", rb"\x00{16,}", rb"(?:GET|POST)+", rb"https?://[\x21-\x7e]+",
                                    rb"(?:[0-9a-f]{2})+", rb"(?:a{2}){2}", rb"\x4d\x5a[\x00-\xff]{2}", rb"x(?:ab|cd)+",
                                    rb"x[a-z]+\d*", rb"[A-Za-z0-9+/]{20,}={0,2}"])
def test_constant_work_per_start(source):
    # (a repeat followed only by parts that cannot fail ends the match, as the last repeat does)
    assert growth(source) < 1.01, source


@pytest.mark.parametrize("source", [rb"[\x20-\x7e]{8,}\x00", rb".*X", rb"[a-z]+@", rb"(?:[a-z]+[@.])+org",
                                    rb"(\d+\.){3}\d+", rb"(?P<user>[a-z]+)@([a-z]+)\.org", rb"(?:[^,]+,)+",
                                    rb"MZ.*?This program", rb"(?=.*X)a", rb"x(?:[^,]+,)*", rb"(.)\1{8,}",
                                    rb"(a)?(?(1)b+|c)x", rb"x[a-z]+\d*;"])
def test_linear_work_per_start(source):
    assert 1.5 < growth(source) < 2.5, source


@pytest.mark.parametrize("source", [rb"a.*.*X", rb"(?:(?=.*X)a)+b", rb"(\w+)\1x", rb"(?:x|.*)(?:y|.*)z"])
def test_super_linear_work_per_start(source):
    assert growth(source) > 3, source


def test_step_model_details():
    # a repeat followed by a character it cannot match keeps one surviving way, through optional repeats and
    # anchors too
    assert growth(rb"\w+\s*=\w+;") < 2.5 and growth(rb"[a-z]+\b@[a-z]+\b#") < 2.5
    assert growth(rb"[a-z]+(?:x|y)[a-z]+z") > 3  # the branch is not looked through: kept conservative
    # the last repeat of a non-overlapping search is skipped once it matches; an overlapping search rescans it
    assert growth(rb"x[a-z]+") < 1.01 and 1.5 < growth(rb"x[a-z]+", overlapping=True) < 2.5
    # a backreference compares at most what its group can capture
    assert steps(rb"(ab)\1", 1 << 20) < 64
    # options that cannot start alike count once, others add up (the parser itself folds ab|ac into a[bc])
    assert steps(rb"(?:ab|cd)x.*y", 4096) < steps(rb"(?:a[a-z]|[a-z]a)x.*y", 4096)
    # nested fixed repeats stay linear; an ambiguous repeated body is exponential
    assert growth(rb"(?:(?:(?:a{2}){2}){2})+x") < 2.5
    assert steps(rb"(a|ab)+c", 4096) == deep_search._STEP_CAP
    assert steps(b"(", 4096) == deep_search._STEP_CAP  # unparsable: assumed too costly


def call_growth(source, flags=re.DOTALL):
    """How the work of one engine call grows when its view doubles: about 2 (linear) or 4 (quadratic)."""
    counter = deep_search._StepCounter(source, flags)
    return counter.call(1 << 16, 1 << 16) / counter.call(1 << 15, 1 << 15)


def amortized(source, flags=0):
    """Indexes (among the top-level repeats) of the repeats whose reading all starts share."""
    tree = deep_search._RE_PARSER.parse(source, flags)
    icase = bool(tree.state.flags & re.IGNORECASE)
    found = deep_search._amortized_repeats(tree.data, icase, isinstance(source, bytes))
    repeats = [av for op, av, _local in deep_search._flatten(tree.data, icase)
               if op is deep_search._op("MAX_REPEAT") or op is deep_search._op("MIN_REPEAT")]
    return [index for index, av in enumerate(repeats) if id(av) in found]


@pytest.mark.parametrize("source", [rb"call\s+\w+", rb"push\s+ebp\s+mov\s+ebp,\s*esp", rb"(?i)password\s*[:=]\s*\S+",
                                    rb"\x00\x00[^\x00]+\x00", rb"mov\s+\w+,\s*\[\w+\+0x[0-9a-f]+\]", rb"\bcall\b\s+x",
                                    rb"a\s+?b", rb";\s*\w+,", rb"x{2}\s+y"])
def test_runs_after_a_mandatory_character_are_read_once_per_call(source):
    # the runs of different starts cannot overlap, so a whole engine call stays linear in what it sees
    assert call_growth(source) < 2.5, source


@pytest.mark.parametrize("source", [rb"[a-z]+\.dll", rb"\s+call", rb"\w+@\w+\.com", rb"\d+\.\d+\.\d+\.\d+",
                                    rb"[\x20-\x7e]{8,}\x00", rb"a\s*\s*b", rb"a[ab]+c", rb"(?:call|jmp)\s+\w+;",
                                    rb"a(?=b)\s+c"])
def test_runs_any_start_can_begin_stay_quadratic(source):
    assert call_growth(source) > 3, source


def test_which_repeats_share_their_reading():
    assert amortized(rb"call\s+\w+") == [0, 1]  # \w+ begins right after a space: the last one of the run
    assert amortized(rb"(?i)password\s*[:=]\s*\S+") == [0, 1]  # \S+ may follow ':' (an empty run): not shared
    assert amortized(rb"mov\s+\w+,\s*\[\w+\+0x[0-9a-f]+\]") == [0, 1, 2, 3, 4]
    assert amortized(rb";\s*\w+,") == [0, 1]  # before \w+: a space, or ';' when there is none
    assert amortized(rb"a\s*\w+;") == [0]  # ... but 'a' when there is none, which \w can match
    assert amortized(rb"a\s*\s") == []  # what follows can continue the run
    assert amortized(rb"\s+call") == []  # nothing mandatory before the run
    assert amortized(rb"a{2}\s+b{0}\w+;") == [1, 3]  # fixed counts of one character keep the known places
    assert amortized("café\\s+x") == [0] and amortized("(?i)k\\w+;") == []  # str patterns, case folding


def test_a_shared_repeat_must_occur_once():
    tree = deep_search._RE_PARSER.parse(rb"a\s+b", 0)
    items = list(tree.data)
    repeat = items[1]
    branch = (deep_search._op("BRANCH"), (None, [[repeat], [(deep_search._op("LITERAL"), 99)]]))
    # reading the run (1) and failing back over it before the literal b (1) per character in view
    assert deep_search._amortized_repeats(items, False, True) == {id(repeat[1]): 2}
    assert deep_search._amortized_repeats(items + [branch], False, True) == {}
    # every kind of nested part is searched for another occurrence
    nested = {
        "assert": (deep_search._op("ASSERT"), (1, [repeat])),
        "groupref_exists": (deep_search._op("GROUPREF_EXISTS"), (1, [repeat], None)),
        "subpattern": (deep_search._op("BRANCH"), (None, [[(deep_search._op("SUBPATTERN"), (1, 0, 0, [repeat]))]])),
        "repeat": (deep_search._op("BRANCH"), (None, [[(deep_search._op("MAX_REPEAT"), (0, 2, [repeat]))]])),
    }
    if deep_search._op("ATOMIC_GROUP") is not None:  # Python 3.11+
        nested["atomic"] = (deep_search._op("BRANCH"), (None, [[(deep_search._op("ATOMIC_GROUP"), [repeat])]]))
    for name, part in nested.items():
        assert deep_search._amortized_repeats(items + [part], False, True) == {}, name
    # real expressions with such parts after a shared repeat keep it
    assert amortized(rb"(a)\s+b(?=c)(?(1)d|e)") == [0]


def test_failing_back_costs_more_before_anything_but_a_plain_literal(monkeypatch):
    parse = deep_search._RE_PARSER.parse

    def costs(source, flags=0):
        tree = parse(source, flags)
        return deep_search._backtrack_costs(tree.data, bool(tree.state.flags & re.IGNORECASE))

    expensive = deep_search.BACKTRACK_COST
    assert costs(rb"\w*X") == [1, expensive]  # the engine jumps to the next X; nothing follows the X
    assert costs(rb"\w*\s") == [expensive, expensive]  # before a class: a full attempt per position
    assert costs(rb"\w*(X)") == [expensive, expensive]  # a group boundary comes first
    assert costs(rb"(\w*)X") == [expensive, expensive]
    assert costs(rb"(?i)\w*X") == [expensive, expensive]  # a case-insensitive letter is no plain literal
    assert costs(rb"(?:\w*)X") == [1, expensive]  # a group that records nothing leaves no boundary
    # ``\w*\s`` rescans a run of letters from each letter, and each of its failing attempts costs six steps
    weighted = deep_search._StepCounter(rb"\w*\s", re.DOTALL).call(4096, 4096)
    monkeypatch.setattr(deep_search, "BACKTRACK_COST", 1)
    assert weighted > 3 * deep_search._StepCounter(rb"\w*\s", re.DOTALL).call(4096, 4096)
    monkeypatch.undo()
    # the shared reading of a repeat before a class costs that much per character too
    tree = parse(rb"call\s+\w+", 0)
    shared = deep_search._amortized_repeats(tree.data, False, True)
    assert sorted(shared.values()) == [1, 1 + expensive]  # \s+ fails back before \w; \w+ ends the expression


def test_scan_and_line_limits_of_linear_expressions(core):
    default = (deep_search.DEFAULT_CHUNK_SIZE, deep_search.DEFAULT_UNBOUNDED_OVERLAP)
    for source in (r"call\s+\w+", r"push\s+ebp\s+mov\s+ebp,\s*esp", r"[A-Za-z0-9+/]{20,}={0,2}",
                   r"(?i)password\s*[:=]\s*\S+", r"\x00\x00[^\x00]+\x00"):
        assert deep_search.regex_scan_limits(compiled(core, source)) == default, source
    block, overlap = deep_search.regex_scan_limits(compiled(core, r"[a-z]+\.dll"))
    assert block == overlap < deep_search.DEFAULT_UNBOUNDED_OVERLAP
    assert deep_search.regex_line_limit(r"mov\s+\w+,\s*\[\w+\+0x[0-9a-f]+\]", re.IGNORECASE, 65536) == 65536
    assert deep_search.regex_line_limit(r"\w+\(.*\)", 0, 65536) < 65536


def test_step_model_gives_up_on_huge_expressions(monkeypatch):
    monkeypatch.setattr(deep_search, "_MAX_MODEL_EVALUATIONS", 3)
    assert steps(rb"(?:a+b)(?:c+d)(?:e+f)(?:g+h)", 64) == deep_search._STEP_CAP


@pytest.mark.skipif(sys.version_info < (3, 11), reason="atomic groups and possessive repeats need Python 3.11")
def test_step_model_atomic_and_possessive_parts():
    assert growth(rb"(?>[a-z]+)@") < 2.5 and growth(rb"[a-z]++@") < 2.5
    assert growth(rb"(?:(?=.*x)a)++y") > 3  # a possessive repeat still pays for what its iterations read
    assert growth(rb"(?:(?>(?=.*x)a)b)+c") > 3  # a lookahead inside an atomic part of a repeated body


def test_leading_anchors_make_one_start():
    parsed = deep_search._RE_PARSER.parse
    assert deep_search._leading_anchor(parsed(r"^a.*b", 0).data, 0)
    assert deep_search._leading_anchor(parsed(r"\Aa", 0).data, 0)
    assert deep_search._leading_anchor(parsed(r"(?:^a|^b)c", 0).data, 0)
    assert not deep_search._leading_anchor(parsed(r"^a", re.MULTILINE).data, re.MULTILINE)
    assert not deep_search._leading_anchor(parsed(r"(?:^a|b)", 0).data, 0)
    assert not deep_search._leading_anchor(parsed(r"(?:)", 0).data, 0)
    assert not deep_search._leading_anchor(parsed(r"a$", 0).data, 0)


def compiled(core, pattern, kind="regex", **options):
    return core("query").SearchQuery(kind=kind, text=pattern, scope="raw", **options).compile()


def test_scan_limits(core):
    default = (deep_search.DEFAULT_CHUNK_SIZE, deep_search.DEFAULT_UNBOUNDED_OVERLAP)
    assert deep_search.regex_scan_limits(compiled(core, "4D 5A", kind="hex")) == default
    assert deep_search.regex_scan_limits(compiled(core, "4D 5A [0-65535] 50 45", kind="yara_hex")) == default
    assert deep_search.regex_scan_limits(compiled(core, r"MZ.{58}PE")) == default
    block, overlap = deep_search.regex_scan_limits(compiled(core, r"[\x20-\x7e]{8,}\x00"))
    assert deep_search.MIN_SCAN_BLOCK <= block == overlap < deep_search.DEFAULT_UNBOUNDED_OVERLAP
    block, overlap = deep_search.regex_scan_limits(compiled(core, r"[\x20-\x7e]{8,4096}\x00"))  # windowed
    assert 4096 < block < deep_search.DEFAULT_CHUNK_SIZE and overlap == deep_search.DEFAULT_UNBOUNDED_OVERLAP
    block, _ = deep_search.regex_scan_limits(compiled(core, r"^[a-z]+@"))  # anchored: one start per call
    assert block == deep_search.DEFAULT_CHUNK_SIZE
    end_sensitive = compiled(core, r"[a-z]{1,64}x$")  # a maximum length, but not windowed: it may see the end
    assert end_sensitive.max_length == 65 and not end_sensitive.windowed
    block, overlap = deep_search.regex_scan_limits(end_sensitive)
    assert 1 << 16 <= block <= deep_search.DEFAULT_CHUNK_SIZE and overlap == deep_search.DEFAULT_UNBOUNDED_OVERLAP
    for pattern in (r"a.*.*X", r"x.{0,60000}y", r"(?:(?=.*X)a)+b"):
        with pytest.raises(deep_search.InputError, match="too costly to search"):
            deep_search.regex_scan_limits(compiled(core, pattern))
    with pytest.raises(deep_search.InputError, match="use kind yara_hex"):
        deep_search.regex_scan_limits(compiled(core, r"\x41.{0,65535}?\x42"))


def test_scan_limits_of_a_maximum_beyond_the_overlap_limit():
    # the core caps the overlap of a longer maximum at MAX_OVERLAP (this core reports no maximum beyond it, a
    # later one might): what that whole overlap costs is what counts
    def pattern(source):
        return types.SimpleNamespace(kind="regex", plan=None, regex=re.compile(source, re.DOTALL), lookbehind=1024,
                                     lookahead=1024, max_length=20_000_002, windowed=True, overlapping=False)

    assert deep_search.regex_scan_limits(pattern(rb"x[a-z]{0,20000000}"))[0] == deep_search.DEFAULT_CHUNK_SIZE
    with pytest.raises(deep_search.InputError, match="too costly to search"):
        deep_search.regex_scan_limits(pattern(rb"x[a-z]{0,20000000}y"))


def test_line_limits():
    assert deep_search.regex_line_limit(r"mov\s{1,8}eax", re.IGNORECASE, 65536) == 65536
    limited = deep_search.regex_line_limit(r"[a-z]+\d", re.IGNORECASE, 65536)
    assert deep_search.MIN_LINE_SEARCH <= limited < 65536
    assert deep_search.regex_line_limit(r"^[a-z]+\d", re.IGNORECASE, 65536) == 65536  # anchored: one start
    assert deep_search.MIN_LINE_SEARCH <= deep_search.regex_line_limit(r"^\s*if\s*\(.*\)\s*\{$", 0, 65536)
    assert deep_search.MIN_LINE_SEARCH <= deep_search.regex_line_limit(r"(\w+)\s*=\s*\1", 0, 65536) < limited
    with pytest.raises(deep_search.InputError, match="the query is invalid: the regular expression is too costly"):
        deep_search.regex_line_limit(r".*a.*b.*c", re.IGNORECASE, 65536)


def test_searches_use_bounded_blocks(ds, core, tmp_path, monkeypatch):
    real = core("scanner")
    seen = []

    def scan(read, segments, pattern, **kwargs):
        seen.append((kwargs["chunk_size"], kwargs["unbounded_overlap"]))
        return real.scan(read, segments, pattern, **kwargs)

    with_stand_in(monkeypatch, core, scanner=StandIn(real, scan=scan))
    data = b"a" * 50_000 + b" user@example.org " + b"b" * 50_000
    path = write(tmp_path, "run.bin", data)
    result = ds.dispatch(FIND_BYTES, {"path": path, "pattern": r"[a-z]+@[a-z]+\.org", "kind": "regex"})
    assert offsets(ok(result)) == [50_001]  # found although the scan used small blocks
    chunk, overlap = seen[-1]
    assert chunk == overlap < deep_search.DEFAULT_UNBOUNDED_OVERLAP
    assert any("blocks are smaller than usual" in item for item in result["warnings"])
    ok(ds.dispatch(FIND_MAPPED, {"analysis": {"regions": REGIONS}, "pattern": r"[\x00-\xff]+\xc3", "kind": "regex"}))
    assert seen[-1][0] < deep_search.DEFAULT_CHUNK_SIZE
    ok(ds.dispatch(FIND_BYTES, {"path": path, "pattern": "61 61 61"}))
    assert seen[-1] == (deep_search.DEFAULT_CHUNK_SIZE, deep_search.DEFAULT_UNBOUNDED_OVERLAP)


def test_searches_refuse_regexes_too_costly_to_bound(ds, sample):
    result = ds.dispatch(FIND_BYTES, {"path": sample, "pattern": "a.*.*X", "kind": "regex"})
    assert result["error"]["code"] == "invalid_input"
    assert result["error"]["message"].startswith("the pattern is invalid: the regular expression is too costly")
    result = ds.dispatch(FIND_MAPPED, {"analysis": {"regions": REGIONS}, "pattern": ".*.*\\xc3", "kind": "regex"})
    assert result["error"]["code"] == "invalid_input" and "too costly" in result["error"]["message"]
    result = find_text(ds, query=r".*a.*b.*c", match_mode="regex")
    assert result["error"]["code"] == "invalid_input" and "too costly" in result["error"]["message"]
    warned = ds.dispatch(PARSE, {"pattern": "a.*.*X", "kind": "regex"})
    assert any(item.startswith("A search refuses this pattern: the pattern is invalid: the regular expression is too "
                               "costly") for item in ok_warnings(warned))


def test_find_text_searches_the_start_of_lines_too_long_for_a_costly_regex(ds):
    limit = deep_search.regex_line_limit(r"[a-z]+\d", re.IGNORECASE, deep_search.MAX_LINE_CHARS)
    lines = [{"address": 1, "text": "x" * (limit - 2) + "y1"},  # the match lies inside the searched start
             {"address": 2, "text": "x" * limit + "y1"},  # the match lies beyond it
             {"address": 3, "text": "short z9"}]
    result = find_text(ds, query=r"[a-z]+\d", match_mode="regex", analysis={"lines": lines})
    assert addresses(ok(result)) == ["0x1", "0x3"] and result["meta"]["truncated"] is True
    assert any(f"1 line(s) are longer than {limit} characters" in item for item in result["warnings"])
    plain = find_text(ds, query="y1", analysis={"lines": lines})  # substring search: whole lines, no cut
    assert addresses(ok(plain)) == ["0x1", "0x2"] and plain["meta"]["truncated"] is False


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1; never on CI)
# ---------------------------------------------------------------------------

def _windows_binary(name):
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", name)
    if sys.platform != "win32" or not os.path.isfile(path):
        pytest.skip(f"{name} is not available on this machine")
    return os.path.realpath(path)


@realbin.requires_real_binaries
def test_real_notepad(ds_registry):
    path = _windows_binary("notepad.exe")
    registry = ds_registry(os.path.dirname(path))
    data = ok(registry.dispatch(FIND_BYTES, {"path": path, "pattern": "4D 5A 90 00"}))
    assert data["file"]["format"] == "pe" and offsets(data)[0] == 0
    signature = ok(registry.dispatch(FIND_BYTES, {"path": path, "pattern": "{ 50 45 00 00 64 86 }", "kind": "yara_hex"}))
    assert signature["matches"]["total"] == 1  # a clean x64 PE: one PE signature with machine AMD64
    stub = ok(registry.dispatch(FIND_BYTES, {"path": path, "pattern": "This program cannot be run in DOS mode",
                                             "kind": "string"}))
    assert offsets(stub) and offsets(stub)[0] < 0x100
    for negative in ("UPX!", "Go build ID", "\u00ffGo buildinf:"):
        found = ok(registry.dispatch(FIND_BYTES, {"path": path, "pattern": negative, "kind": "string",
                                                  "encoding": "latin1"}))
        assert found["matches"]["total"] == 0, negative  # not packed with UPX, not a Go binary
    dlls = ok(registry.dispatch(FIND_BYTES, {"path": path, "pattern": r"(?P<dll>[A-Za-z0-9_\-]{3,32})\.dll",
                                             "kind": "regex", "ignore_case": True}))
    assert dlls["matches"]["total"] > 0 and dlls["matches"]["items"][0]["groups"][0]["name"] == "dll"


@realbin.requires_real_binaries
def test_real_system_binaries_are_searchable(ds_registry):
    found = realbin.system_binaries()
    if not found:
        pytest.skip("no system binaries on this machine")
    registry = ds_registry(*sorted({os.path.dirname(path) for path in found}))
    for path in found:
        data = ok(registry.dispatch(FIND_BYTES, {"path": path, "pattern": "00 00 00 00", "max_results": 10}))
        assert data["file"]["size"] > 0 and data["matches"]["total"] >= 1
