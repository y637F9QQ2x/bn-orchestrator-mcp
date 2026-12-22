"""string-decoder adapter tests (need a string-decoder checkout: see the ``registry_for`` fixture).

Every input is built here: XOR/RC4/base64-encoded strings, small files holding them at known file offsets,
string tables, and Binary Ninja-shaped call-site data (call sites with constant arguments plus memory blocks)
for the bn_analysis tool.  System binaries are read only behind BN_ORCH_REAL_BINARIES.

The registry is built from this adapter's tools alone (``Registry(adapter.TOOLS, config)``), so the tests do
not depend on which other adapters exist.
"""

from __future__ import annotations

import base64
import json
import os
import time
import weakref
from types import SimpleNamespace

import pytest
from conftest import FIXTURES_DIR, PLUGIN_ROOTS, REPO_ROOT, REQUIRE_PLUGINS, TINY_PE
from realbin import requires_real_binaries

from bn_orchestrator import plugins
from bn_orchestrator.adapters import string_decoder as adapter
from bn_orchestrator.adapters.base import BN_ANALYSIS, NONE, RAW_BYTES, StrictValidator, ToolSpec
from bn_orchestrator.config import Config
from bn_orchestrator.manifest import validate_fragment
from bn_orchestrator.registry import Registry

DECODE_BYTES = "string-decoder.decode_bytes"
DECODE_AT = "string-decoder.decode_at"
DECODE_TABLE = "string-decoder.decode_table"
FIND_KEYS = "string-decoder.find_keys"
FIND_KEYS_AT = "string-decoder.find_keys_at"
CALL_SITES = "string-decoder.decode_call_sites"
PARSE = "string-decoder.parse_recipe"
LIST_STEPS = "string-decoder.list_steps"
EXPECTED = {DECODE_BYTES: NONE, DECODE_AT: RAW_BYTES, DECODE_TABLE: RAW_BYTES, FIND_KEYS: NONE,
            FIND_KEYS_AT: RAW_BYTES, CALL_SITES: BN_ANALYSIS, PARSE: NONE, LIST_STEPS: NONE}

KEY = 0x5A
URL = b"http://example.com/login"
REG = b"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
AGENT = b"Mozilla/5.0 (Windows NT 10.0; Win64; x64)"


def xor(data: bytes, key: int = KEY) -> bytes:
    return bytes(value ^ key for value in data)


def rc4(key: bytes, data: bytes) -> bytes:
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 0xFF
        state[i], state[j] = state[j], state[i]
    i = j = 0
    out = bytearray()
    for value in data:
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
        out.append(value ^ state[(state[i] + state[j]) & 0xFF])
    return bytes(out)


@pytest.fixture
def registry_for(tmp_path):
    """``registry_for(**config)`` -> a registry of this adapter's tools with the plugin core available."""

    def build(**overrides) -> Registry:
        manager = plugins.PluginManager(PLUGIN_ROOTS)
        if manager.package_dir(adapter.PLUGIN_ID) is None:
            message = "plugin checkout not found: string-decoder (set BN_EXTENSIONS_PATH)"
            if REQUIRE_PLUGINS:
                pytest.fail(message)
            pytest.skip(message)
        plugins.configure(PLUGIN_ROOTS)
        settings = dict(allowed_roots=(FIXTURES_DIR, str(tmp_path)), include_timing=False)
        settings.update(overrides)
        return Registry(list(adapter.TOOLS), Config(**settings))

    return build


@pytest.fixture
def run(registry_for):
    registry = registry_for()
    return registry.dispatch


def write(tmp_path, name: str, content: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(content)
    return str(path)


def core(module: str):
    return plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, module)


def ok(result):
    assert result["ok"] is True, result["error"]
    return result["data"]


def error(result, code: str) -> str:
    assert result["ok"] is False, result["data"]
    assert result["error"]["code"] == code, result["error"]
    return result["error"]["message"]


# ---------------------------------------------------------------------------
# tool specifications and the manifest
# ---------------------------------------------------------------------------

def test_tool_specs_are_valid_and_match_the_manifest():
    assert {spec.name: spec.requirement for spec in adapter.TOOLS} == EXPECTED
    for spec in adapter.TOOLS:
        assert isinstance(spec, ToolSpec) and spec.plugin == adapter.PLUGIN_ID
        StrictValidator.check_schema(spec.input_schema)
        StrictValidator.check_schema(spec.data_schema)
        assert spec.data_schema["type"] == "object" and spec.data_schema["required"]
        assert len(spec.name) <= 40 and spec.title[0].isupper()
        assert bool(spec.bn_sources) == (spec.requirement == BN_ANALYSIS)
    with open(os.path.join(REPO_ROOT, "bn_orchestrator", "manifest", "string-decoder.json"), "rb") as handle:
        raw = handle.read()
    assert b"\r" not in raw and raw.endswith(b"\n")
    fragment = validate_fragment(json.loads(raw.decode("utf-8")), "string-decoder.json")
    listed = {(tool["name"], tool["requirement"], tuple(tool["bn_sources"])) for tool in fragment["tools"]}
    assert listed == {(spec.name, spec.requirement, spec.bn_sources) for spec in adapter.TOOLS}
    assert fragment["source"] == {"repo": "y637F9QQ2x/string-decoder", "ref": "1.0.4"}


def test_mirrored_constants_agree_with_the_core(registry_for):
    registry_for()
    extract, bruteforce, recipe, pipeline, refs = (core(name) for name in
                                                    ("extract", "bruteforce", "recipe", "pipeline", "refs"))
    assert adapter.TERMINATORS == extract.TERMINATORS and adapter.LAYOUTS == extract.LAYOUTS
    assert adapter.LENGTH_UNITS == extract.LENGTH_UNITS and adapter.MAX_STRING_BYTES == extract.MAX_STRING_BYTES
    assert adapter.MAX_LENGTH_DELTA == extract.MAX_LENGTH_DELTA
    assert adapter.FAMILIES == bruteforce.FAMILIES and adapter.AGGREGATES == bruteforce.AGGREGATES
    assert adapter.MAX_BRUTE_BYTES == bruteforce.MAX_INPUT_BYTES and adapter.MAX_KEY_LENGTH == bruteforce.MAX_KEY_LENGTH
    assert adapter.MAX_TOP <= bruteforce.MAX_TOP and adapter.MAX_SAMPLES <= bruteforce.MAX_SAMPLES
    assert adapter.MAX_RECIPE_CHARS == recipe.MAX_RECIPE_CHARS and adapter.MAX_STEPS == pipeline.MAX_STEPS
    assert adapter.MAX_REF_BYTES == refs.MAX_REF_BYTES and adapter.MAX_ARGUMENTS == refs.MAX_ARGUMENT + 1
    assert adapter.MAX_TABLE_BYTES == 1 << 20


def test_every_tool_answers_plugin_unavailable_without_the_plugin(tmp_path):
    registry = Registry(list(adapter.TOOLS), Config(allowed_roots=(FIXTURES_DIR,), include_timing=False))
    calls = {
        DECODE_BYTES: {"data_hex": "41", "recipe": "not"},
        DECODE_AT: {"path": TINY_PE, "file_offset": 0, "recipe": "not"},
        DECODE_TABLE: {"path": TINY_PE, "file_offset": 0, "length": 16, "recipe": "not"},
        FIND_KEYS: {"samples_hex": ["41"]},
        FIND_KEYS_AT: {"path": TINY_PE, "file_offset": 0},
        CALL_SITES: {"analysis": {"call_sites": []}, "recipe": "not"},
        PARSE: {"recipe": "not"},
        LIST_STEPS: {},
    }
    assert set(calls) == set(EXPECTED)
    for name, arguments in calls.items():
        result = registry.dispatch(name, arguments)
        assert result["error"]["code"] == "plugin_unavailable", (name, result["error"])


# ---------------------------------------------------------------------------
# decode_bytes
# ---------------------------------------------------------------------------

def test_decode_bytes_happy_path(run):
    data = ok(run(DECODE_BYTES, {"data_hex": xor(URL + b"\x00garbage").hex(), "recipe": "xor_single(0x5a)"}))
    assert data["recipe"] == "xor_single(key=0x5a)" and data["steps"] == 1
    assert data["terminator"] == "auto" and data["threshold"] == 0.5
    result = data["result"]
    assert result["ok"] is True and result["error"] is None
    assert result["text"] == URL.decode() and result["encoding"] == "ascii" and result["plausible"] is True
    assert result["terminator_width"] == 1 and result["encoded_length"] == len(URL) + 1
    assert result["output"] == {"hex": URL.hex(), "size": len(URL), "truncated": False}
    assert result["source"]["size"] == len(URL) + 8


def test_decode_bytes_chained_recipe_and_options(run):
    secret = rc4(b"secret", AGENT)
    encoded = base64.b64encode(secret).hex()
    data = ok(run(DECODE_BYTES, {"data_hex": encoded, "recipe": 'base64_decode | rc4(key="secret")',
                                 "terminator": "none", "threshold": 0.99}))
    assert data["result"]["text"] == AGENT.decode() and data["threshold"] == 0.99
    assert data["result"]["plausible"] is False  # below the strict threshold
    assert data["result"]["encoded_length"] == len(base64.b64encode(secret))  # the recipe changes the length


def test_decode_bytes_clips_long_text(run):
    plain = b"A long plaintext line of words. " * 64
    data = ok(run(DECODE_BYTES, {"data_hex": xor(plain).hex(), "recipe": "xor_single(0x5a)"}))
    assert data["result"]["text_truncated"] is True and len(data["result"]["text"]) == adapter.MAX_TEXT_CHARS
    assert data["result"]["output"]["size"] == len(plain) and data["result"]["output"]["truncated"] is True


def test_decode_bytes_rejects_empty_input(run):
    assert "data_hex is empty" in error(run(DECODE_BYTES, {"data_hex": "", "recipe": "not"}), "invalid_input")


@pytest.mark.parametrize("recipe, fragment", [
    ("xor_single(0x5a", "the recipe is invalid"),
    ("no_such_step", "unknown step"),
    ("xor_single(key=$arg1)", "uses $arg1"),
    ("rc4(key=@0x401000:16)", "@0x401000:16"),
])
def test_decode_bytes_rejects_bad_recipes(run, recipe, fragment):
    assert fragment in error(run(DECODE_BYTES, {"data_hex": "41", "recipe": recipe}), "invalid_input")


def test_decode_bytes_reports_a_recipe_that_does_not_fit_the_data(run):
    result = run(DECODE_BYTES, {"data_hex": "0011223344", "recipe": "aes_ecb_decrypt(key=hex:" + "00" * 16 + ")"})
    assert "the recipe failed on the 5 bytes given" in error(result, "invalid_input")
    assert result["error"]["details"]["source"] == {"hex": "0011223344", "size": 5, "truncated": False}


def test_decode_bytes_garbage_is_decoded_but_implausible(run):
    data = ok(run(DECODE_BYTES, {"data_hex": bytes(range(200, 256)).hex(), "recipe": "not"}))
    assert data["result"]["plausible"] is False and data["result"]["score"] < 0.5


def test_schema_rejects_malformed_arguments(run):
    assert "$.data_hex" in error(run(DECODE_BYTES, {"data_hex": "abc", "recipe": "not"}), "invalid_input")
    assert "$.terminator" in error(run(DECODE_BYTES, {"data_hex": "41", "recipe": "not", "terminator": "x"}),
                                   "invalid_input")


# ---------------------------------------------------------------------------
# decode_at
# ---------------------------------------------------------------------------

def strings_file() -> bytes:
    """A small file: junk, an XOR-encrypted C string at 16, a prefix8 string at 64, a fixed string at 128."""
    blob = bytearray(b"\xcc" * 16)
    blob += xor(URL) + b"\x00"
    blob += b"\xcc" * (64 - len(blob))
    blob += bytes([len(REG)]) + xor(REG)
    blob += b"\xcc" * (128 - len(blob))
    blob += xor(AGENT)
    return bytes(blob)


def test_decode_at_c_string(run, tmp_path):
    path = write(tmp_path, "strings.bin", strings_file())
    result = run(DECODE_AT, {"path": path, "file_offset": 16, "recipe": "xor_single(0x5a)"})
    data = ok(result)
    assert data["string"] == {"file_offset": 16, "data_offset": 16, "length": len(URL), "consumed": len(URL) + 1,
                              "complete": True}
    assert data["result"]["text"] == URL.decode() and data["layout"] == "cstring"
    assert result["meta"]["inputs"][0]["name"] == "strings.bin" and result["meta"]["inputs"][0]["format"] == "raw"


def test_decode_at_prefix_and_fixed_layouts(run, tmp_path):
    path = write(tmp_path, "strings.bin", strings_file())
    prefixed = ok(run(DECODE_AT, {"path": path, "file_offset": 64, "layout": "prefix8", "recipe": "xor_single(0x5a)"}))
    assert prefixed["string"]["data_offset"] == 65 and prefixed["result"]["text"] == REG.decode()
    fixed = ok(run(DECODE_AT, {"path": path, "file_offset": 128, "layout": "fixed", "length": len(AGENT),
                               "recipe": "xor_single(0x5a)", "terminator": "nul"}))
    assert fixed["result"]["text"] == AGENT.decode() and fixed["terminator"] == "nul"


def test_decode_at_utf16_layout_uses_the_wide_terminator(run, tmp_path):
    wide = "C:\\Users\\Public\\run.exe".encode("utf-16le")
    path = write(tmp_path, "wide.bin", xor(wide) + b"\x00\x00" + b"tail")
    data = ok(run(DECODE_AT, {"path": path, "file_offset": 0, "layout": "wstring", "recipe": "xor_single(0x5a)"}))
    assert data["terminator"] == "wnul" and data["result"]["encoding"] == "utf-16le"
    assert data["result"]["text"] == "C:\\Users\\Public\\run.exe"


def test_decode_at_works_on_any_file_format(run, tmp_path):
    elf = b"\x7fELF" + bytes(12) + xor(URL) + b"\x00"
    data = ok(run(DECODE_AT, {"path": write(tmp_path, "x.elf", elf), "file_offset": 16, "recipe": "xor_single(0x5a)"}))
    assert data["result"]["text"] == URL.decode()


def test_decode_at_warns_about_unterminated_strings(run, tmp_path):
    path = write(tmp_path, "tail.bin", xor(URL))  # the file ends before a NUL byte
    result = run(DECODE_AT, {"path": path, "file_offset": 0, "recipe": "xor_single(0x5a)"})
    assert ok(result)["string"]["complete"] is False
    assert any("ends before the string's terminator" in item for item in result["warnings"])
    assert any("may be truncated" in item for item in ok(result)["result"]["warnings"])
    long_path = write(tmp_path, "long.bin", xor(URL) + b"\x00")
    result = run(DECODE_AT, {"path": long_path, "file_offset": 0, "max_length": 4, "recipe": "xor_single(0x5a)"})
    assert ok(result)["result"]["text"] == "http"
    assert any("no terminator within 4 bytes" in item for item in result["warnings"])


def test_decode_at_empty_string_is_reported(run, tmp_path):
    result = run(DECODE_AT, {"path": write(tmp_path, "zero.bin", b"\x00abc"), "file_offset": 0, "recipe": "not"})
    assert ok(result)["result"]["text"] == "" and any("is empty" in item for item in result["warnings"])


def test_decode_at_input_errors(run, tmp_path):
    path = write(tmp_path, "strings.bin", strings_file())
    size = len(strings_file())
    assert "fixed layout needs `length`" in error(
        run(DECODE_AT, {"path": path, "file_offset": 0, "layout": "fixed", "recipe": "not"}), "invalid_input")
    assert f"past the end of strings.bin ({size} bytes)" in error(
        run(DECODE_AT, {"path": path, "file_offset": size, "recipe": "not"}), "invalid_input")
    assert "leaves no room" in error(
        run(DECODE_AT, {"path": path, "file_offset": 2, "layout": "delphi", "recipe": "not"}), "invalid_input")
    assert "uses $arg0" in error(run(DECODE_AT, {"path": path, "file_offset": 0, "recipe": "xor_single($arg0)"}),
                                 "invalid_input")


def test_decode_at_truncated_input(run, tmp_path):
    path = write(tmp_path, "short.bin", xor(URL[:10]))
    message = error(run(DECODE_AT, {"path": path, "file_offset": 0, "layout": "fixed", "length": 64,
                                    "recipe": "xor_single(0x5a)"}), "invalid_input")
    assert "no fixed string at file offset 0 of short.bin" in message and "needs 64 bytes, only 10" in message
    prefixed = write(tmp_path, "prefix.bin", b"\x40" + xor(URL[:8]))
    assert "runs past the end of the data" in error(
        run(DECODE_AT, {"path": prefixed, "file_offset": 0, "layout": "prefix8", "recipe": "not"}), "invalid_input")


def test_decode_at_garbage_input(run, tmp_path):
    garbage = write(tmp_path, "garbage.bin", bytes((index * 151 + 7) & 0xFF for index in range(512)))
    assert "larger than the maximum" in error(
        run(DECODE_AT, {"path": garbage, "file_offset": 3, "layout": "prefix32be", "recipe": "not"}), "invalid_input")
    failing = run(DECODE_AT, {"path": garbage, "file_offset": 0, "layout": "fixed", "length": 7,
                              "recipe": "aes_ecb_decrypt(key=hex:" + "11" * 16 + ")"})
    assert "the recipe failed on the 7 bytes at file offset 0" in error(failing, "invalid_input")


def test_decode_at_empty_file(run, tmp_path):
    result = run(DECODE_AT, {"path": write(tmp_path, "empty.bin", b""), "file_offset": 0, "recipe": "not"})
    assert "empty.bin is empty" in error(result, "unsupported_binary")


# ---------------------------------------------------------------------------
# decode_table
# ---------------------------------------------------------------------------

def table_blob() -> bytes:
    """Encrypted strings separated by plain NUL bytes (the key never produces a NUL from text)."""
    return b"".join(xor(item) + b"\x00" for item in (URL, REG, AGENT)) + b"\x00\x00"


def test_decode_table_nul_separated(run, tmp_path):
    blob = b"\xcc" * 8 + table_blob()
    path = write(tmp_path, "table.bin", blob)
    data = ok(run(DECODE_TABLE, {"path": path, "file_offset": 8, "length": len(blob) - 8,
                                 "recipe": "xor_single(0x5a)"}))
    assert data["counts"] == {"total": 3, "decoded": 3, "failed": 0, "plausible": 3}
    items = data["entries"]["items"]
    assert [item["text"] for item in items] == [URL.decode(), REG.decode(), AGENT.decode()]
    assert [item["file_offset"] for item in items] == [8, 8 + len(URL) + 1, 8 + len(URL) + len(REG) + 2]
    assert data["region"] == {"file_offset": 8, "length": len(blob) - 8} and data["kind"] == "nul"


def test_decode_table_encrypted_separators(run, tmp_path):
    plain = URL + b"\x00" + REG + b"\x00" + AGENT
    path = write(tmp_path, "blob.bin", xor(plain))
    data = ok(run(DECODE_TABLE, {"path": path, "file_offset": 0, "length": len(plain), "kind": "nul_decoded",
                                 "recipe": "xor_single(0x5a)"}))
    items = data["entries"]["items"]
    assert [item["text"] for item in items] == [URL.decode(), REG.decode(), AGENT.decode()]
    assert items[0]["terminator_width"] == 1 and items[-1]["terminator_width"] == 0
    assert items[1]["file_offset"] == len(URL) + 1


def test_decode_table_wide_and_stride_kinds(run, tmp_path):
    wide = "alpha".encode("utf-16le") + b"\x00\x00" + "beta".encode("utf-16le") + b"\x00\x00"
    path = write(tmp_path, "wide.bin", wide)
    data = ok(run(DECODE_TABLE, {"path": path, "file_offset": 0, "length": len(wide), "kind": "wnul", "recipe": ""}))
    assert [item["text"] for item in data["entries"]["items"]] == ["alpha", "beta"]
    records = b"".join(xor(word.ljust(8, b"\x00")) for word in (b"kernel32", b"advapi", b"user32"))
    path = write(tmp_path, "records.bin", records + b"\x01\x02")  # a partial last record is dropped
    data = ok(run(DECODE_TABLE, {"path": path, "file_offset": 0, "length": len(records) + 2, "kind": "stride",
                                 "stride": 8, "recipe": "xor_single(0x5a)"}))
    assert [item["text"] for item in data["entries"]["items"]] == ["kernel32", "advapi", "user32"]


def test_decode_table_pages_and_filters(run, tmp_path):
    blob = table_blob() + b"\x90\x91\x92\x93\x94\x95\x00"  # one more entry that decodes to junk
    path = write(tmp_path, "table.bin", blob)
    arguments = {"path": path, "file_offset": 0, "length": len(blob), "recipe": "xor_single(0x5a)"}
    result = run(DECODE_TABLE, dict(arguments, limit=1))
    page = ok(result)["entries"]
    assert page["returned"] == 1 and page["total"] == 4 and page["next_offset"] == 1
    assert result["meta"]["truncated"] is True
    filtered = ok(run(DECODE_TABLE, dict(arguments, plausible_only=True)))
    assert filtered["counts"]["total"] == 4 and filtered["counts"]["plausible"] == 3
    assert filtered["entries"]["total"] == 3


def test_decode_table_reports_failed_entries(run, tmp_path):
    blob = b"\x01" * 16 + b"\x00" + b"\x02" * 5 + b"\x00"
    path = write(tmp_path, "aes.bin", blob)
    data = ok(run(DECODE_TABLE, {"path": path, "file_offset": 0, "length": len(blob),
                                 "recipe": "aes_ecb_decrypt(key=hex:" + "00" * 16 + ")"}))
    assert data["counts"]["total"] == 2 and data["counts"]["failed"] == 1
    failed = data["entries"]["items"][1]
    assert failed["ok"] is False and failed["text"] is None and failed["encoding"] is None and failed["error"]


def test_decode_table_region_past_the_end_is_clamped(run, tmp_path):
    path = write(tmp_path, "table.bin", table_blob())
    result = run(DECODE_TABLE, {"path": path, "file_offset": 0, "length": 4096, "recipe": "xor_single(0x5a)"})
    assert ok(result)["region"]["length"] == len(table_blob())
    assert any("only" in item and "of 4096 bytes" in item for item in result["warnings"])


def test_decode_table_input_errors(run, tmp_path):
    path = write(tmp_path, "table.bin", table_blob())
    base = {"path": path, "file_offset": 0, "length": 16, "recipe": "xor_single(0x5a)"}
    assert "needs `stride`" in error(run(DECODE_TABLE, dict(base, kind="stride")), "invalid_input")
    assert "past the end" in error(run(DECODE_TABLE, dict(base, file_offset=4096)), "invalid_input")
    assert "byte-wise recipe" in error(run(DECODE_TABLE, dict(base, kind="nul_decoded", recipe="base64_decode")),
                                       "invalid_input")
    failing = dict(base, kind="nul_decoded", recipe='dsl(program="b = b / (i - 2)")')
    assert "the recipe failed on the 16-byte region" in error(run(DECODE_TABLE, failing), "invalid_input")
    assert "is empty" in error(run(DECODE_TABLE, dict(base, path=write(tmp_path, "e.bin", b""))), "unsupported_binary")


def test_decode_table_empty_region_warns(run, tmp_path):
    path = write(tmp_path, "zeros.bin", bytes(64))
    result = run(DECODE_TABLE, {"path": path, "file_offset": 0, "length": 64, "recipe": "xor_single(0x5a)"})
    assert ok(result)["counts"]["total"] == 0
    assert any("no strings" in item for item in result["warnings"])


def test_decode_table_too_many_entries_is_a_limit(run, tmp_path):
    path = write(tmp_path, "many.bin", b"a\x00" * (1 << 19))
    result = run(DECODE_TABLE, {"path": path, "file_offset": 0, "length": 1 << 20, "recipe": "not"})
    assert "too many strings" in error(result, "limit_exceeded")


# ---------------------------------------------------------------------------
# find_keys / find_keys_at
# ---------------------------------------------------------------------------

def test_find_keys_single_string(run):
    data = ok(run(FIND_KEYS, {"samples_hex": [xor(URL + b"\x00").hex()], "top": 3}))
    best = data["candidates"][0]
    assert best["rank"] == 1 and best["recipe"] == "xor_single(key=0x5a)" and best["family"] == "xor_single"
    assert best["text"] == URL.decode() and best["steps"] == [{"name": "xor_single", "key": 0x5A}]
    assert best["outputs_total"] == 1 and best["outputs"][0]["text"] == URL.decode()
    assert data["strings"] == 1 and data["exhaustive"] is True and data["key_lengths"] is None
    assert data["families"] == list(core_default_families()) and len(data["candidates"]) <= 3


def core_default_families():
    return ("xor_single", "add_sub", "rol_byte", "not", "xor_index")


def test_find_keys_scores_several_strings_together(run):
    samples = [xor(item + b"\x00", 0x33).hex() for item in (URL, REG, AGENT)]
    data = ok(run(FIND_KEYS, {"samples_hex": samples, "aggregate": "min", "families": ["xor_single"]}))
    best = data["candidates"][0]
    assert best["recipe"] == "xor_single(key=0x33)" and best["outputs_total"] == 3
    assert [item["text"] for item in best["outputs"]] == [URL.decode(), REG.decode(), AGENT.decode()]


def test_find_keys_repeating_xor_with_key_length_hints(run):
    key = b"k3y!"
    plain = (b"The quick brown fox jumps over the lazy dog while the configuration file is loaded "
             b"from the user profile directory and parsed line by line.")
    sample = bytes(value ^ key[index % len(key)] for index, value in enumerate(plain))
    data = ok(run(FIND_KEYS, {"samples_hex": [sample.hex()], "families": ["xor_multi"], "max_key_length": 8,
                              "crib_hex": b"The quick".hex(), "crib_offset": 0}))
    assert data["candidates"][0]["recipe"] == "xor_multi(key=\"k3y!\")"
    assert data["candidates"][0]["text"] == plain.decode()
    hints = data["key_lengths"]
    assert hints and hints[0]["length"] in (4, 8) and all(item["length"] <= 8 for item in hints)


def test_find_keys_with_pre_and_post_recipes(run):
    sample = base64.b64encode(xor(AGENT, 0x21)).hex()
    data = ok(run(FIND_KEYS, {"samples_hex": [sample], "pre_recipe": "base64_decode", "post_recipe": "  ",
                              "families": ["xor_single", "xor_multi"]}))
    assert data["candidates"][0]["recipe"] == "base64_decode | xor_single(key=0x21)"
    assert data["key_lengths"] is None  # not estimated on pre-processed data


def test_find_keys_input_errors(run):
    assert "every string in samples_hex is empty" in error(run(FIND_KEYS, {"samples_hex": ["", ""]}), "invalid_input")
    assert "pre_recipe is invalid" in error(run(FIND_KEYS, {"samples_hex": ["41"], "pre_recipe": "nope("}),
                                            "invalid_input")
    assert "post_recipe uses $arg2" in error(run(FIND_KEYS, {"samples_hex": ["41"], "post_recipe": "xor_single($arg2)"}),
                                             "invalid_input")
    rejected = run(FIND_KEYS, {"samples_hex": ["21", "22"], "pre_recipe": "aes_ecb_decrypt(key=hex:" + "00" * 16 + ")"})
    assert "the key search rejected its input" in error(rejected, "invalid_input")


def test_find_keys_total_size_is_a_limit(run):
    chunk = ("41" * (600 * 1024))
    assert "at most 1048576 bytes" in error(run(FIND_KEYS, {"samples_hex": [chunk, chunk]}), "limit_exceeded")


def test_find_keys_garbage_has_no_candidates(run):
    junk = bytes((index * 97 + 13) & 0xFF for index in range(64)).hex()
    result = run(FIND_KEYS, {"samples_hex": [junk], "families": ["not"]})
    assert ok(result)["candidates"] == []
    assert any("no key of the searched families" in item for item in result["warnings"])


def test_find_keys_at_locates_the_string(run, tmp_path):
    path = write(tmp_path, "strings.bin", strings_file())
    result = run(FIND_KEYS_AT, {"path": path, "file_offset": 64, "layout": "prefix8", "top": 2})
    data = ok(result)
    assert data["string"]["data_offset"] == 65 and data["string"]["length"] == len(REG)
    assert data["candidates"][0]["recipe"] == "xor_single(key=0x5a)"
    assert data["candidates"][0]["text"] == REG.decode()


def test_find_keys_at_errors_and_warnings(run, tmp_path):
    nul = write(tmp_path, "zero.bin", b"\x00\x01\x02")
    assert "is empty; there is nothing" in error(run(FIND_KEYS_AT, {"path": nul, "file_offset": 0}), "invalid_input")
    tail = write(tmp_path, "tail.bin", xor(URL))
    result = run(FIND_KEYS_AT, {"path": tail, "file_offset": 0, "families": ["xor_single"]})
    assert ok(result)["candidates"][0]["text"] == URL.decode()
    assert any("ends before the string's terminator" in item for item in result["warnings"])
    assert "is empty" in error(run(FIND_KEYS_AT, {"path": write(tmp_path, "e.bin", b""), "file_offset": 0}),
                               "unsupported_binary")


class StandIn:
    """The real core modules, with one attribute replaced (to reach defensive branches deterministically)."""

    def __init__(self, real, **replacements):
        self._real = real
        self.__dict__.update(replacements)

    def __getattr__(self, name):
        return getattr(self._real, name)


def stand_in(monkeypatch, module: str, **replacements):
    real_import = plugins.import_core

    def fake(plugin_id, pkg, name=""):
        loaded = real_import(plugin_id, pkg, name)
        return StandIn(loaded, **replacements) if name == module else loaded

    monkeypatch.setattr(plugins, "import_core", fake)


class _ShiftedTime:
    """The ``time`` module with a monotonic clock that can jump ahead (``offset`` seconds)."""

    def __init__(self):
        self.offset = 0.0

    def monotonic(self):
        return _REAL_TIME.monotonic() + self.offset

    def __getattr__(self, name):
        return getattr(_REAL_TIME, name)


_REAL_TIME = time


@pytest.fixture
def shifted_clock(monkeypatch):
    """Let a stand-in move the server's clock past the call's deadline while it runs, so a time-limit test does
    not depend on how long argument checks and core imports take on a loaded machine."""
    from bn_orchestrator import registry as registry_module
    from bn_orchestrator.adapters import base as base_module

    clock = _ShiftedTime()
    for module in (base_module, registry_module):
        monkeypatch.setattr(module, "time", clock)
    return clock


def test_find_keys_time_limit_returns_partial_candidates(registry_for, monkeypatch, shifted_clock):
    registry = registry_for()
    calls = []

    def brute_force(data, families, *, should_cancel, **kwargs):
        shifted_clock.offset = 3600.0  # the time runs out while the search runs
        while not should_cancel():
            time.sleep(0.01)  # pragma: no cover - the deadline has already passed
        calls.append(data)
        return []

    stand_in(monkeypatch, "bruteforce", brute_force=brute_force)
    result = registry.dispatch(FIND_KEYS, {"samples_hex": ["4142"]}, deadline=time.monotonic() + 30)
    data = ok(result)
    assert calls == [b"AB"] and data["exhaustive"] is False and result["meta"]["truncated"] is True
    assert any("time limit" in item for item in result["warnings"])


def test_decode_table_cancellation_becomes_a_timeout(registry_for, monkeypatch, tmp_path):
    registry = registry_for()
    real_engine = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "engine")

    def slow(*args, **kwargs):
        time.sleep(0.05)
        return real_engine.decode_bytes(*args, **kwargs)

    stand_in(monkeypatch, "engine", decode_bytes=slow)
    path = write(tmp_path, "many.bin", b"ab\x00" * 200)
    result = registry.dispatch(DECODE_TABLE, {"path": path, "file_offset": 0, "length": 600, "recipe": "not"},
                               deadline=time.monotonic() + 0.5)
    assert result["error"]["code"] == "timeout"


# ---------------------------------------------------------------------------
# decode_call_sites (bn_analysis)
# ---------------------------------------------------------------------------

STR1, STR2, STR3 = 0x140005000, 0x140005040, 0x140005080
KEYS = 0x140006000
RC4_KEY = b"0123456789abcdef"


def bn_memory() -> list:
    """Bytes as bn_bytes_at returns them, at virtual addresses of a 64-bit image."""
    strings = bytearray(0xC0)
    strings[0x00:0x00 + len(URL) + 1] = xor(URL + b"\x00", 0x11)
    strings[0x40:0x40 + len(REG) + 1] = xor(REG + b"\x00", 0x22)
    strings[0x80:0x80 + len(AGENT)] = xor(AGENT, 0x33)
    return [{"address": hex(STR1), "data_hex": bytes(strings).hex()}]


def bn_sites() -> list:
    """bn_callers of decrypt(char *s, int key, int len) with the constants get_il shows for each call."""
    return [
        {"address": "0x140001010", "function": "0x140001000", "arguments": [hex(STR1), 0x11, None]},
        {"address": "0x140001020", "function": "0x140001000", "arguments": [str(STR2), "0x22", None]},
        {"address": "0x140001030", "function": "0x140001000", "arguments": [STR3, 0x33, len(AGENT)]},
        {"address": "0x140001040", "arguments": [None, 0x44, None]},  # the pointer is computed at run time
        {"address": "0x140001050", "arguments": [hex(0x140009000), 0x55, None]},  # outside the supplied memory
    ]


def call_sites(run, **arguments):
    arguments.setdefault("analysis", {"call_sites": bn_sites(), "memory": bn_memory()})
    arguments.setdefault("recipe", "xor_single(key=$arg1)")
    return run(CALL_SITES, arguments)


def test_decode_call_sites_resolves_arguments_per_call(run):
    result = call_sites(run)
    data = ok(result)
    assert data["counts"] == {"total": 5, "decoded": 3, "failed": 2, "plausible": 3}
    items = data["results"]["items"]
    assert [item["text"] for item in items[:3]] == [URL.decode(), REG.decode(), AGENT.decode()]
    assert items[0]["call_site"] == "0x140001010" and items[0]["function"] == "0x140001000"
    assert items[0]["string_address"] == hex(STR1) and items[0]["data_address"] == hex(STR1)
    assert items[3]["function"] is None and items[3]["string_address"] is None
    assert "argument 0 is not a constant at 0x140001040" in items[3]["error"]
    assert "no bytes at 0x140009000 in the supplied memory" in items[4]["error"]
    assert result["meta"]["analysis_source"] == "caller_supplied"
    assert any("2 of 5 call site(s) could not be decoded" in item for item in result["warnings"])


def test_decode_call_sites_length_argument_makes_fixed_strings(run):
    data = ok(call_sites(run, length_index=2))
    items = data["results"]["items"]
    assert items[2]["text"] == AGENT.decode() and items[2]["source"]["size"] == len(AGENT)
    assert "length argument 2 is not a constant at 0x140001010" in items[0]["error"]
    wide = ok(call_sites(run, length_index=2, length_unit=2, length_delta=-len(AGENT)))
    assert wide["results"]["items"][2]["source"]["size"] == len(AGENT)
    too_long = ok(call_sites(run, length_index=2, max_length=8))
    assert "outside 1..8" in too_long["results"]["items"][2]["error"]
    shown = ok(call_sites(run, length_index=2, length_delta=5000))
    assert f"{len(AGENT)} ({len(AGENT) + 5000} bytes)" in shown["results"]["items"][2]["error"]


def test_decode_call_sites_memory_key_reference(run):
    plain = b"cmd.exe /c whoami\x00"
    memory = [{"address": hex(STR1), "data_hex": rc4(RC4_KEY, plain).hex()},
              {"address": hex(KEYS), "data_hex": RC4_KEY.hex()}]
    sites = [{"address": "0x140001010", "arguments": [hex(STR1), 0, hex(KEYS), 16]},
             {"address": "0x140001020", "arguments": [hex(STR1), 0, hex(KEYS), 70000]},
             {"address": "0x140001030", "arguments": [hex(STR1), 0, hex(KEYS + 8), 16]},
             {"address": "0x140001040", "arguments": [hex(STR1), 0, None, 16]}]
    data = ok(call_sites(run, analysis={"call_sites": sites, "memory": memory}, recipe="rc4(key=@$arg2:$arg3)"))
    items = data["results"]["items"]
    assert items[0]["text"] == "cmd.exe /c whoami" and data["recipe"] == "rc4(key=@$arg2:$arg3)"
    assert "length 70000 is outside 1..65536" in items[1]["error"]
    assert "only 8 of 16 bytes at 0x140006008 are in the supplied memory" in items[2]["error"]
    assert "the address argument $arg2 is not a constant at this call" in items[3]["error"]
    fixed_address = ok(call_sites(run, analysis={"call_sites": sites[:1], "memory": memory},
                                  recipe=f"rc4(key=@{hex(KEYS)}:16)"))
    assert fixed_address["results"]["items"][0]["text"] == "cmd.exe /c whoami"


def test_decode_call_sites_sharing_a_key_decode_alike(run):
    memory = [{"address": hex(STR1), "data_hex": xor(URL + b"\x00", 0x11).hex()},
              {"address": hex(STR2), "data_hex": xor(REG + b"\x00", 0x11).hex()}]
    sites = [{"address": "0x1", "arguments": [hex(STR1), 0x11]}, {"address": "0x2", "arguments": [hex(STR2), 0x11]}]
    data = ok(call_sites(run, analysis={"call_sites": sites, "memory": memory}))
    assert [item["text"] for item in data["results"]["items"]] == [URL.decode(), REG.decode()]


def test_decode_call_sites_indirect_records(run):
    table, string = 0x406000, 0x405080  # a 32-bit big-endian image
    record = string.to_bytes(4, "big") + len(AGENT).to_bytes(4, "big")
    memory = [{"address": hex(string), "data_hex": (xor(AGENT, 0x33) + b"\x00").hex()},
              {"address": hex(table), "data_hex": record.hex()}]
    analysis = {"call_sites": [{"address": "0x401010", "arguments": [hex(table), 0x33]}], "memory": memory,
                "address_size": 4, "endianness": "big"}
    pointer = ok(call_sites(run, analysis=analysis, indirect="pointer"))
    item = pointer["results"]["items"][0]
    assert item["string_address"] == hex(string) and item["text"] == AGENT.decode()
    with_length = ok(call_sites(run, analysis=analysis, indirect="ptr_len", layout="fixed"))
    assert with_length["results"]["items"][0]["text"] == AGENT.decode()
    assert with_length["results"]["items"][0]["source"]["size"] == len(AGENT)
    short = dict(analysis, memory=[{"address": hex(table), "data_hex": record[:4].hex()}])
    assert "no length after the pointer at 0x406000" in ok(call_sites(run, analysis=short, indirect="ptr_len"))[
        "results"]["items"][0]["error"]
    missing = dict(analysis, memory=[])
    assert "no pointer at 0x406000 in the supplied memory" in ok(call_sites(run, analysis=missing, indirect="pointer"))[
        "results"]["items"][0]["error"]


def test_decode_call_sites_adjacent_blocks_and_truncation(run):
    encrypted = xor(URL + b"\x00", 0x11)
    memory = [{"address": hex(STR1 + 10), "data_hex": encrypted[10:].hex()},
              {"address": hex(STR1), "data_hex": encrypted[:10].hex()},
              {"address": "0x10", "data_hex": ""}]
    sites = [{"address": "0x1", "arguments": [hex(STR1), 0x11]}]
    joined = ok(call_sites(run, analysis={"call_sites": sites, "memory": memory}))
    assert joined["results"]["items"][0]["text"] == URL.decode()
    cut = ok(call_sites(run, analysis={"call_sites": sites, "memory": memory[1:2]}))
    item = cut["results"]["items"][0]
    assert item["text"] == URL[:10].decode() and any("the supplied memory ends 10 bytes after" in note
                                                     for note in item["warnings"])
    capped = ok(call_sites(run, analysis={"call_sites": sites, "memory": memory}, max_length=4))
    assert any("no terminator within 4 bytes" in note for note in capped["results"]["items"][0]["warnings"])


def test_decode_call_sites_layout_errors_per_site(run):
    memory = [{"address": "0x2000", "data_hex": "ff" + "41" * 4}, {"address": "0x0", "data_hex": "0000"}]
    sites = [{"address": "0x1", "arguments": ["0x2000"]}, {"address": "0x2", "arguments": ["0x2"]}]
    data = ok(call_sites(run, analysis={"call_sites": sites, "memory": memory}, recipe="not", layout="prefix8"))
    assert "runs past the end of the data" in data["results"]["items"][0]["error"]
    before = ok(call_sites(run, analysis={"call_sites": sites, "memory": memory}, recipe="not",
                           layout="prefix32le_before"))
    assert "no bytes at 0x0 in the supplied memory" in before["results"]["items"][1]["error"]
    assert "$arg5 is not a constant" in ok(call_sites(run, analysis={"call_sites": sites[:1], "memory": memory},
                                                       recipe="xor_single($arg5)"))["results"]["items"][0]["error"]


def test_decode_call_sites_pages_and_filters(run):
    result = call_sites(run, limit=2, offset=1)
    page = ok(result)["results"]
    assert page["returned"] == 2 and page["offset"] == 1 and page["next_offset"] == 3
    assert result["meta"]["truncated"] is True
    plausible = ok(call_sites(run, plausible_only=True))
    assert plausible["results"]["total"] == 3 and plausible["counts"]["total"] == 5


def test_decode_call_sites_masks_arguments_to_the_address_size(run):
    memory = [{"address": "0x5000", "data_hex": xor(URL + b"\x00", 0x11).hex()}]
    sites = [{"address": "0x1", "arguments": ["0xffffffff00005000", 0x11]}]
    data = ok(call_sites(run, analysis={"call_sites": sites, "memory": memory, "address_size": 4}))
    assert data["results"]["items"][0]["text"] == URL.decode()
    assert data["results"]["items"][0]["string_address"] == "0x5000"


def test_decode_call_sites_input_errors(run):
    overlapping = [{"address": "0x1000", "data_hex": "00" * 16}, {"address": "0x1008", "data_hex": "00"}]
    message = error(call_sites(run, analysis={"call_sites": [], "memory": overlapping}), "invalid_input")
    assert "analysis.memory[0] and analysis.memory[1] overlap at 0x1008" in message
    huge = {"call_sites": [{"address": "99999999999999999999", "arguments": []}]}
    assert "analysis.call_sites[0].address" in error(call_sites(run, analysis=huge), "invalid_input")
    assert "fixed layout needs `length`" in error(call_sites(run, layout="fixed"), "invalid_input")
    assert "the recipe is invalid" in error(call_sites(run, recipe="xor_single("), "invalid_input")
    undeclared = {"call_sites": [], "functions": []}
    assert "$.analysis" in error(call_sites(run, analysis=undeclared), "invalid_input")


def test_decode_call_sites_negative_constants_wrap_to_the_address_size(run):
    """MLIL shows a key such as -0x22 as a negative constant; the plugin masks it to the address size."""
    memory = [{"address": "0x50", "data_hex": xor(URL + bytes(1), 0xDE).hex()}]
    sites = [{"address": "0x1", "arguments": ["0x50", "-0x22"]}, {"address": "0x2", "arguments": [0x50, -34]},
             {"address": "0x3", "arguments": [-0x100000000 + 0x50, 0xDE]}]
    small = ok(call_sites(run, analysis={"call_sites": sites[:2], "memory": memory, "address_size": 1}))
    assert [item["text"] for item in small["results"]["items"]] == [URL.decode()] * 2  # -0x22 is 0xde at 8 bits
    wide = ok(call_sites(run, analysis={"call_sites": sites, "memory": memory, "address_size": 4}))
    items = wide["results"]["items"]
    assert items[0]["ok"] is False and items[1]["ok"] is False  # 0xffffffde is no single-byte key
    assert items[2]["text"] == URL.decode() and items[2]["string_address"] == "0x50"
    assert "$.analysis" in error(call_sites(run, analysis={"call_sites": [
        {"address": "0x1", "arguments": [-(1 << 63) - 1]}]}), "invalid_input")
    assert "$.analysis" in error(call_sites(run, analysis={"call_sites": [
        {"address": "0x1", "arguments": ["--1"]}]}), "invalid_input")
    assert "below -2**63" in error(call_sites(run, analysis={"call_sites": [
        {"address": "0x1", "arguments": ["-0xffffffffffffffff"]}]}), "invalid_input")


def test_constant_parsing():
    assert adapter._constant("-0x22", "a") == -0x22 and adapter._constant(" -5 ", "a") == -5
    assert adapter._constant(-(1 << 63), "a") == -(1 << 63) and adapter._constant("0x10", "a") == 16
    assert adapter._constant("-0", "a") == 0
    with pytest.raises(adapter.InputError):
        adapter._constant(-(1 << 63) - 1, "a")
    with pytest.raises(adapter.InputError):
        adapter._constant(True, "a")


def test_decode_call_sites_identical_sites_decode_once(registry_for, monkeypatch):
    registry = registry_for()
    real_engine = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "engine")
    calls = []

    def counting(*args, **kwargs):
        calls.append(kwargs.get("address"))
        return real_engine.decode_bytes(*args, **kwargs)

    stand_in(monkeypatch, "engine", decode_bytes=counting)
    memory = [{"address": hex(STR1), "data_hex": xor(URL + b"\x00", 0x11).hex()},
              {"address": hex(STR2), "data_hex": xor(REG + b"\x00", 0x11).hex()}]
    sites = [{"address": hex(0x1000 + index), "arguments": [hex(STR1 if index % 3 else STR2), 0x11]}
             for index in range(300)]
    data = ok(registry.dispatch(CALL_SITES, {"analysis": {"call_sites": sites, "memory": memory},
                                             "recipe": "xor_single(key=$arg1)", "limit": 500}))
    assert data["counts"] == {"total": 300, "decoded": 300, "failed": 0, "plausible": 300}
    texts = [item["text"] for item in data["results"]["items"]]
    assert texts[0] == REG.decode() and texts[1] == URL.decode() and texts[3] == REG.decode()
    assert [item["call_site"] for item in data["results"]["items"][:2]] == ["0x1000", "0x1001"]
    assert sorted(calls) == sorted([STR1, STR2])  # two distinct strings: two decodes
    monkeypatch.setattr(adapter, "MAX_SITE_OUTCOMES", 1)  # only the first string is remembered
    calls.clear()
    capped = ok(registry.dispatch(CALL_SITES, {"analysis": {"call_sites": sites[:6], "memory": memory},
                                               "recipe": "xor_single(key=$arg1)"}))
    assert [item["text"] for item in capped["results"]["items"]] == [REG.decode(), URL.decode(), URL.decode()] * 2
    assert calls.count(STR2) == 1 and calls.count(STR1) == 4


def test_decode_call_sites_keep_no_decoded_bytes_between_sites(registry_for, monkeypatch):
    """Each site's core outcome (its encoded bytes and full decoded output, up to max_length each) is dropped once
    it is curated: thousands of sites pointing into one large block must not hold all of them at once."""
    registry = registry_for()
    real_engine = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "engine")
    produced, alive = [], []

    def tracking(*args, **kwargs):
        alive.append(sum(1 for ref in produced if ref() is not None))
        outcome = real_engine.decode_bytes(*args, **kwargs)
        produced.append(weakref.ref(outcome))
        return outcome

    stand_in(monkeypatch, "engine", decode_bytes=tracking)
    block = 0x1000
    memory = [{"address": hex(block), "data_hex": "41" * 4096}]
    sites = [{"address": hex(0x10 + index), "arguments": [hex(block + index)]} for index in range(32)]
    data = ok(registry.dispatch(CALL_SITES, {"analysis": {"call_sites": sites, "memory": memory},
                                             "recipe": "xor_single(0x41)", "max_length": 4096, "terminator": "nul",
                                             "limit": 500}))
    assert data["counts"]["total"] == 32 and data["results"]["returned"] == 32
    assert [item["source"]["size"] for item in data["results"]["items"][:2]] == [4096, 4095]
    assert len(produced) == 32 and max(alive) == 0  # no earlier site's outcome outlives its curation


def test_decode_call_sites_remembered_keys_are_bounded(registry_for, monkeypatch):
    """Resolved @ADDRESS:LENGTH key bytes are remembered only within MAX_REMEMBERED_BYTES; past it every site is
    decoded afresh, with the same results."""
    registry = registry_for()
    real_engine = plugins.import_core(adapter.PLUGIN_ID, adapter.PACKAGE, "engine")
    calls = []

    def counting(*args, **kwargs):
        calls.append(kwargs.get("address"))
        return real_engine.decode_bytes(*args, **kwargs)

    stand_in(monkeypatch, "engine", decode_bytes=counting)
    plain = b"cmd.exe /c whoami\x00"
    memory = [{"address": hex(STR1), "data_hex": rc4(RC4_KEY, plain).hex()},
              {"address": hex(KEYS), "data_hex": RC4_KEY.hex()}]
    sites = [{"address": hex(0x1000 + index), "arguments": [hex(STR1), 0, hex(KEYS), 16]} for index in range(4)]
    arguments = {"analysis": {"call_sites": sites, "memory": memory}, "recipe": "rc4(key=@$arg2:$arg3)"}
    data = ok(registry.dispatch(CALL_SITES, arguments))
    assert [item["text"] for item in data["results"]["items"]] == ["cmd.exe /c whoami"] * 4
    assert calls == [STR1]  # one key, one string: decoded once
    monkeypatch.setattr(adapter, "MAX_REMEMBERED_BYTES", 0)
    calls.clear()
    capped = ok(registry.dispatch(CALL_SITES, arguments))
    assert [item["text"] for item in capped["results"]["items"]] == ["cmd.exe /c whoami"] * 4
    assert calls == [STR1] * 4


def test_decode_call_sites_memory_size_is_a_limit(run, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_MEMORY_BYTES", 64)
    blocks = [{"address": hex(0x1000 + 0x100 * index), "data_hex": "00" * 40} for index in range(2)]
    result = call_sites(run, analysis={"call_sites": [], "memory": blocks})
    assert "more than 64 bytes (at analysis.memory[1])" in error(result, "limit_exceeded")


def test_pages_are_cut_to_the_response_limit(registry_for, tmp_path):
    """Entries whose text escapes to six JSON bytes per character would overflow a 500-entry page."""
    registry = registry_for(max_response_bytes=64 * 1024)
    noisy = b"\x00\x1f" * 1024  # decodes to control characters, the worst case for JSON size
    path = write(tmp_path, "noisy.bin", noisy * 64)
    result = registry.dispatch(DECODE_TABLE, {"path": path, "file_offset": 0, "length": len(noisy) * 64,
                                              "kind": "stride", "stride": len(noisy), "recipe": "",
                                              "terminator": "none", "limit": 500})
    page = ok(result)["entries"]
    assert page["total"] == 64 and 1 <= page["returned"] < 64 and page["truncated"] is True
    assert page["next_offset"] == page["returned"] and result["meta"]["truncated"] is True
    assert any("fit the response size limit" in item for item in result["warnings"])
    assert any(f"offset={page['returned']}" in item for item in result["warnings"])
    sites = [{"address": hex(0x10 + index), "arguments": ["0x5000"]} for index in range(64)]
    result = registry.dispatch(CALL_SITES, {"analysis": {"call_sites": sites, "memory": [
        {"address": "0x5000", "data_hex": noisy.hex()}]}, "recipe": "", "layout": "fixed", "length": len(noisy),
        "terminator": "none", "limit": 500})
    page = ok(result)["results"]
    assert 1 <= page["returned"] < 64 and page["next_offset"] == page["returned"]
    following = ok(registry.dispatch(CALL_SITES, {"analysis": {"call_sites": sites, "memory": [
        {"address": "0x5000", "data_hex": noisy.hex()}]}, "recipe": "", "layout": "fixed", "length": len(noisy),
        "terminator": "none", "limit": 500, "offset": page["next_offset"]}))["results"]
    assert following["offset"] == page["returned"] and following["returned"] >= 1


def test_find_keys_candidates_are_cut_to_the_response_limit(registry_for):
    registry = registry_for(max_response_bytes=64 * 1024)
    samples = [(b"\x00\x1f" * 512).hex()] * 20
    result = registry.dispatch(FIND_KEYS, {"samples_hex": samples, "families": ["xor_single", "add_sub"], "top": 100,
                                           "terminator": "none"})
    data = ok(result)
    assert 1 <= len(data["candidates"]) < 100 and result["meta"]["truncated"] is True
    assert data["exhaustive"] is True  # the search itself ran to the end
    assert [item["rank"] for item in data["candidates"]] == list(range(1, len(data["candidates"]) + 1))
    assert any("candidates fit the response size limit" in item for item in result["warnings"])


def test_find_keys_finishing_late_is_still_exhaustive(registry_for, monkeypatch, shifted_clock):
    registry = registry_for()

    def brute_force(data, families, *, should_cancel, **kwargs):  # never polls: it searched every key
        shifted_clock.offset = 3600.0  # ... and finished after the deadline
        return []

    stand_in(monkeypatch, "bruteforce", brute_force=brute_force)
    result = registry.dispatch(FIND_KEYS, {"samples_hex": ["4142"]}, deadline=time.monotonic() + 30)
    assert ok(result)["exhaustive"] is True and result["meta"]["truncated"] is False


def test_decode_call_sites_empty_input_warns(run):
    result = call_sites(run, analysis={"call_sites": []})
    assert ok(result)["counts"]["total"] == 0
    assert any("no call sites were supplied" in item for item in result["warnings"])


# ---------------------------------------------------------------------------
# parse_recipe / list_steps
# ---------------------------------------------------------------------------

def test_parse_recipe(run):
    data = ok(run(PARSE, {"recipe": "xor_single(0x55)|base64_encode"}))
    assert data["recipe"] == "xor_single(key=0x55) | base64_encode"
    assert [step["name"] for step in data["steps"]] == ["xor_single", "base64_encode"]
    assert data["steps"][0]["params"] == {"key": 0x55} and data["alignment"] == 0
    assert data["invertible"] is True and data["inverse_recipe"] == "base64_decode | xor_single(key=0x55)"
    assert data["placeholders"] == []


def test_parse_recipe_references_and_non_invertible_steps(run):
    data = ok(run(PARSE, {"recipe": "rc4(key=@$arg2:16) | xor_single($arg1)"}))
    assert data["placeholders"] == ["@$arg2:16", "$arg1"] and data["inverse_recipe"] is None
    assert data["invertible"] is False and data["alignment"] == 1
    sliced = ok(run(PARSE, {"recipe": "aes_cbc_decrypt(key=hex:" + "00" * 16 + ", iv=data[0:16])"}))
    assert sliced["inverse_recipe"] is None and sliced["steps"][0]["params"]["iv"] == "data[0:16]"
    one_way = ok(run(PARSE, {"recipe": "zlib_decompress | bz2_decompress"}))
    assert one_way["invertible"] is False
    assert "unknown step" in error(run(PARSE, {"recipe": "frobnicate"}), "invalid_input")


def test_json_values_of_step_parameters():
    assert adapter._json_value(b"\x01\xff") == "01ff"
    assert adapter._json_value(1 << 60) == hex(1 << 60) and adapter._json_value(-5) == -5
    assert adapter._json_value((1, b"\x02")) == [1, "02"] and adapter._json_value(0.5) == 0.5
    assert adapter._json_value(SimpleNamespace()) == "namespace()"


def test_list_steps(run, registry_for):
    data = ok(run(LIST_STEPS, {}))
    page = data["steps"]
    names = [step["name"] for step in page["items"]]
    assert page["total"] == len(core("pipeline").step_names()) == len(names) and "rc4" in names
    rc4_step = page["items"][names.index("rc4")]
    assert rc4_step["invertible"] is True and rc4_step["alignment"] == 1
    assert rc4_step["params"][0] == {"name": "key", "kind": "bytes", "required": True, "default": None,
                                     "minimum": None, "maximum": None, "choices": None, "sizes": None,
                                     "doc": "1..256-byte key"}
    by_name = {step["name"]: step for step in page["items"]}
    assert any(param["sizes"] == [16, 24, 32] for param in by_name["aes_ecb_decrypt"]["params"])
    assert any(param["choices"] == [8, 128] for param in by_name["aes_cfb_decrypt"]["params"])
    assert by_name["dsl"]["alignment"] is None  # depends on the program
    paged = run(LIST_STEPS, {"limit": 5, "offset": 5})
    assert ok(paged)["steps"]["returned"] == 5 and paged["meta"]["truncated"] is True


def test_list_one_step(run):
    data = ok(run(LIST_STEPS, {"name": "dsl"}))
    assert [step["name"] for step in data["steps"]["items"]] == ["dsl"]
    assert "unknown step 'nope'" in error(run(LIST_STEPS, {"name": "nope"}), "invalid_input")


# ---------------------------------------------------------------------------
# real system binaries (opt-in: BN_ORCH_REAL_BINARIES=1)
# ---------------------------------------------------------------------------

SYSTEM32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")


def system_file(name: str) -> str:
    path = os.path.join(SYSTEM32, name)
    if not os.path.isfile(path):
        pytest.skip(f"{path} is not present on this machine")
    return path


@requires_real_binaries
def test_real_notepad_strings(registry_for):
    path = system_file("notepad.exe")
    with open(path, "rb") as handle:
        content = handle.read()
    run_real = registry_for(allowed_roots=(SYSTEM32,)).dispatch
    stub = content.find(b"This program cannot be run in DOS mode.")
    assert stub > 0
    result = run_real(DECODE_AT, {"path": path, "file_offset": stub, "recipe": ""})
    data = ok(result)
    assert data["result"]["text"].startswith("This program cannot be run in DOS mode.")
    assert data["result"]["plausible"] is True and result["meta"]["inputs"][0]["format"] == "pe"
    name = content.find(b"GetProcAddress\x00")
    if name < 0:
        name = content.find(b"KERNEL32.dll\x00")
    assert name > 0
    start = max(0, name - 256)
    table = ok(run_real(DECODE_TABLE, {"path": path, "file_offset": start, "length": 1024, "recipe": "",
                                       "plausible_only": True, "limit": 500}))
    texts = [item["text"] for item in table["entries"]["items"]]
    assert table["counts"]["plausible"] >= 3 and any("GetProcAddress" in text or "KERNEL32" in text for text in texts)
    keyed = ok(run_real(FIND_KEYS_AT, {"path": path, "file_offset": stub, "families": ["xor_single"], "top": 3}))
    # the stub is plain text, not XOR-encrypted: every key (1..255) scores below the text as it is stored, and
    # none reproduces it
    assert keyed["string"]["data_offset"] == stub and keyed["candidates"]
    assert all(candidate["score"] < data["result"]["score"] for candidate in keyed["candidates"])
    assert all(candidate["text"] != data["result"]["text"] for candidate in keyed["candidates"])


@requires_real_binaries
def test_real_cmd_dos_stub(registry_for):
    path = system_file("cmd.exe")
    with open(path, "rb") as handle:
        content = handle.read()
    stub = content.find(b"This program cannot be run in DOS mode.")
    assert stub > 0
    data = ok(registry_for(allowed_roots=(SYSTEM32,)).dispatch(
        DECODE_AT, {"path": path, "file_offset": stub, "layout": "fixed", "length": 39, "recipe": "not | not"}))
    assert data["result"]["text"] == "This program cannot be run in DOS mode."
